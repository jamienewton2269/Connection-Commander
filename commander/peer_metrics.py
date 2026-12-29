"""Opt-in, bounded endpoint performance diagnostics over an authenticated WireGuard lease.

No application data, arbitrary port, public listener, new routing or relay.
The sender paces fixed synthetic datagrams; measured goodput is at the offered
load, NOT an estimate of unrestricted link capacity.
"""
import ipaddress
import queue
import secrets
import socket
import statistics
import struct
import threading
import time
from commander.tunnel_scope import TunnelScope

PORT = 49002
COUNT = 128
DATAGRAM = 1000
PACE = .002
PING_COUNT = 8
PING_TIMEOUT = .25
RETRY = .35
SETTLE = .15
HEADER = struct.Struct("!4s16sBH")
REPORT = struct.Struct("!HI")
PAYLOAD = bytes(DATAGRAM - HEADER.size)
HELLO, HELLO_ACK, PING, PONG, UP, UP_END, UP_REPORT, DOWN, DOWN_DATA, DOWN_REPORT, DONE, ACK = range(1,13)

def encode(nonce, kind, seq=0, payload=b""):
    if len(nonce)!=16 or not 1<=kind<=12 or not 0<=seq<=65535:
        raise ValueError("Invalid diagnostic frame")
    data=HEADER.pack(b"CCM1",nonce,kind,seq)+payload
    if len(data)>DATAGRAM:raise ValueError("Oversized diagnostic frame")
    return data

def decode(data):
    if not HEADER.size<=len(data)<=DATAGRAM:return None
    magic,nonce,kind,seq=HEADER.unpack_from(data)
    if magic!=b"CCM1" or not 1<=kind<=12:return None
    payload=data[HEADER.size:]
    if kind in (UP,DOWN_DATA):
        if seq>=COUNT or len(payload)!=len(PAYLOAD):return None
    elif kind in (UP_REPORT,DOWN_REPORT):
        if seq or len(payload)!=REPORT.size:return None
    elif payload or (kind in (PING,PONG) and seq>=PING_COUNT) or (kind not in (PING,PONG) and seq):
        return None
    return nonce,kind,seq,payload

def delivery(received,elapsed):
    if type(received)!=int or not 0<=received<=COUNT or not 0<elapsed<=20:
        raise ValueError("Invalid measurement report")
    return {"sent":COUNT,"received":received,"loss_percent":round(100*(COUNT-received)/COUNT,2),
            "offered_mbps":round(COUNT*len(PAYLOAD)*8/elapsed/1e6,3),
            "delivered_mbps":round(received*len(PAYLOAD)*8/elapsed/1e6,3),
            "duration_ms":round(elapsed*1000,2)}

def echo_stats(samples):
    valid=[s for s in samples if s is not None]
    variation=[abs(a-b) for a,b in zip(samples,samples[1:]) if a is not None and b is not None]
    return {"sent":len(samples),"received":len(valid),
            "round_trip_loss_percent":round(100*(len(samples)-len(valid))/len(samples),2),
            "median_rtt_ms":round(statistics.median(valid),2) if valid else None,
            "min_rtt_ms":round(min(valid),2) if valid else None,
            "max_rtt_ms":round(max(valid),2) if valid else None,
            "rtt_variation_ms":round(statistics.mean(variation),2) if variation else None}

def _guard(deadline,cancel):
    if cancel():raise InterruptedError("Performance test cancelled")
    if time.monotonic()>=deadline:raise TimeoutError("Performance test timed out")

def _recv(sock,deadline,cancel):
    if cancel():raise InterruptedError("Performance test cancelled")
    remaining=deadline-time.monotonic()
    if remaining<=0:return None
    sock.settimeout(min(.08,remaining))
    try:data,source=sock.recvfrom(DATAGRAM+1)
    except (socket.timeout,BlockingIOError):return None
    frame=decode(data)
    return (source,frame) if frame else None

def _send(sock,peer,nonce,kind,seq=0,payload=b""):
    sock.sendto(encode(nonce,kind,seq,payload),peer)

def _train(sock,peer,nonce,kind,deadline,cancel):
    start=time.monotonic()
    for seq in range(COUNT):
        _guard(deadline,cancel)
        _send(sock,peer,nonce,kind,seq,PAYLOAD)
        # Do not catch up with a burst after a scheduling delay.
        time.sleep(PACE)
    return time.monotonic()-start

def _request(sock,peer,nonce,kind,expected,deadline,cancel,collect=None):
    next_send=0
    while True:
        _guard(deadline,cancel)
        now=time.monotonic()
        if now>=next_send:
            _send(sock,peer,nonce,kind);next_send=now+RETRY
        item=_recv(sock,deadline,cancel)
        if not item:continue
        source,(token,k,seq,payload)=item
        if source!=peer or token!=nonce:continue
        if collect is not None and k==DOWN_DATA:collect.add(seq)
        if k==expected:return payload

def host(sock,expected_ip,deadline,cancel):
    peer=nonce=None
    upload=set()
    uploaded=None
    download=None
    finish=None
    while True:
        _guard(deadline,cancel)
        if finish is not None and time.monotonic()>=finish:
            return {"host_confirmed":True,"received_upload_packets":uploaded,"sent_download_packets":COUNT}
        item=_recv(sock,deadline,cancel)
        if not item:continue
        source,(token,k,seq,payload)=item
        if source[0]!=expected_ip:continue
        if peer is None:
            if k!=HELLO:continue
            peer,nonce=source,token
        if source!=peer or token!=nonce:continue
        if k==HELLO:_send(sock,peer,nonce,HELLO_ACK)
        elif k==PING and uploaded is None:_send(sock,peer,nonce,PONG,seq)
        elif k==UP and uploaded is None:upload.add(seq)
        elif k==UP_END:
            if uploaded is None:uploaded=len(upload)
            _send(sock,peer,nonce,UP_REPORT,payload=REPORT.pack(uploaded,0))
        elif k==DOWN and uploaded is not None:
            if download is None:
                elapsed=_train(sock,peer,nonce,DOWN_DATA,deadline,cancel)
                download=REPORT.pack(COUNT,max(1,round(elapsed*1e6)))
            # A duplicate request may repeat the report, never the train.
            _send(sock,peer,nonce,DOWN_REPORT,payload=download)
        elif k==DONE and download is not None:
            _send(sock,peer,nonce,ACK)
            if finish is None:finish=time.monotonic()+.6

def viewer(sock,peer,deadline,cancel):
    nonce=secrets.token_bytes(16)
    _request(sock,peer,nonce,HELLO,HELLO_ACK,deadline,cancel)
    samples=[]
    for seq in range(PING_COUNT):
        _guard(deadline,cancel)
        start=time.monotonic()
        _send(sock,peer,nonce,PING,seq)
        until=min(deadline,start+PING_TIMEOUT)
        result=None
        while time.monotonic()<until:
            item=_recv(sock,until,cancel)
            if item and item[0]==peer and item[1][:3]==(nonce,PONG,seq):
                result=(time.monotonic()-start)*1000
                break
        samples.append(result)
    duration=_train(sock,peer,nonce,UP,deadline,cancel)
    time.sleep(SETTLE)
    raw=_request(sock,peer,nonce,UP_END,UP_REPORT,deadline,cancel)
    count,unused=REPORT.unpack(raw)
    if unused!=0:raise ValueError("Invalid upload report")
    upload=delivery(count,duration)
    received=set()
    raw=_request(sock,peer,nonce,DOWN,DOWN_REPORT,deadline,cancel,received)
    sent,micros=REPORT.unpack(raw)
    if sent!=COUNT:raise ValueError("Invalid download report")
    end=min(deadline,time.monotonic()+SETTLE)
    while time.monotonic()<end:
        item=_recv(sock,end,cancel)
        if item and item[0]==peer and item[1][0]==nonce and item[1][1]==DOWN_DATA:
            received.add(item[1][2])
    download=delivery(len(received),micros/1e6)
    _request(sock,peer,nonce,DONE,ACK,deadline,cancel)
    return {"echo":echo_stats(samples),"upload":upload,"download":download,
            "test_payload_bytes_per_direction":COUNT*len(PAYLOAD)}

def exchange(lease,scope,timeout=20,cancel=lambda:False):
    """Call only after reciprocal explicit consent and scoped encrypted setup."""
    if (not isinstance(scope,TunnelScope) or scope.protocol!="udp" or scope.service_port!=PORT
        or ":" in scope.local or lease.scope!=scope or lease.path.get("mode")!="direct_udp"
        or lease.deadline is None or not 5<=timeout<=60):
        raise ValueError("Active direct encrypted UDP diagnostic scope required")
    deadline=min(lease.deadline,time.monotonic()+timeout)
    stopped=threading.Event()
    result=queue.Queue(maxsize=1)
    def cancelled():return stopped.is_set() or cancel()
    def worker():
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.bind((scope.local,PORT if scope.role=="host" else 0))
                output=host(sock,scope.peer,deadline,cancelled) if scope.role=="host" else viewer(
                    sock,(scope.peer,PORT),deadline,cancelled)
                result.put((True,output))
        except BaseException as exc:result.put((False,exc))
    thread=threading.Thread(target=worker,daemon=True)
    thread.start()
    try:
        while True:
            _guard(deadline,cancelled)
            lease.pump(.01)
            try:ok,value=result.get_nowait()
            except queue.Empty:continue
            if not ok:raise value
            if not lease.bridge.transmitted or not lease.bridge.received:
                raise RuntimeError("No direct encrypted datagrams observed")
            return dict(value,direct_encrypted_datagrams=True)
    finally:
        stopped.set()
        thread.join(1)
        if thread.is_alive():raise RuntimeError("Diagnostic worker did not stop")
