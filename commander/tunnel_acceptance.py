"""Fixed, non-sensitive TCP acceptance protocol across a scoped tunnel.

This is an isolated test, not a remote-control service. One approved port and
one deliberately unapproved listener, both bound to the temporary tunnel IP.
The approved connection remains open during the denial test, so a refused
connection caused by the test listener disappearing is not accepted as proof.
"""
import hashlib
import queue
import secrets
import socket
import threading
import time

MAGIC = b"CC-ACCEPT-1"
DONE = b"CC-DONE"
ACK = b"CC-ACK"
PORT = 49000
DENIED = 49001


def exact(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            raise RuntimeError("Acceptance stream closed early")
        data.extend(part)
    return bytes(data)


def check_scope(scope):
    if scope.protocol != "tcp" or scope.service_port != PORT or ":" in scope.local:
        raise ValueError("Acceptance requires a private IPv4 TCP scope on port 49000")


def bind_listener(address, port, deadline):
    while time.monotonic() < deadline:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((address, port))
            sock.listen(1)
            sock.settimeout(max(.1, deadline - time.monotonic()))
            return sock
        except OSError:
            sock.close()
            time.sleep(.1)
    raise TimeoutError("Temporary tunnel listener could not bind")


def connect(scope, port, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        # Never silently use a physical LAN/default-route source address.
        sock.bind((scope.local, 0))
        sock.connect((scope.peer, port))
        return sock
    except BaseException:
        sock.close()
        raise


def host_exchange(scope, deadline):
    # The second service is listening before the approved handshake starts.
    with bind_listener(scope.local, DENIED, deadline) as denied:
        with bind_listener(scope.local, PORT, deadline) as listener:
            conn, peer = listener.accept()
            with conn:
                conn.settimeout(max(.1, deadline - time.monotonic()))
                if peer[0] != scope.peer or exact(conn, len(MAGIC)) != MAGIC:
                    raise RuntimeError("Unexpected acceptance peer or protocol")
                challenge = exact(conn, 32)
                conn.sendall(hashlib.sha256(MAGIC + challenge).digest())
                if exact(conn, len(DONE)) != DONE:
                    raise RuntimeError("Acceptance completion missing")
                # Viewer attempted the denied connection while both listeners
                # remained open. Any accepted denied connection is failure.
                denied.setblocking(False)
                try:
                    unexpected, _ = denied.accept()
                except BlockingIOError:
                    pass
                else:
                    unexpected.close()
                    raise RuntimeError("Unapproved service accepted a connection")
                conn.sendall(ACK)


def viewer_exchange(scope, deadline):
    while time.monotonic() < deadline:
        try:
            conn = connect(scope, PORT, min(1, max(.1, deadline-time.monotonic())))
            break
        except OSError:
            time.sleep(.1)
    else:
        raise TimeoutError("Approved tunnel service unreachable")
    with conn:
        conn.settimeout(max(.1, deadline - time.monotonic()))
        challenge = secrets.token_bytes(32)
        conn.sendall(MAGIC + challenge)
        if exact(conn, 32) != hashlib.sha256(MAGIC + challenge).digest():
            raise RuntimeError("Approved service challenge failed")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as denied:
            denied.settimeout(.5)
            # A bind failure is not evidence of packet filtering.
            denied.bind((scope.local, 0))
            try:
                denied.connect((scope.peer, DENIED))
            except (TimeoutError, PermissionError):
                # Windows WFP can reject locally with WSAEACCES; Linux may drop.
                pass
            else:
                raise RuntimeError("Unapproved tunnel service reachable")
        conn.sendall(DONE)
        if exact(conn, len(ACK)) != ACK:
            raise RuntimeError("Host did not confirm denied-listener check")


def exchange(lease, scope, timeout=18):
    """Pump the owner-thread ICE transport while the test uses native TCP."""
    check_scope(scope)
    if not 2 <= timeout <= 60:
        raise ValueError("Invalid test timeout")
    deadline = time.monotonic() + timeout
    result = queue.Queue()
    action = host_exchange if scope.role == "host" else viewer_exchange

    def worker():
        try:
            action(scope, deadline)
            result.put(None)
        except BaseException as exc:
            result.put(exc)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    while time.monotonic() < deadline:
        lease.pump(.02)
        try:
            error = result.get_nowait()
        except queue.Empty:
            continue
        if error is not None:
            raise error
        # Allow the final TCP ACK and close to flow before tearing down.
        end = time.monotonic() + .6
        while time.monotonic() < end:
            lease.pump(.02)
        if not lease.bridge.transmitted or not lease.bridge.received:
            raise RuntimeError("No bidirectional encrypted datagrams observed")
        return {"approved_tcp": True, "unapproved_tcp_denied": True,
                "direct_encrypted_datagrams": True}
    raise TimeoutError("Tunnel acceptance timed out")
