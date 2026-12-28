"""Strict direct-only policy for numeric UDP ICE candidates."""
import base64
import binascii
import ipaddress
import re

def parse_candidate(value):
    if not isinstance(value, str) or len(value)>1024 or any(c in value for c in "\r\n\x00"):
        raise ValueError("Invalid candidate")
    fields=value.split()
    if len(fields)<8 or not re.fullmatch(r"(?:a=)?candidate:[A-Za-z0-9+/]{1,32}",fields[0]):
        raise ValueError("Invalid foundation")
    if fields[1]!="1" or fields[2].lower()!="udp" or fields[6]!="typ" or fields[7] not in ("host","srflx","prflx"):
        raise ValueError("Not a direct UDP candidate")
    ip=ipaddress.ip_address(fields[4])
    if ip.version==6 and ip.ipv4_mapped:
        ip=ip.ipv4_mapped
    if "%" in fields[4] or ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
        raise ValueError("Unsupported address")
    priority,port=int(fields[3]),int(fields[5])
    if not 0<priority<=2147483647 or not 0<port<=65535:
        raise ValueError("Invalid priority or port")
    return {"address":str(ip),"port":port,"kind":fields[7],"priority":priority}

def selected_pair(local,remote):
    return {"local":parse_candidate(local),"remote":parse_candidate(remote),"mode":"direct_udp"}

def validate_wireguard_public_key(value):
    if not isinstance(value, str) or len(value) != 44:
        raise ValueError("Invalid WireGuard public key")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Invalid WireGuard public key") from None
    if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Invalid WireGuard public key")
    return value
