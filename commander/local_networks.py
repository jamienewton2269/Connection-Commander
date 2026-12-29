"""Only verified locally attached network prefixes; no fixed infrastructure IPs."""
import ipaddress
import json
import re
from pathlib import Path
import subprocess
import sys


def prefixes(entries):
    result = set()
    for address, prefix in entries:
        try:
            interface = ipaddress.ip_interface(f"{address}/{prefix}")
        except ValueError:
            continue
        if (interface.ip.is_loopback or interface.ip.is_link_local or interface.ip.is_multicast or
                interface.ip.is_unspecified or not 0 < interface.network.prefixlen < interface.ip.max_prefixlen):
            continue
        result.add(str(interface.network))
    return sorted(result)


def physical_linux(name, sysfs=Path("/sys/class/net")):
    # A bridge backed by a physical interface is also a directly attached LAN.
    # VPNs, loopbacks, isolated container veth pairs and routes via gateways
    # are not inferred as LANs; the caller may explicitly supply a subnet.
    item = sysfs / name
    return (item / "device").exists() or (
        (item / "brif").is_dir() and
        any((sysfs / member.name / "device").exists() for member in (item / "brif").iterdir())
    )


# Conservative local-network discovery for macOS and BSD. Require an active
# Ethernet-like interface from known link drivers; never infer VPN/tunnel LANs.
BSD_LINK = re.compile(r"(?:em|igb|igc|ix|ixl|re|bge|bce|bnxt|cxgbe|vtnet|vio|vmx|wm|vioif|ath|wlan|iwn|iwm|iwx|urtwn|run|ue|axen|ure|alc|ale|ena|hn|ne|le|bwi|bwn|rtwn|emac|mue|ure|aq|ice|lii|msk|nfe|sk|vr|fxp|gem|hme|rl|sis|stge|ste|vge|wb|xge)\d+\Z")

def unix_interface_prefixes(output, platform):
    blocks = []
    current = None
    for line in output.splitlines():
        header = re.match(r"^([A-Za-z0-9_.-]+): flags=[^<]*<([^>]*)>", line)
        if header:
            current = (header.group(1), set(header.group(2).split(",")), [])
            blocks.append(current)
        elif current is not None and line[:1].isspace():
            current[2].append(line.strip())
    entries = []
    for name, flags, lines in blocks:
        eligible = re.fullmatch(r"en\d+",name) if platform=="darwin" else BSD_LINK.fullmatch(name)
        if not eligible or not {"UP","RUNNING"}.issubset(flags):
            continue
        # NetBSD labels Ethernet hardware addresses "address:", not "ether".
        mac = any(line.startswith(("ether ","lladdr ")) for line in lines)
        if platform.startswith("netbsd") and not mac:
            mac = any(re.fullmatch(r"address:\s+(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", line)
                      for line in lines)
        if not mac:
            continue
        if any(line in ("status: inactive","status: no carrier","status: no network") for line in lines):
            continue
        for line in lines:
            parts = line.split()
            if len(parts)<4:
                continue
            try:
                if (platform.startswith("netbsd") and parts[0] in ("inet","inet6")
                        and "/" in parts[1] and "%" not in parts[1]):
                    # New NetBSD ifconfig prints CIDR directly, rather than
                    # separate netmask/prefixlen fields.
                    interface=ipaddress.ip_interface(parts[1])
                    if interface.version == (4 if parts[0]=="inet" else 6):
                        entries.append((str(interface.ip),interface.network.prefixlen))
                elif parts[0]=="inet" and "netmask" in parts:
                    mask=parts[parts.index("netmask")+1]
                    if mask.lower().startswith("0x"):
                        mask=str(ipaddress.IPv4Address(int(mask,16)))
                    plen=ipaddress.IPv4Network("0.0.0.0/"+mask).prefixlen
                    entries.append((parts[1],plen))
                elif parts[0]=="inet6" and "prefixlen" in parts and "%" not in parts[1]:
                    entries.append((parts[1],int(parts[parts.index("prefixlen")+1])))
            except (ValueError, IndexError):
                continue
    return prefixes(entries)


def detect(platform=None, runner=subprocess.run):
    platform = platform or sys.platform
    try:
        if platform == "win32":
            script = ("$ids=@(Get-NetAdapter -Physical | Where-Object Status -eq Up | "
                      "Select-Object -ExpandProperty ifIndex); "
                      "@(Get-NetIPAddress | Where-Object { $ids -contains $_.InterfaceIndex -and "
                      "$_.AddressState -eq 'Preferred' } | Select-Object IPAddress,PrefixLength) "
                      "| ConvertTo-Json -Compress")
            completed = runner(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                               capture_output=True, text=True, timeout=8, check=True)
            data = json.loads(completed.stdout or "[]")
            if isinstance(data, dict):
                data = [data]
            return prefixes((item["IPAddress"], item["PrefixLength"]) for item in data)
        if platform.startswith("linux"):
            completed = runner(["ip", "-j", "address", "show", "up"], capture_output=True,
                               text=True, timeout=5, check=True)
            return prefixes((addr["local"], addr["prefixlen"])
                            for item in json.loads(completed.stdout)
                            if physical_linux(item["ifname"])
                            for addr in item.get("addr_info", []))
        if platform=="darwin" or platform.startswith(("freebsd","openbsd","netbsd","dragonfly")):
            completed=runner(["/sbin/ifconfig","-a"],capture_output=True,text=True,timeout=5,check=True)
            return unix_interface_prefixes(completed.stdout, platform)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        pass
    return []
