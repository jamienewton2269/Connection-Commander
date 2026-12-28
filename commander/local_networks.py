"""Only verified locally attached network prefixes; no fixed infrastructure IPs."""
import ipaddress
import json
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
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        pass
    return []
