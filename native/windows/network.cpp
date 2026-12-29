// Active-only IP Helper configuration for a dedicated WireGuardNT adapter.
// No default routes, DNS, or persistent network configuration.
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>

static bool private_v4(UINT32 ip) {
    return (ip & 0xff000000u) == 0x0a000000u ||
           (ip & 0xfff00000u) == 0xac100000u ||
           (ip & 0xffff0000u) == 0xc0a80000u;
}

static bool scope_ok(UINT32 local, UINT32 peer) {
    return local != peer && private_v4(local) && private_v4(peer);
}

extern "C" __declspec(dllexport) DWORD WINAPI CCCheckOverlap(UINT32 local, UINT32 peer) {
    if (!scope_ok(local, peer)) return ERROR_INVALID_PARAMETER;
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    DWORD err = GetIpForwardTable2(AF_INET, &table);
    if (err) return err;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto &prefix = table->Table[i].DestinationPrefix;
        unsigned bits = prefix.PrefixLength;
        if (bits == 0) continue; // The normal default route is expected.
        if (bits > 32 || prefix.Prefix.si_family != AF_INET) {
            err = ERROR_INVALID_DATA; break;
        }
        UINT32 mask = 0xffffffffu << (32 - bits);
        UINT32 network = ntohl(prefix.Prefix.Ipv4.sin_addr.S_un.S_addr) & mask;
        if ((local & mask) == network || (peer & mask) == network) {
            err = ERROR_ALREADY_EXISTS; break;
        }
    }
    FreeMibTable(table);
    return err;
}

extern "C" __declspec(dllexport) DWORD WINAPI CCConfigureNetwork(
    UINT64 luid, UINT32 local, UINT32 peer, UINT32 mtu) {
    if (!luid || !scope_ok(local, peer) || mtu != 1100) return ERROR_INVALID_PARAMETER;
    DWORD err = CCCheckOverlap(local, peer);
    if (err) return err;
    NET_LUID iface{}; iface.Value = luid;
    MIB_IPINTERFACE_ROW ip{};
    InitializeIpInterfaceEntry(&ip);
    ip.InterfaceLuid = iface; ip.Family = AF_INET;
    err = GetIpInterfaceEntry(&ip); if (err) return err;
    // GetIpInterfaceEntry may return a nonzero site prefix even for AF_INET.
    // SetIpInterfaceEntry requires zero for IPv4 (ERROR_INVALID_PARAMETER otherwise).
    ip.SitePrefixLength = 0;
    ip.NlMtu = mtu;
    ip.ForwardingEnabled = FALSE;
    ip.WeakHostSend = FALSE;
    ip.WeakHostReceive = FALSE;
    ip.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    ip.DadTransmits = 0;
    err = SetIpInterfaceEntry(&ip); if (err) return err;

    MIB_UNICASTIPADDRESS_ROW address{};
    InitializeUnicastIpAddressEntry(&address);
    address.InterfaceLuid = iface;
    address.Address.Ipv4.sin_family = AF_INET;
    address.Address.Ipv4.sin_addr.S_un.S_addr = htonl(local);
    address.OnLinkPrefixLength = 32;
    address.DadState = IpDadStatePreferred;
    err = CreateUnicastIpAddressEntry(&address); if (err) return err;

    MIB_IPFORWARD_ROW2 route{};
    InitializeIpForwardEntry(&route);
    route.InterfaceLuid = iface;
    route.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    route.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = htonl(peer);
    route.DestinationPrefix.PrefixLength = 32;
    route.NextHop.Ipv4.sin_family = AF_INET; // On-link peer only.
    route.Metric = 1;
    route.Protocol = MIB_IPPROTO_NETMGMT;
    err = CreateIpForwardEntry2(&route);
    // If route fails, attempt local address rollback; adapter owner also
    // removes the entire dedicated adapter, including any owned routes.
    if (err) DeleteUnicastIpAddressEntry(&address);
    return err;
}

extern "C" __declspec(dllexport) DWORD WINAPI CCAdapterExists(UINT64 luid, BOOL *exists) {
    if (!luid || !exists) return ERROR_INVALID_PARAMETER;
    *exists = TRUE;
    MIB_IF_ROW2 row{};
    row.InterfaceLuid.Value = luid;
    DWORD err = GetIfEntry2(&row);
    if (err == ERROR_NOT_FOUND || err == ERROR_FILE_NOT_FOUND) {
        *exists = FALSE;
        return ERROR_SUCCESS;
    }
    return err;
}
