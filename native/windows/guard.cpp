// Windows endpoint-only WFP scope guard. No persistent objects or permit rules.
// The adapter owner must create a fresh, down WireGuardNT adapter, install
// this guard before enabling it, and remove the adapter before closing it.
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <rpc.h>
#include <initializer_list>

static bool private_v4(UINT32 ip) {
    return (ip & 0xff000000u) == 0x0a000000u ||
           (ip & 0xfff00000u) == 0xac100000u ||
           (ip & 0xffff0000u) == 0xc0a80000u;
}

static FWPM_FILTER_CONDITION0 u32(const GUID &key, FWP_MATCH_TYPE match, UINT32 value) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey = key; c.matchType = match;
    c.conditionValue.type = FWP_UINT32; c.conditionValue.uint32 = value;
    return c;
}
static FWPM_FILTER_CONDITION0 interface_condition(const GUID &key, UINT64 *luid) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey = key; c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_UINT64; c.conditionValue.uint64 = luid;
    return c;
}
static DWORD block(HANDLE engine, const GUID &layer, const GUID &sublayer,
                   FWPM_FILTER_CONDITION0 *conditions, UINT32 count) {
    FWPM_FILTER0 f{};
    f.displayData.name = const_cast<wchar_t*>(L"Connection Commander temporary scope");
    f.layerKey = layer; f.subLayerKey = sublayer;
    f.weight.type = FWP_EMPTY;
    f.action.type = FWP_ACTION_BLOCK;
    f.numFilterConditions = count; f.filterCondition = conditions;
    return FwpmFilterAdd0(engine, &f, nullptr, nullptr);
}

static DWORD transport(HANDLE engine, const GUID &layer, const GUID &sub,
                       UINT64 *luid, UINT32 local, UINT32 peer,
                       UINT16 port, UINT8 protocol, bool host) {
    FWPM_FILTER_CONDITION0 c[2]{};
    c[0] = interface_condition(FWPM_CONDITION_IP_LOCAL_INTERFACE, luid);
    // OR of disallowed predicates, represented as separate block-only filters.
    // No permit rule overrides existing Windows Firewall decisions.
    c[1] = u32(FWPM_CONDITION_IP_LOCAL_ADDRESS, FWP_MATCH_NOT_EQUAL, local);
    DWORD err = block(engine, layer, sub, c, 2); if (err) return err;
    c[1] = u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_NOT_EQUAL, peer);
    err = block(engine, layer, sub, c, 2); if (err) return err;
    c[1] = {};
    c[1].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    c[1].matchType = FWP_MATCH_NOT_EQUAL;
    c[1].conditionValue.type = FWP_UINT8; c[1].conditionValue.uint8 = protocol;
    err = block(engine, layer, sub, c, 2); if (err) return err;
    c[1] = {};
    c[1].fieldKey = host ? FWPM_CONDITION_IP_LOCAL_PORT : FWPM_CONDITION_IP_REMOTE_PORT;
    c[1].matchType = FWP_MATCH_NOT_EQUAL;
    c[1].conditionValue.type = FWP_UINT16; c[1].conditionValue.uint16 = port;
    return block(engine, layer, sub, c, 2);
}

// Host-order numeric IPv4 values. role=0 viewer, role=1 host.
// Only call with the LUID of a newly created, dedicated adapter.
extern "C" __declspec(dllexport) DWORD WINAPI CCGuardOpen(
    UINT64 luid, UINT32 local, UINT32 peer, UINT16 port, UINT8 protocol,
    UINT8 role, HANDLE *out) {
    if (!out) return ERROR_INVALID_PARAMETER;
    *out = nullptr;
    if (!luid || !private_v4(local) || !private_v4(peer) || local == peer ||
        !port || (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP) || role > 1)
        return ERROR_INVALID_PARAMETER;

    NET_LUID net{}; net.Value = luid;
    NET_IFINDEX index = 0;
    DWORD err = ConvertInterfaceLuidToIndex(&net, &index);
    if (err || !index) return err ? err : ERROR_INVALID_PARAMETER;

    FWPM_SESSION0 session{};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.txnWaitTimeoutInMSec = 5000;
    HANDLE engine = nullptr;
    err = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
    if (err) return err;
    GUID sub{};
    RPC_STATUS status = UuidCreate(&sub);
    if (status != RPC_S_OK && status != RPC_S_UUID_LOCAL_ONLY) {
        FwpmEngineClose0(engine);
        return status;
    }
    FWPM_SUBLAYER0 sl{};
    sl.subLayerKey = sub;
    sl.displayData.name = const_cast<wchar_t*>(L"Connection Commander temporary adapter");
    sl.weight = 0x7fff;
    bool transaction = false;
    err = FwpmTransactionBegin0(engine, 0);
    if (!err) { transaction = true; err = FwpmSubLayerAdd0(engine, &sl, nullptr); }
    if (!err) err = transport(engine, FWPM_LAYER_INBOUND_TRANSPORT_V4, sub, &luid, local, peer, port, protocol, role == 1);
    if (!err) err = transport(engine, FWPM_LAYER_OUTBOUND_TRANSPORT_V4, sub, &luid, local, peer, port, protocol, role == 1);

    // Never IPv6 or forwarding on this IPv4-only link.
    FWPM_FILTER_CONDITION0 intf = interface_condition(FWPM_CONDITION_IP_LOCAL_INTERFACE, &luid);
    if (!err) err = block(engine, FWPM_LAYER_INBOUND_IPPACKET_V6, sub, &intf, 1);
    if (!err) err = block(engine, FWPM_LAYER_OUTBOUND_IPPACKET_V6, sub, &intf, 1);
    for (const GUID *layer : {&FWPM_LAYER_IPFORWARD_V4, &FWPM_LAYER_IPFORWARD_V6}) {
        for (const GUID *key : {&FWPM_CONDITION_SOURCE_INTERFACE_INDEX, &FWPM_CONDITION_DESTINATION_INTERFACE_INDEX}) {
            FWPM_FILTER_CONDITION0 c = u32(*key, FWP_MATCH_EQUAL, index);
            if (!err) err = block(engine, *layer, sub, &c, 1);
        }
    }

    // Restrict initiation direction at ALE. Don't block reauthorization of
    // an already established approved flow. Transport filters still apply.
    FWPM_FILTER_CONDITION0 ale[2]{};
    ale[0] = intf;
    ale[1] = u32(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_NONE_SET, FWP_CONDITION_FLAG_IS_REAUTHORIZE);
    if (!err) err = block(engine,
        role == 1 ? FWPM_LAYER_ALE_AUTH_CONNECT_V4 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        sub, ale, 2);

    if (!err) {
        err = FwpmTransactionCommit0(engine);
        if (!err) transaction = false;
    }
    if (err) {
        if (transaction) FwpmTransactionAbort0(engine);
        FwpmEngineClose0(engine);
        return err;
    }
    *out = engine;
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) DWORD WINAPI CCGuardClose(HANDLE engine) {
    return engine ? FwpmEngineClose0(engine) : ERROR_INVALID_PARAMETER;
}
