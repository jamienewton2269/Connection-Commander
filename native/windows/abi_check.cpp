// Verify the Python configuration layout against the upstream pinned header.
// This executable does not load WireGuardNT or interact with the network.
#include <cstddef>
#include <wireguard.h>
static_assert(sizeof(WIREGUARD_INTERFACE) == 80);
static_assert(offsetof(WIREGUARD_INTERFACE, ListenPort) == 4);
static_assert(offsetof(WIREGUARD_INTERFACE, PrivateKey) == 6);
static_assert(offsetof(WIREGUARD_INTERFACE, PeersCount) == 72);
static_assert(sizeof(WIREGUARD_PEER) == 136);
static_assert(offsetof(WIREGUARD_PEER, PublicKey) == 8);
static_assert(offsetof(WIREGUARD_PEER, PersistentKeepalive) == 72);
static_assert(offsetof(WIREGUARD_PEER, Endpoint) == 76);
static_assert(sizeof(SOCKADDR_INET) == 28);
static_assert(offsetof(WIREGUARD_PEER, AllowedIPsCount) == 128);
static_assert(sizeof(WIREGUARD_ALLOWED_IP) == 24);
static_assert(offsetof(WIREGUARD_ALLOWED_IP, Address) == 0);
static_assert(offsetof(WIREGUARD_ALLOWED_IP, AddressFamily) == 16);
static_assert(offsetof(WIREGUARD_ALLOWED_IP, Cidr) == 18);
static_assert(offsetof(WIREGUARD_ALLOWED_IP, Flags) == 20);
static_assert(static_cast<unsigned>(WIREGUARD_ALLOWED_IP_REMOVE) == 1);
static_assert((static_cast<unsigned>(WIREGUARD_INTERFACE_HAS_PRIVATE_KEY) | static_cast<unsigned>(WIREGUARD_INTERFACE_HAS_LISTEN_PORT) |
               static_cast<unsigned>(WIREGUARD_INTERFACE_REPLACE_PEERS)) == 0x0e);
static_assert((static_cast<unsigned>(WIREGUARD_PEER_HAS_PUBLIC_KEY) | static_cast<unsigned>(WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE) |
               static_cast<unsigned>(WIREGUARD_PEER_HAS_ENDPOINT) | static_cast<unsigned>(WIREGUARD_PEER_REPLACE_ALLOWED_IPS)) == 0x2d);
int main() { return 0; }
