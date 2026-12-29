# Direct IPv6 transport acceptance

The tunnel's **outer ICE path** can use IPv6 while its temporary private
WireGuard service scope remains IPv4. This does not claim support for
IPv6 inner tunnel addresses; that requires a separate MTU/framing design
and native backend acceptance.

Run on Linux as an ordinary user with iproute2, nftables, WireGuard,
unprivileged user namespaces and the pinned endpoint-only libjuice:

```sh
export PATH=/usr/sbin:/usr/bin:/bin
COMMANDER_LAB_PARENT_NETNS="$(readlink /proc/self/ns/net)" PYTHONPATH=. \
  unshare -Urn python3 -m tools.test_ipv6_underlay /path/to/libjuice.so
```

The lab creates two disposable network namespaces and a private bridge,
with all link MTUs set to 1280. IPv4 carries only authenticated lab
signalling; selected ICE endpoints must both be the expected direct
IPv6 host addresses (a remote candidate can be labelled peer-reflexive if a
connectivity check arrives before signalling). There is no STUN or relay. The actual Linux kernel
WireGuard peers perform the common TCP challenge, reject a deliberately
unapproved listening port, confirm the scoped firewall drop counter,
confirm a kernel handshake, and remove the owned interface, route and
firewall table. The separate IPv4 CGNAT lab remains unchanged in purpose.

2026-12-29: tested on a disposable Linux namespace, both IPv6 direct
paths and real encrypted TCP passed; deny counter and teardown passed.
Re-ran IPv4 single/double NAT with real encrypted TCP and teardown:
passed. All 192 Python regressions passed. This is a controlled local
IPv6 underlay test, not an off-site WAN or Windows/Apple acceptance.
