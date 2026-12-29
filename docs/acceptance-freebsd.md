# FreeBSD direct native acceptance

The direct directory and native launcher are intentionally independent of
Linux-specific kernel commands. A dedicated disposable FreeBSD CI VM
runs the complete portable regression suite, a real verified HTTPS
enrollment/discovery/restart/revocation and direct TCP exchange using the
packaged CLI, plus the pinned endpoint-only native ICE library build and
bidirectional UDP/native signalling/ciphertext-framing fixtures.

The workflow is pinned to a reviewed public VM action commit
`6039daf7922cbb2e6f15e364505b13e777a06c45`, uses FreeBSD 14.4, read-only
repository permissions, no project secrets, no external listener or
production configuration, and no remote-debug/VNC access. Native library
artifacts include pinned source and license with digests. Only a successful
actual workflow provides FreeBSD runtime evidence; this is not physical
BSD client authentication or a claim of native BSD WireGuard/firewall
acceptance. Other BSD families remain separate test gates. No automatic
adapter provisioning, PF activation, or kernel modifications are performed.

## Verified run, 29 December 2026

[FreeBSD 14.4 CI acceptance](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52469913107) completed successfully (post-merge [retest](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52470177846) also passed). All 201 portable regressions, three actual TLS CLI enrollments, one-use invitation, legacy interoperability, group isolation, restart, revocation, direct TCP, native UDP and endpoint-only bridge fixtures passed. The disposable VM requires `python312`, `py312-sqlite3`, CMake, Git, OpenSSL and a local `python3` interpreter alias. No production network changes or BSD kernel WireGuard/PF test were performed.
