"""Experimental Windows endpoint lifecycle contract.

The experimental concrete driver is in wireguard_nt.py. This module deliberately does not fall back to an unfiltered service,
a global VPN, PowerShell firewall exceptions or automatic elevation.
"""
import secrets
from commander.ice_policy import validate_wireguard_public_key
from commander.tunnel import TunnelScope


class WindowsTunnel:
    """A scoped TunnelLease backend using a dedicated native driver.

    Driver contract (one dedicated adapter per instance):
      prepare_key() -> local public key; private key retained locally
      ensure_no_route_overlap(scope) -> reject conflicting network routes
      create_down(name) -> dedicated adapter LUID, initially down
      configure(scope, peer_key, endpoint, listen_port, mtu) -> configure
          one peer, local /32, peer /32 route, no forwarding or DNS changes;
          keep adapter down
      enable() -> bring adapter up
      close() -> clear secrets, remove adapter and all owned routes; idempotent
    close must raise if adapter removal was not confirmed. It must also
    handle partial creation and preparation failures. Guard removal is
    allowed only after successful driver close.
    """
    def __init__(self, listen_port, driver, guard):
        if type(listen_port) is not int or not 1 <= listen_port <= 65535:
            raise ValueError("Invalid WireGuard port")
        self.listen_port, self.driver, self.guard = listen_port, driver, guard
        self.name = "cc" + secrets.token_hex(5)
        self.scope = self.public_key = None
        self.used = self.active = self.closed = False

    def prepare(self, scope):
        if self.used or not isinstance(scope, TunnelScope) or ":" in scope.local:
            raise ValueError("Windows backend requires a fresh IPv4 scope")
        self.used = True
        self.scope = scope
        try:
            self.public_key = validate_wireguard_public_key(self.driver.prepare_key())
            return self.public_key
        except BaseException:
            self.close()
            raise

    def activate(self, scope, peer_public_key, endpoint):
        if self.closed or self.active or scope != self.scope or not self.public_key:
            raise RuntimeError("Windows tunnel was not prepared for this scope")
        peer = validate_wireguard_public_key(peer_public_key)
        if (peer == self.public_key or not isinstance(endpoint, tuple)
                or len(endpoint) != 2 or endpoint[0] != "127.0.0.1"
                or type(endpoint[1]) is not int or not 1 <= endpoint[1] <= 65535
                or endpoint[1] == self.listen_port):
            raise ValueError("Invalid direct loopback bridge or peer key")
        try:
            self.driver.ensure_no_route_overlap(scope)
            luid = self.driver.create_down(self.name)
            self.guard.open(luid, scope)
            self.driver.configure(scope, peer, endpoint, self.listen_port, 1100)
            self.driver.enable()
            self.active = True
        except BaseException:
            self.close()
            raise

    def close(self):
        self.active = False
        self.public_key = None
        if not self.closed:
            # Deliberately leave the guard active if removal fails. The owner
            # must retry or report a cleanup error before process shutdown.
            self.driver.close()
            self.guard.close()
            self.closed = True


def native_windows_tunnel(listen_port, wireguard_dll, wireguard_sha256, wg_exe, helper_dll):
    """Explicit experimental factory; no automatic deployment or fallback."""
    from commander.wireguard_nt import WireGuardNT
    from commander.windows_guard import WindowsGuard
    driver = WireGuardNT(wireguard_dll, wireguard_sha256, wg_exe, helper_dll)
    guard = WindowsGuard(helper_dll)
    return WindowsTunnel(listen_port, driver, guard)
