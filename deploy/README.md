# Deployment preparation

Status: templates only; not a tested installation. Select and pin a supported Headscale release and compatible clients before deployment. Use the configuration example from that exact release, not a guessed cross-version configuration.

## Read-only preflight

Run `sh deploy/preflight.sh commander.jnsystems.xyz` on the intended Debian VM. Review existing listeners, capacity, DNS and HTTPS. Preserve existing applications and back up configuration before making changes.

## Deployment gates

1. Confirm authorized Fasthosts access, origin IPv4/IPv6, existing reverse proxy and firewall.
2. Create DNS-only A and, if verified, AAAA records in Cloudflare. Obtain a trusted certificate for commander.jnsystems.xyz.
3. Install the pinned Headscale release using its upstream verified package. Configure persistent database and keys, public HTTPS URL, loopback listener behind the existing reverse proxy, and embedded DERP/STUN if supported by that release. Do not replace the existing reverse proxy. Confirm upgrade/rollback instructions.
4. Review deploy/policy.hujson against the selected release's policy schema and actual enrolled identities. Start deny-by-default; permit only the designated viewer to the RU host on TCP 5650. Do not enroll any device before policy validation. Do not expose TCP 5650 on the public interface.
5. Enroll approved clients using short-lived single-use enrollment keys, delivered privately. Never commit keys or database files. Use native client installers and the custom login-server option supported by the pinned client version.
6. Confirm direct versus relayed path, normal RU authentication, and denial from unauthorized nodes. Preserve Windows RU Server until acceptance is complete.

## References

- https://headscale.net/
- https://github.com/juanfont/headscale
- https://tailscale.com/kb/

## Rollback

Keep prior service configuration and backups. Stop only the newly installed service and remove only its dedicated proxy route and firewall rules. Revoke test enrollments. Do not remove existing VEYRA or RU services.
