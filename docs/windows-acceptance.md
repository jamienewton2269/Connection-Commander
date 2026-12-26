# Windows development build acceptance

Verified source commit: f0844da6f6f3dea5dcac3fd8a8c0f27f1f283b26.
GitHub Actions run: https://github.com/jamienewton2269/Connection-Commander/actions/runs/51977340742
Artifact ID: 17923895674.
Archive SHA-256 reported by GitHub: 7b15d1e90e6f5391463e791d28705a3aeff427eb8b5cfaae91507c675eef1d0e.

Windows and Linux regression suites passed (37 tests each). Packaging passed. This is an unsigned development build, not a commissioned release.

## Desktop acceptance

1. Download and extract the artifact from the verified run. Verify the archive hash before extracting.
2. Launch ConnectionCommander.exe as a normal user on an authorised test PC.
3. Confirm the window appears, remains responsive when the network client is missing or logged out, and closes normally.
4. Verify local inventory persistence and diagnostic rotation. Do not enter credentials into the inventory.
5. With an approved enrolled client, verify status refresh and SSH/RDP profile persistence.
6. Verify Remote Utilities manual direct Viewer handoff against an authorised test host.
7. Record direct and relayed transport separately; a successful TCP probe is not proof of encryption.
8. Confirm no public Host port or firewall policy was changed.

Do not disable endpoint security or weaken enrollment to complete testing. Record failures and retain the existing remote access path.
