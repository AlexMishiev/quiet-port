# Тихий порт · contributor harness

- This is a local owner-operated gateway. Keep admin and TCP forwards bound to Windows loopback in Compose. Do not add Windows services, scripts, DPAPI, registry changes or portproxy rules.
- All routing stays in the Linux container. A rule for profile A must never use profile B or fall back to the direct interface. When a tunnel disconnects/changes or the vault locks, close affected established sessions too.
- Preserve VPN authentication. Codes are user-supplied once, never cached, logged or persisted. Never ingest a customer's real profiles, targets or credentials into tests or GitHub. The isolated fixture uses synthetic keys per test run.
- Changes to VPN, vault or routing must pass the harness from README. For UI changes, open the local page and exercise create/unlock, rule editing and OTP presentation. Do not publish the admin page remotely.
- Source map: `quiet_port/vpn.py` OpenVPN, `quiet_port/main.py` management and data plane, `quiet_port/vault.py` persistence, `static/` web UI. CI entry point: `.github/workflows/harness.yml`.
- Repository host is GitHub. Keep the repository private unless the owner directs otherwise.
