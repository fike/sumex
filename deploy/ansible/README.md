# Sumex Ansible Operational Playbook

Automates idempotent host provisioning, systemd user services, persistent Firecracker microVM assets, periodic CAS garbage collection, and GitHub branch rulesets for `bogano`.

## What it manages
- **OS & Linger (`os`, `linger`):** adds the service user to `kvm` and enables `loginctl enable-linger` so user services persist across reboots.
- **Persistent Firecracker Assets (`firecracker`):** promotes `/tmp/sumex-bench/fc/*` (or downloads Firecracker release binaries + builds `rootfs.ext4`) into `~/.local/share/sumex/fc/`.
- **Build & Systemd User Units (`build`, `systemd`, `verify`):** compiles `sumex-server --release`, renders `sumex-server` (`:8080`) and `sumex-server-eris` (`:8082`) with GitHub App JWT auth and hourly CAS GC (`--gc-interval-secs 3600`), restarts only on unit/binary change, and verifies `/healthz` + `/github/status` (`auth_mode == "github_app"`).
- **GitHub Branch Ruleset (`github`):** configures `sumex-main-protection` requiring `Sumex CI` on `main` (skips cleanly with a clear notice on private GitHub Free repositories).

## Usage

```bash
cd deploy/ansible

# Full idempotent run
ansible-playbook site.yml

# Run specific section only
ansible-playbook site.yml --tags systemd,verify
ansible-playbook site.yml --tags github
```

> Prerequisite: place the GitHub App private key PEM at `~/.config/sumex/github-app.pem` (mode `0600`).
