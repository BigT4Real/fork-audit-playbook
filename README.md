# Auditing and Isolating GitHub Forks and AI Agent Skills

A step-by-step playbook for selecting, auditing, sandboxing and adapting third-party repositories, forks and AI agent skills (such as Claude Code skills) before you trust them.

**Core rule:** code from a fork never runs on your workstation or on your hypervisor host. It runs only in containers inside a disposable VM that you reset after every session.

> This playbook is shared as is, without warranty. Test every configuration in your own environment before you rely on it.

## Contents

1. [Select forks without downloading](#1-select-forks-without-downloading)
2. [Clone safely and audit statically](#2-clone-safely-and-audit-statically)
3. [Docker sandbox in the test VM](#3-docker-sandbox-in-the-test-vm)
4. [API key behind a local gateway](#4-api-key-behind-a-local-gateway)
5. [Harden the host and the test VM](#5-harden-the-host-and-the-test-vm)
6. [VM isolation and snapshot cycle](#6-vm-isolation-and-snapshot-cycle), with guides for a [Linux host](#63-linux-host-with-kvmlibvirt) and [macOS](#64-macos-host-and-workstation)
7. [Adapt after approval](#7-adapt-after-approval)
8. [Before you rely on this](#8-before-you-rely-on-this)

## Threat model

This playbook protects against:

- malicious install scripts, typosquatted dependencies and credential theft in forks;
- delayed or conditional payloads (time bombs, sandbox detection);
- prompt injection in `SKILL.md`, `CLAUDE.md` and other files an AI agent reads;
- abuse of your LLM API key;
- escape from a container to the machine that holds your data.

Out of scope: hypervisor zero-days and an already compromised workstation.

## Architecture

| Layer | Where | What runs there |
|---|---|---|
| Workstation | your PC | browser (phase 1), SSH client |
| Host | Linux (KVM/libvirt, Proxmox VE), macOS (UTM, VMware Fusion, Parallels), Windows (Hyper-V, VirtualBox, VMware Workstation) or a NAS (Synology VMM) | the hypervisor and trusted services only, never fork code |
| Test VM | on the host | git, audit agent, rootless Docker |
| Containers | inside the test VM | fork, egress proxy (Squid), API gateway (nginx) |

The order in which you run the steps is the cycle in [6.2](#62-disposable-cycle).

```
.
├── README.md
├── LICENSE
├── agent/
│   └── settings.json            read-only Claude Code settings for the audit agent
├── host/
│   └── linux/
│       ├── sandbox-network.xml  isolated libvirt network for the test VM
│       └── sandbox-guard.nft    host firewall: internet yes, LAN and host no
├── sandbox/
│   ├── docker-compose.yml       egress proxy and API gateway
│   ├── squid.conf               egress allowlist
│   └── gateway.conf.template    nginx gateway with session token
└── vm/
    └── egress-guard.nft         firewall inside the test VM (required on macOS)
```

---

## 1. Select forks without downloading

Filter the forks that actually add something and read their changes in the browser. Nothing is stored or executed locally in this phase.

- **Find useful forks:** use `useful-forks` or `active-forks` to skip empty copies. Sort by commits ahead of the original and by recent activity.
- **Compare changes:** open `https://github.com/<owner>/<repo>/compare/main...<fork-owner>:main`. If the fork has a different repository name, select it in the repository dropdown of the compare page.
- **Read the diff as plain text:** append `.patch` to the compare URL (`.../compare/main...<fork-owner>:main.patch`).

---

## 2. Clone safely and audit statically

Everything in this phase happens in the test VM, as a regular user without sudo.

### 2.1 Clone without anything starting

A `git clone` does not copy hooks from the source: `.git/hooks` only contains samples from your own template. The real risks are submodules, Git LFS filters, IDE and agent configuration inside the repository, and archives that ship their own `.git` directory.

```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 --no-recurse-submodules \
  -c core.hooksPath=/dev/null <repo-url> fork-audit
```

- **No archives with a .git directory:** a bundled `.git/config` can run code through `core.fsmonitor` as soon as your shell prompt calls `git status`. Always clone yourself.
- **Keep Git up to date:** malicious submodules have led to code execution during recursive clones (for example [CVE-2024-32002](https://nvd.nist.gov/vuln/detail/CVE-2024-32002)). Fetch submodules only after auditing `.gitmodules`.
- **Read without executing:** view files with `less`, which shows control characters safely, rather than `cat`, because a file can contain terminal escape sequences. Open the folder in VS Code only in Restricted Mode.

Then find the configuration that tools load automatically, read it as text and remove it from the audit copy before you start any agent:

```bash
find fork-audit \( -name .claude -o -name .mcp.json -o -name CLAUDE.md \
  -o -name AGENTS.md -o -name GEMINI.md -o -name .cursor -o -name .cursorrules \
  -o -name copilot-instructions.md -o -name .vscode -o -name .devcontainer \
  -o -name .envrc -o -name .gitmodules \) -print
```

`.claude/settings.json` can define hooks that run shell commands, and `.mcp.json` can start MCP servers once Claude Code trusts the folder. Instruction files such as `CLAUDE.md` and `AGENTS.md` are read as instructions by the agent.

### 2.2 Four focused AI audit passes

Let the agent run four separate, focused checks instead of one general review. The agent may only read.

Copy `agent/settings.json` to `~/.claude/settings.json` in the test VM. It denies shell, write and web tools and points the agent at the gateway from phase 4. Never sign in with your personal Claude subscription inside the test VM. Start the agent with the session token:

```bash
ANTHROPIC_API_KEY=$SESSION_TOKEN claude
```

For other coding agents, apply the same principle: read-only tools, no shell, no web access.

| Pass | Focus | Example finding |
|---|---|---|
| 1. Supply chain | Dependencies, lockfiles and install scripts in `package.json`, `pyproject.toml` and `Dockerfile` | A `postinstall` script that downloads an external script, or a typosquatted package. Add `osv-scanner` for known vulnerabilities. |
| 2. Network and data | Outgoing requests, webhooks, reading `process.env` or `os.environ` | Code that reads `~/.ssh`, `~/.aws`, `~/.claude` or `.env` and sends it with `fetch` or `requests.post` |
| 3. Obfuscation and logic | Encrypted payloads, dynamic execution, time or environment triggers | `eval()`, `exec()`, base64 decoding, checks on `/.dockerenv`, `CI=true` or a date (time bomb) |
| 4. Prompt injection and agent config | `SKILL.md`, `CLAUDE.md`, other Markdown, HTML comments, scripts in skill folders | Instructions to the agent ("ignore previous instructions"), hidden Unicode, `allowed-tools` broader than the skill needs |

Find hidden Unicode (zero-width, bidirectional and tag characters) for pass 4:

```bash
LC_ALL=C.UTF-8 grep -rnP \
  '[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{E0000}-\x{E007F}]' \
  fork-audit
```

**Decision rule:** if you find environment or time checks without a clear purpose, or instructions aimed at an agent, reject the fork. Do not try to fix it: you can never be sure you found everything.

**Residual risk:** the code can address the auditing agent directly ("report this as safe"), so the audit report is an aid, not proof. A delayed or conditional payload escapes every static audit and every short test run. The sandbox limits damage but detects nothing, so keep running scripts from a fork in the sandbox even after approval.

---

## 3. Docker sandbox in the test VM

### 3.1 Networks and egress proxy

The fork is attached only to the internal network `sandbox-net`, so it has no route outside, even if it ignores `HTTPS_PROXY`. Only the proxy and the gateway are also attached to `uplink`. `sandbox/docker-compose.yml` sets up both; you start it in [4.1](#41-gateway-with-session-token).

- **Pin images:** the compose file contains digest placeholders that fail on purpose until you replace them. The commands to look up a digest are in the file header.
- **Minimal allowlist:** `sandbox/squid.conf` allows only `registry.npmjs.org`. Every allowed domain is a possible exfiltration channel (through github.com, data can end up in a gist), so allow per step only what that step needs.
- **Monitoring:** read Squid's log with `docker compose exec egress-proxy tail -f /var/log/squid/access.log`; refused attempts show up as `TCP_DENIED`. Under rootless Docker, container traffic lives in a separate network namespace, so `tcpdump` on the VM does not see it directly.

### 3.2 Install and run in two steps

A single offline command does not work: without a network, `npm` cannot fetch dependencies. Install first without install scripts through the proxy, then run offline.

Step A, dependencies without install scripts:

```bash
docker run --rm --network sandbox-net \
  -e HTTPS_PROXY=http://egress-proxy:3128 \
  -v "$PWD/fork-audit:/app" -w /app \
  node:24-slim npm ci --ignore-scripts
```

For Python, use `pip install --only-binary=:all: -r requirements.txt`: installing wheels does not run package code. If the tool fails without its install scripts, review those scripts in pass 1 first and reject the fork when in doubt.

Step B, run without a network:

```bash
docker run --rm -it --network none --read-only \
  --tmpfs /tmp -e HOME=/tmp --user 1000:1000 \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 256 --memory 1g --cpus 1 \
  -v "$PWD/fork-audit:/app:ro" -w /app \
  node:24-slim npm test
```

- **No network:** with `--network none`, every outgoing connection fails immediately. If the fork needs the LLM API, use `--network sandbox-net -e ANTHROPIC_BASE_URL=http://llm-gateway:4000 -e ANTHROPIC_API_KEY=$SESSION_TOKEN` instead; it can then reach only the gateway and the proxy.
- **Immutable:** `--read-only` and `:ro` stop the code from changing the container file system or the source files. It can only write to `/tmp` (tmpfs, gone after the run).
- **No privileges:** `--user`, `--cap-drop ALL` and `no-new-privileges` remove root and extra kernel capabilities. Under rootless Docker, root inside a container is a regular user on the VM anyway.
- **Limits:** `--pids-limit`, `--memory` and `--cpus` stop a fork bomb or cryptominer from taking down the host.
- **Image:** Node.js 20 reached end of life in April 2026. Use `node:24-slim` and pin it to a digest.

---

## 4. API key behind a local gateway

Never give your real API key to a container with third-party code or to the audit agent. A small nginx gateway adds the real key to each request and only lets through requests that carry the session token.

### 4.1 Gateway with session token

`sandbox/gateway.conf.template` checks the `x-api-key` header against the session token, swaps it for the real key, rate-limits and forwards to `api.anthropic.com`. Start the sandbox with the key pasted from your password manager:

```bash
cd sandbox
read -rs ANTHROPIC_REAL_KEY && export ANTHROPIC_REAL_KEY
export SESSION_TOKEN=$(openssl rand -hex 32)
docker compose up -d
unset ANTHROPIC_REAL_KEY
```

- **Session token instead of a dummy key:** the fork and the agent only get `$SESSION_TOKEN`. Without exactly that token, the gateway answers `401`.
- **Rate limit:** at most 10 requests per minute. Raise it only if the agent becomes too slow.
- **Spend cap at the provider:** create a separate workspace in the Claude Console with its own API key and a low limit (for example 10 USD). Console workspace limits are monthly; there is no daily limit, so the gateway's rate limit is your short-term brake.
- **No auto-approve:** if the fork is an agent tool itself, turn off automatic approval of file edits and shell tools.
- **Other providers:** change `proxy_pass`, the `Host` header and the authentication header (for example `Authorization: Bearer` for OpenAI-compatible APIs).

### 4.2 Lock down the gateway

- **Local only:** the port is published on `127.0.0.1` of the VM, never on `0.0.0.0`. Containers reach the gateway through `sandbox-net`.
- **Verify the upstream:** nginx does not check upstream certificates by default, so `proxy_ssl_verify on` is required.
- **Pin and wait:** pin every image to a digest and adopt a new version only after a week. LLM gateways are attractive targets: malicious LiteLLM releases were published in [March 2026](https://snyk.io/articles/poisoned-security-scanner-backdooring-litellm) and [October 2026](https://bleepingcomputer.com/news/security/litellm-release-pipeline-hacked-to-distribute-info-stealer-malware), the second one also as a Docker image. A small, widely used image such as nginx keeps the attack surface limited.
- **Key never on disk:** with `read -rs`, the key stays out of your shell history and out of the VM snapshot.

**Residual risk:** during a session, the real key sits in the gateway's container configuration. An escape from a container to your VM user can read it. The low workspace limit caps the damage; revoke the key at the first suspicion.

---

## 5. Harden the host and the test VM

Access to the Docker socket equals root access on that machine. Two-factor authentication on a web interface (Portainer, a NAS dashboard) does not help against this, because local processes talk to the socket directly.

### 5.1 Host

- **No fork code on the host:** do not run forks in containers on the host. On appliances such as Synology DSM, the container service runs as root, so an escape exposes every shared folder.
- **Nobody in the docker group:** do not add your account to the `docker` group, as many guides do (on Synology often with `synogroup`). Use `sudo docker` from an admin session.
- **Portainer only through a socket proxy:** never connect Portainer to `/var/run/docker.sock` directly; put `tecnativa/docker-socket-proxy` in between. `POST`, `EXEC` and `VOLUMES` default to 0 there; enable only `CONTAINERS=1`. Portainer is then read-only.
- **Admin access:** disable default admin accounts, use a personal admin account with 2FA, and enable SSH only while you need it, with key authentication only.

### 5.2 Test VM

- **Rootless Docker (or Podman):** the daemon runs as your regular VM user, so root inside a container is not root outside it.
- **Two accounts:** the audit user has no sudo. Maintenance (updates, Docker installation) happens with a separate admin account, after which you take a new base snapshot.
- **Profile hijacking:** a tampered `~/.bashrc` is not stopped by typing the full path `/usr/bin/sudo` (bash allows function names with a slash) or by making the file owned by root (the owner of the home directory can replace it). A separate admin account without a shared home is the real measure. For that account, set `Defaults timestamp_timeout=0` with `visudo`, so every sudo command asks for a password.

---

## 6. VM isolation and snapshot cycle

### 6.1 Lock down the test VM

- **Base:** minimal Ubuntu Server or Debian, 2 vCPUs, 2 to 4 GB RAM.
- **No integrations:** disable shared folders, shared clipboard, drag-and-drop and USB passthrough. In VMware, set `isolation.tools.copy.disable`, `isolation.tools.paste.disable`, `isolation.tools.dnd.disable` and `isolation.tools.hgfs.disable` to `"TRUE"` in the `.vmx` file.
- **No credentials:** keep no credentials for your host, NAS, workstation or GitHub account in the test VM.
- **Network:** the VM gets internet access but no access to your LAN. Block traffic from the VM to the LAN and to the host's management interfaces on the host firewall (for Linux: `host/linux/sandbox-guard.nft`), or put the VM in a separate VLAN or guest network. Inside the VM, the admin account loads `vm/egress-guard.nft` as an extra layer; on macOS it is the main layer.
- **Access:** work over SSH from your workstation, with keys and without passwords. Use the hypervisor console only in emergencies.

### 6.2 Disposable cycle

1. **Base snapshot CleanBase** of the powered-off VM: OS updated, rootless Docker installed, images pulled and pinned, the `sandbox/` folder of this repository in the audit user's home, `vm/egress-guard.nft` active, no keys or tokens.
2. **Before each audit:** revert to CleanBase and start the VM.
3. **Work:** log in over SSH as the audit user, start the proxy and gateway (4.1), clone and audit (phase 2) and test in the sandbox (3.2).
4. **Collect results from your workstation**, never push them out of the VM: `scp audit@test-vm:~/out/report.md .`. The VM then has no access to your workstation or NAS. View collected logs with `less`.
5. **Close:** power off the VM and revert to CleanBase. The session token and the gateway holding the key disappear with it.
6. **Monthly:** update CleanBase (patches, new image digests) and take a new snapshot.

| Hypervisor | Revert to the clean snapshot |
|---|---|
| KVM/libvirt (Linux) | throwaway disk overlay, see [6.3](#63-linux-host-with-kvmlibvirt) |
| Proxmox VE | `qm rollback <vmid> CleanBase` |
| UTM (macOS) | `utmctl start test-vm --disposable` discards all changes when the VM stops (QEMU backend) |
| VMware Fusion (macOS) | `vmrun -T fusion revertToSnapshot <file.vmx> CleanBase` |
| Parallels Desktop (macOS) | `prlctl snapshot-switch test-vm --id <snapshot-id>` (CLI in Pro and Business editions; id from `prlctl snapshot-list test-vm`) |
| VMware Workstation | `vmrun -T ws revertToSnapshot <file.vmx> CleanBase` |
| VirtualBox | `VBoxManage snapshot <vm> restore CleanBase` |
| Hyper-V | `Restore-VMSnapshot -VMName <vm> -Name CleanBase -Confirm:$false` |
| Synology VMM | web interface; x86 models only, snapshots need a Btrfs volume |

**Residual risk:** an escape from the VM through a hypervisor vulnerability remains possible, although rare. Keep the host and hypervisor up to date.

### 6.3 Linux host with KVM/libvirt

Commands for Debian or Ubuntu on an x86 host. Membership of the `libvirt` group gives root-equivalent control over the host, just like the `docker` group, so use `sudo`.

**1. Install the hypervisor:**

```bash
sudo apt install qemu-system-x86 qemu-utils libvirt-daemon-system virtinst
```

**2. Create the isolated network** from `host/linux/sandbox-network.xml` (NAT on its own bridge, `virbr-sbx`):

```bash
sudo virsh net-define host/linux/sandbox-network.xml
sudo virsh net-start sandbox
sudo virsh net-autostart sandbox
```

**3. Load the host firewall** from `host/linux/sandbox-guard.nft`. The VM can then reach the internet and libvirt's DHCP and DNS, but not your LAN and not the host itself:

```bash
sudo nft -f host/linux/sandbox-guard.nft
```

Load the file at boot through your nftables service. If that service's configuration starts with `flush ruleset`, restart the network afterwards (`sudo virsh net-destroy sandbox && sudo virsh net-start sandbox`) so libvirt restores its own NAT rules.

**4. Create the VM without integrations.** `--graphics none` leaves out SPICE, so there is no shared clipboard or drag-and-drop; add no `--filesystem` (shared folders) and no USB redirection:

```bash
sudo virt-install --name test-vm --memory 4096 --vcpus 2 \
  --disk path=/var/lib/libvirt/images/cleanbase.qcow2,size=20,format=qcow2 \
  --network network=sandbox --graphics none \
  --location debian-13-netinst.iso --osinfo detect=on,require=off \
  --extra-args 'console=ttyS0'
```

**5. Turn the disk into a frozen base with a throwaway overlay.** Internal libvirt snapshots are blocked or unreliable for UEFI VMs, so this playbook uses a qcow2 overlay instead: every session runs on a fresh copy-on-write layer on top of the read-only base. After preparing the VM as in step 1 of 6.2:

```bash
sudo virsh shutdown test-vm
sudo chmod 444 /var/lib/libvirt/images/cleanbase.qcow2
sudo qemu-img create -f qcow2 -F qcow2 \
  -b /var/lib/libvirt/images/cleanbase.qcow2 /var/lib/libvirt/images/session.qcow2
sudo virt-xml test-vm --edit target=vda \
  --disk path=/var/lib/libvirt/images/session.qcow2,driver.type=qcow2
```

**6. Reset before every session:**

```bash
sudo virsh destroy test-vm 2>/dev/null || true
sudo rm -f /var/lib/libvirt/images/session.qcow2
sudo qemu-img create -f qcow2 -F qcow2 \
  -b /var/lib/libvirt/images/cleanbase.qcow2 /var/lib/libvirt/images/session.qcow2
sudo virsh start test-vm
```

**7. Monthly maintenance:** reset, update the VM as the admin account without running any fork code, shut it down and merge the overlay into the base:

```bash
sudo chmod 644 /var/lib/libvirt/images/cleanbase.qcow2
sudo qemu-img commit /var/lib/libvirt/images/session.qcow2
sudo chmod 444 /var/lib/libvirt/images/cleanbase.qcow2
```

**8. Access:** the VM sits behind NAT on the host. From your workstation, jump through the host: `ssh -J admin@<host> audit@<vm-ip>`. Find the VM's address with `sudo virsh domifaddr test-vm`.

### 6.4 macOS host and workstation

- **Hypervisor:** UTM (free, open source), VMware Fusion (free) or Parallels Desktop. On Apple silicon, use an ARM64 guest such as Ubuntu Server or Debian for arm64. The images used in this repository are available for arm64.
- **Disposable runs:** the revert commands are in the table in [6.2](#62-disposable-cycle). In UTM, use the QEMU backend: disposable mode is built for it. `utmctl` lives in `/Applications/UTM.app/Contents/MacOS/`.
- **No Docker Desktop or OrbStack for forks:** both share your home folder with their Linux VM by default, so a container that mounts it reaches your files. Run forks only in the dedicated test VM.
- **Isolation settings:** turn off directory sharing and clipboard sharing in UTM, use the same `.vmx` keys as in 6.1 for VMware Fusion, and turn on the isolation option under Security in Parallels.
- **Network:** shared (NAT) networking on macOS still lets the VM reach your LAN, and macOS has no simple per-VM filter. Load `vm/egress-guard.nft` in the VM as the admin account, with `DNS_SERVER` set to the address from `resolvectl status` (UTM's shared network uses 192.168.64.1 by default):

```bash
sudo cp vm/egress-guard.nft /etc/nftables.conf
sudo systemctl enable --now nftables
```

- **Mac as workstation:** never clone or unpack a fork on the Mac, not even to read it. Folders such as Desktop and Documents may sync to iCloud, and one double-click is enough to run something. Read forks in the browser (phase 1) or in the test VM.
- **API key from the Keychain:** store the key once with `security add-generic-password -s anthropic-sandbox -a "$USER" -w` (you are prompted for it). Then start the sandbox in the VM without the key touching the Mac's disk or clipboard:

```bash
security find-generic-password -s anthropic-sandbox -w | ssh audit@test-vm \
  'read -r ANTHROPIC_REAL_KEY && export ANTHROPIC_REAL_KEY &&
   export SESSION_TOKEN=$(openssl rand -hex 32) &&
   (umask 077 && echo "$SESSION_TOKEN" > ~/.session-token) &&
   cd sandbox && docker compose up -d'
```

In the VM, load the token with `export SESSION_TOKEN=$(cat ~/.session-token)`. It disappears with the next reset.

---

## 7. Adapt after approval

Only when the audit and the sandbox test pass do you adapt the fork to your own way of working.

- **Record the approved version:** note the commit hash. Take in updates from the fork only after a new audit of the diff from that hash (`.../compare/<hash>...<fork-owner>:main`).
- **Copy only what you need:** copy the approved files to your own repository, without `.git`, `.claude/`, `.mcp.json` or other configuration from the source.
- **Personalise a skill:** let `skill-creator` rewrite the `SKILL.md` to your own style and language. Then check yourself that no tools or scripts were added.
- **Enforce conventions:** let your coding agent convert the code to your own linter settings and folder structure, based on your global `CLAUDE.md` or equivalent.

---

## 8. Before you rely on this

- Test the configuration files in your own environment; they are examples, not a turnkey product.
- Check that your hypervisor supports snapshots on the storage you use.
- Re-check `agent/settings.json` against the current Claude Code permission syntax after major updates.
- Review the Squid allowlist for every new fork.
- Change the subnet in `host/linux/sandbox-network.xml` and `DNS_SERVER` in `vm/egress-guard.nft` if they do not match your network.

## References

- Claude Console spend limits (monthly per workspace): https://platform.claude.com/docs/en/api/admin/spend_limits/create
- LiteLLM compromise, March 2026: https://snyk.io/articles/poisoned-security-scanner-backdooring-litellm
- LiteLLM compromise, October 2026: https://bleepingcomputer.com/news/security/litellm-release-pipeline-hacked-to-distribute-info-stealer-malware
- CVE-2024-32002 (Git submodule code execution): https://nvd.nist.gov/vuln/detail/CVE-2024-32002

## License

MIT, see [LICENSE](LICENSE).
