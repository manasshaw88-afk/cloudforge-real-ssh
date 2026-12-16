# CloudForge Real SSH — Lightweight Node.js VPS Control Panel

A lightweight, instant-start **Node.js + `ssh2`** control panel (zero Next.js / SWC build overhead) for managing real Linux VPS servers over SSH.

## Auto-Connect & Auto-Fill Features

- **Local OpenSSH Auto-Connect (`127.0.0.1:8022`)**: On devices with `sshd` + `ssh-keygen` (e.g. Termux `pkg install openssh`), CloudForge generates an Ed25519 keypair in `data/local-ssh/`, starts a loopback-only `sshd` on port `8022` (`PasswordAuthentication no`), and automatically connects on boot (or via the **Auto Local SSH** button).
- **Connect Modal Auto-Fill**:
  - **Auto-Fill Local SSH (8022)** button populates host, port, username, and generated Ed25519 key.
  - **Paste SSH Command** parser (`ssh user@host -p 22`) + quick provider presets (`Oracle Ubuntu`, `Oracle opc`, `root :22`).
- **Environment Variable Auto-Connect (Render / Cloud)**: Set `AUTO_SSH_HOST`, `AUTO_SSH_PORT`, `AUTO_SSH_USER`, and `AUTO_SSH_PASSWORD` (or `AUTO_SSH_KEY`), plus optional `AUTO_SSH_NAME`, to auto-connect your remote VPS whenever the server boots.

## Quick Start

```bash
pnpm install
pnpm start
```

Server starts at `http://127.0.0.1:3150`.
