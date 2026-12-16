# CloudForge Real SSH — Lightweight Node.js VPS Control Panel

A lightweight, instant-start **Node.js + `ssh2`** control panel (zero Next.js / SWC build overhead) for managing real Linux VPS servers over SSH.

## Quick Start

```bash
pnpm install
pnpm start
```

Server starts in ~0.1s at `http://127.0.0.1:3150`.

## Pull Directly into Termux (without `/sdcard` permission issues)

While the server is running at `http://127.0.0.1:3150`, run in Termux:

```bash
mkdir -p ~/free-vps-cloud && cd ~/free-vps-cloud
curl -sL http://127.0.0.1:3150/api/export.tar.gz | tar -xz
pnpm install
pnpm start
```
