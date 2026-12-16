import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import zlib from "node:zlib";
import {
  createInitialRecord,
  deleteServerRecord,
  encryptSecret,
  getServerRecord,
  listServerProfiles,
  makeServerId,
  makeServerLog,
  saveNewServer,
  updateServerState,
} from "./lib/store.mjs";
import {
  probeServerFull,
  REAL_DOCKER_STACKS,
  runServerCommand,
  shellEscape,
  testAndProbeDirect,
} from "./lib/ssh.mjs";
import {
  autoConnectLocalSsh,
  getLocalSshCapabilities,
  prepareLocalSshForAutofill,
  runBootAutoConnect,
} from "./lib/local-ssh.mjs";

const PORT = Number(process.env.PORT || 3150);
const ROOT_DIR = process.cwd();
const CWD_MARKER = "__CLOUDFORGE_CWD__";
const SAFE_IDENTIFIER = /^[a-zA-Z0-9_.-]+$/;
const SAFE_IMAGE = /^[a-zA-Z0-9_./:-]+$/;

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

async function readJsonBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 1024 * 1024) throw new Error("Request body too large");
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

function buildTarHeader(relPath, size, mode = 0o644) {
  const buf = Buffer.alloc(512, 0);
  const name = relPath.slice(0, 100);
  buf.write(name, 0, "utf8");
  buf.write(mode.toString(8).padStart(7, "0") + "\0", 100, "ascii");
  buf.write("0000000\0", 108, "ascii");
  buf.write("0000000\0", 116, "ascii");
  buf.write(size.toString(8).padStart(11, "0") + "\0", 124, "ascii");
  const mtime = Math.floor(Date.now() / 1000);
  buf.write(mtime.toString(8).padStart(11, "0") + "\0", 136, "ascii");
  buf.fill(0x20, 148, 156);
  buf.write("0", 156, "ascii");
  buf.write("ustar\0", 257, "ascii");
  buf.write("00", 263, "ascii");
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += buf[i];
  buf.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, "ascii");
  return buf;
}

async function createSourceTarGz() {
  const files = [
    "package.json",
    "pnpm-workspace.yaml",
    "pnpm-lock.yaml",
    "render.yaml",
    ".gitignore",
    "server.mjs",
    "README.md",
    "lib/store.mjs",
    "lib/ssh.mjs",
    "lib/local-ssh.mjs",
    "public/index.html",
  ];
  const parts = [];
  for (const rel of files) {
    const content = await fs.readFile(path.join(ROOT_DIR, rel));
    parts.push(buildTarHeader(rel, content.length, 0o644));
    parts.push(content);
    const rem = content.length % 512;
    if (rem) parts.push(Buffer.alloc(512 - rem, 0));
  }
  parts.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(parts));
}

async function handleApi(req, res, pathname) {
  // Health endpoint with CORS for Android APK WebView
  if (pathname === "/api/health") {
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
    };
    if (req.method === "OPTIONS") {
      res.writeHead(204, cors);
      res.end();
      return;
    }
    return sendJson(res, 200, { ok: true, service: "cloudforge-real-ssh" }, cors);
  }

  if (pathname === "/api/export.tar.gz" && req.method === "GET") {
    const tgz = await createSourceTarGz();
    res.writeHead(200, {
      "Content-Type": "application/gzip",
      "Content-Disposition": 'attachment; filename="cloudforge-real-ssh.tar.gz"',
      "Content-Length": tgz.length,
    });
    res.end(tgz);
    return;
  }

  if (pathname === "/api/stacks" && req.method === "GET") {
    return sendJson(res, 200, { stacks: REAL_DOCKER_STACKS });
  }

  if (pathname === "/api/local-ssh/info" && req.method === "GET") {
    const info = await getLocalSshCapabilities();
    return sendJson(res, 200, info);
  }

  if (pathname === "/api/local-ssh/prepare" && req.method === "POST") {
    try {
      const prepared = await prepareLocalSshForAutofill();
      return sendJson(res, 200, prepared);
    } catch (err) {
      return sendJson(res, 400, {
        error:
          err instanceof Error ? err.message : "Local SSH preparation failed",
      });
    }
  }

  if (pathname === "/api/local-ssh/autoconnect" && req.method === "POST") {
    try {
      const result = await autoConnectLocalSsh();
      return sendJson(res, result.created ? 201 : 200, result);
    } catch (err) {
      return sendJson(res, 400, {
        error:
          err instanceof Error ? err.message : "Local SSH auto-connect failed",
      });
    }
  }

  // GET / POST /api/servers
  if (pathname === "/api/servers") {
    if (req.method === "GET") {
      const servers = await listServerProfiles();
      return sendJson(res, 200, { servers });
    }
    if (req.method === "POST") {
      try {
        const body = await readJsonBody(req);
        const name = String(body.name || "").trim();
        const host = String(body.host || "").trim();
        const port = Number(body.port || 22);
        const username = String(body.username || "").trim();
        const authType =
          body.authType === "privateKey" ? "privateKey" : "password";

        if (!name || !host || !username) {
          return sendJson(res, 400, {
            error: "Name, host/IP, and SSH username are required.",
          });
        }
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          return sendJson(res, 400, {
            error: "SSH port must be between 1 and 65535.",
          });
        }
        const secret =
          authType === "password"
            ? String(body.password || "")
            : String(body.privateKey || "");
        if (!secret.trim()) {
          return sendJson(res, 400, {
            error:
              authType === "password"
                ? "SSH password is required."
                : "SSH private key is required.",
          });
        }

        const telemetry = await testAndProbeDirect({
          host,
          port,
          username,
          ...(authType === "password"
            ? { password: secret }
            : {
                privateKey: secret,
                ...(body.passphrase ? { passphrase: String(body.passphrase) } : {}),
              }),
        });

        const encryptedSecret = await encryptSecret(secret);
        const encryptedPassphrase = body.passphrase
          ? await encryptSecret(String(body.passphrase))
          : undefined;

        const record = createInitialRecord({
          id: makeServerId(),
          name,
          host,
          port,
          username,
          credentials: {
            authType,
            encryptedSecret,
            ...(encryptedPassphrase ? { encryptedPassphrase } : {}),
          },
          telemetry,
        });

        await saveNewServer(record);
        const { credentials: _ignored, ...publicServer } = record;
        return sendJson(res, 201, { server: publicServer });
      } catch (err) {
        return sendJson(res, 400, {
          error:
            err instanceof Error
              ? err.message
              : "SSH handshake failed. Verify host, port, and credentials.",
        });
      }
    }
  }

  // /api/servers/:id/terminal
  const termMatch = pathname.match(/^\/api\/servers\/([^/]+)\/terminal$/);
  if (termMatch && req.method === "POST") {
    const id = decodeURIComponent(termMatch[1]);
    const record = await getServerRecord(id);
    if (!record) return sendJson(res, 404, { error: "Server not found" });

    try {
      const body = await readJsonBody(req);
      const rawCommand = String(body.command || "").trim();
      const currentCwd = String(body.cwd || "").trim();
      if (!rawCommand) {
        return sendJson(res, 400, { error: "Command cannot be empty" });
      }

      const wrapped = currentCwd
        ? `cd ${shellEscape(currentCwd)} 2>/dev/null || cd ~; ${rawCommand}; __cf_rc=$?; printf "\\n${CWD_MARKER}%s\\n" "$(pwd)"; exit $__cf_rc`
        : `${rawCommand}; __cf_rc=$?; printf "\\n${CWD_MARKER}%s\\n" "$(pwd)"; exit $__cf_rc`;

      const result = await runServerCommand(record, wrapped, 30000);
      let nextCwd = currentCwd || "~";
      let cleanStdout = result.stdout;
      const markerIdx = result.stdout.lastIndexOf(CWD_MARKER);
      if (markerIdx !== -1) {
        const after = result.stdout.slice(markerIdx + CWD_MARKER.length).trim();
        if (after) nextCwd = after.split(/\r?\n/)[0].trim();
        cleanStdout = result.stdout.slice(0, markerIdx).replace(/\n$/, "");
      }

      await updateServerState(id, (curr) => ({
        ...curr,
        logs: [
          makeServerLog(
            rawCommand,
            result.exitCode,
            `SSH exec (${result.durationMs}ms, exit ${result.exitCode})`
          ),
          ...curr.logs,
        ].slice(0, 30),
      }));

      return sendJson(res, 200, {
        stdout: cleanStdout,
        stderr: result.stderr,
        exitCode: result.exitCode,
        cwd: nextCwd,
        durationMs: result.durationMs,
      });
    } catch (err) {
      return sendJson(res, 400, {
        error: err instanceof Error ? err.message : "SSH execution failed",
      });
    }
  }

  // /api/servers/:id
  const srvMatch = pathname.match(/^\/api\/servers\/([^/]+)$/);
  if (srvMatch) {
    const id = decodeURIComponent(srvMatch[1]);
    const record = await getServerRecord(id);
    if (!record) return sendJson(res, 404, { error: "Server not found" });

    if (req.method === "GET") {
      try {
        const live = await probeServerFull(record);
        const updated = await updateServerState(id, (curr) => ({
          ...curr,
          online: true,
          lastError: null,
          telemetry: live.telemetry,
        }));
        return sendJson(res, 200, {
          server: updated,
          containers: live.containers,
          ports: live.ports,
          processes: live.processes,
          firewall: live.firewall,
        });
      } catch (err) {
        const message =
          err instanceof Error ? err.message : "Failed to probe server";
        const updated = await updateServerState(id, (curr) => ({
          ...curr,
          online: false,
          lastError: message,
          logs: [
            makeServerLog("ssh probe", 1, `Unreachable: ${message}`),
            ...curr.logs,
          ].slice(0, 30),
        }));
        return sendJson(res, 200, {
          server: updated,
          containers: [],
          ports: [],
          processes: [],
          firewall: {
            available: false,
            active: false,
            rawStatus: message,
            rules: [],
          },
        });
      }
    }

    if (req.method === "PATCH") {
      try {
        const body = await readJsonBody(req);
        let command = "";
        let summaryPrefix = "";

        if (body.action === "docker_action") {
          if (
            !["start", "stop", "restart", "rm"].includes(body.op) ||
            !SAFE_IDENTIFIER.test(body.containerId || "")
          ) {
            return sendJson(res, 400, {
              error: "Invalid Docker container identifier or operation.",
            });
          }
          const flag = body.op === "rm" ? "rm -f" : body.op;
          command = `docker ${flag} ${shellEscape(body.containerId)}`;
          summaryPrefix = `docker ${body.op} ${body.containerId}`;
        } else if (body.action === "deploy_stack") {
          const hostPort = Number(body.hostPort);
          if (!Number.isInteger(hostPort) || hostPort < 1 || hostPort > 65535) {
            return sendJson(res, 400, {
              error: "Host port must be between 1 and 65535.",
            });
          }
          if (body.templateId) {
            const tpl = REAL_DOCKER_STACKS.find(
              (t) => t.id === body.templateId
            );
            if (!tpl) {
              return sendJson(res, 400, {
                error: "Unknown Docker stack template.",
              });
            }
            const cname = `${tpl.containerName}-${hostPort}`;
            const envArgs = tpl.envFlags.map(shellEscape).join(" ");
            command = `docker run -d --name ${shellEscape(cname)} -p ${hostPort}:${tpl.internalPort} --restart unless-stopped ${envArgs} ${shellEscape(tpl.image)}`;
            summaryPrefix = `Deploy ${tpl.name} on :${hostPort}`;
          } else {
            const image = String(body.customImage || "").trim();
            const cname = String(
              body.containerName || `cf-app-${hostPort}`
            ).trim();
            const internalPort = Number(body.internalPort || hostPort);
            if (
              !SAFE_IMAGE.test(image) ||
              !SAFE_IDENTIFIER.test(cname) ||
              !Number.isInteger(internalPort) ||
              internalPort < 1 ||
              internalPort > 65535
            ) {
              return sendJson(res, 400, {
                error: "Invalid Docker image, container name, or port.",
              });
            }
            command = `docker run -d --name ${shellEscape(cname)} -p ${hostPort}:${internalPort} --restart unless-stopped ${shellEscape(image)}`;
            summaryPrefix = `Deploy ${image} (${cname}) on :${hostPort}`;
          }
        } else if (body.action === "ufw_allow") {
          const port = Number(body.port);
          const proto = body.protocol === "udp" ? "udp" : "tcp";
          if (!Number.isInteger(port) || port < 1 || port > 65535) {
            return sendJson(res, 400, {
              error: "Port must be between 1 and 65535.",
            });
          }
          command = `if [ "$(id -u)" -eq 0 ]; then ufw allow ${port}/${proto}; else sudo -n ufw allow ${port}/${proto}; fi`;
          summaryPrefix = `ufw allow ${port}/${proto}`;
        } else if (body.action === "ufw_delete") {
          if (!/^\d+$/.test(String(body.ruleNumber || ""))) {
            return sendJson(res, 400, { error: "Invalid UFW rule number." });
          }
          command = `if [ "$(id -u)" -eq 0 ]; then ufw --force delete ${body.ruleNumber}; else sudo -n ufw --force delete ${body.ruleNumber}; fi`;
          summaryPrefix = `ufw delete rule #${body.ruleNumber}`;
        } else if (body.action === "reboot") {
          command = `if [ "$(id -u)" -eq 0 ]; then reboot; else sudo -n reboot; fi`;
          summaryPrefix = "Server reboot requested";
        } else {
          return sendJson(res, 400, { error: "Unsupported action" });
        }

        const result = await runServerCommand(record, command, 45000);
        const output = (
          result.stdout ||
          result.stderr ||
          "(no output)"
        ).trim();

        await updateServerState(id, (curr) => ({
          ...curr,
          logs: [
            makeServerLog(
              command,
              result.exitCode,
              `${summaryPrefix}: ${output.slice(0, 140)}`
            ),
            ...curr.logs,
          ].slice(0, 30),
        }));

        if (result.exitCode !== 0) {
          return sendJson(res, 400, {
            error:
              output || `Remote command exited with code ${result.exitCode}`,
            commandResult: result,
          });
        }
        return sendJson(res, 200, { ok: true, commandResult: result });
      } catch (err) {
        return sendJson(res, 400, {
          error: err instanceof Error ? err.message : "Remote action failed",
        });
      }
    }

    if (req.method === "DELETE") {
      const deleted = await deleteServerRecord(id);
      if (!deleted) return sendJson(res, 404, { error: "Server not found" });
      return sendJson(res, 200, { deleted: true });
    }
  }

  return sendJson(res, 404, { error: "Not found" });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", `http://127.0.0.1:${PORT}`);
    if (url.pathname.startsWith("/api/")) {
      await handleApi(req, res, url.pathname);
      return;
    }

    if (url.pathname === "/" || url.pathname === "/index.html") {
      const html = await fs.readFile(
        path.join(ROOT_DIR, "public", "index.html"),
        "utf8"
      );
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(html);
      return;
    }

    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not found");
  } catch (err) {
    sendJson(res, 500, {
      error: err instanceof Error ? err.message : "Internal server error",
    });
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`CloudForge Real SSH running at http://127.0.0.1:${PORT}`);
  runBootAutoConnect().catch((err) => {
    console.warn("[auto-connect] boot error:", err);
  });
});
