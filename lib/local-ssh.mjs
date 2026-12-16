import fs from "node:fs/promises";
import path from "node:path";
import net from "node:net";
import os from "node:os";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import {
  createInitialRecord,
  encryptSecret,
  getServerRecord,
  listServerProfiles,
  makeServerId,
  makeServerLog,
  saveNewServer,
  updateServerState,
} from "./store.mjs";
import { testAndProbeDirect } from "./ssh.mjs";

const execFileAsync = promisify(execFile);

const DATA_DIR = path.join(process.cwd(), "data");
const LOCAL_SSH_DIR = path.join(DATA_DIR, "local-ssh");
const CLIENT_KEY_PATH = path.join(LOCAL_SSH_DIR, "id_ed25519");
const CLIENT_PUB_PATH = path.join(LOCAL_SSH_DIR, "id_ed25519.pub");
const HOST_KEY_PATH = path.join(LOCAL_SSH_DIR, "ssh_host_ed25519_key");
const CONFIG_PATH = path.join(LOCAL_SSH_DIR, "sshd_config");
const PID_PATH = path.join(LOCAL_SSH_DIR, "sshd.pid");
const LOG_PATH = path.join(LOCAL_SSH_DIR, "sshd.log");
export const LOCAL_SSH_PORT = Number(process.env.LOCAL_SSH_PORT || 8022);

function isPortOpen(host, port, timeoutMs = 800) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const done = (ok) => {
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs);
    socket.on("connect", () => done(true));
    socket.on("timeout", () => done(false));
    socket.on("error", () => done(false));
  });
}

async function hasBinary(bin) {
  try {
    await execFileAsync("which", [bin]);
    return true;
  } catch {
    return false;
  }
}

export async function getLocalSshCapabilities() {
  const [hasSshd, hasKeygen, portOpen] = await Promise.all([
    hasBinary("sshd"),
    hasBinary("ssh-keygen"),
    isPortOpen("127.0.0.1", LOCAL_SSH_PORT),
  ]);
  const username = os.userInfo().username || process.env.USER || "u0_a239";
  return {
    available: hasSshd && hasKeygen,
    hasSshd,
    hasKeygen,
    listening: portOpen,
    host: "127.0.0.1",
    port: LOCAL_SSH_PORT,
    username,
  };
}

export async function prepareLocalSshForAutofill() {
  const local = await ensureLocalSshdRunning();
  return {
    name: "Local Device SSH (8022)",
    host: local.host,
    port: local.port,
    username: local.username,
    authType: "privateKey",
    privateKey: local.privateKey,
  };
}

async function ensureLocalKeypair() {
  await fs.mkdir(LOCAL_SSH_DIR, { recursive: true, mode: 0o700 });
  try {
    await fs.access(CLIENT_KEY_PATH);
    await fs.access(CLIENT_PUB_PATH);
  } catch {
    await execFileAsync("ssh-keygen", [
      "-q",
      "-t",
      "ed25519",
      "-N",
      "",
      "-f",
      CLIENT_KEY_PATH,
    ]);
  }
  try {
    await fs.access(HOST_KEY_PATH);
  } catch {
    await execFileAsync("ssh-keygen", [
      "-q",
      "-t",
      "ed25519",
      "-N",
      "",
      "-f",
      HOST_KEY_PATH,
    ]);
  }

  const pubKey = (await fs.readFile(CLIENT_PUB_PATH, "utf8")).trim();
  const privateKey = await fs.readFile(CLIENT_KEY_PATH, "utf8");

  // Also add to ~/.ssh/authorized_keys in case user's Termux sshd is already running
  const homeDir = os.homedir();
  if (homeDir) {
    try {
      const userSshDir = path.join(homeDir, ".ssh");
      const authKeysPath = path.join(userSshDir, "authorized_keys");
      await fs.mkdir(userSshDir, { recursive: true, mode: 0o700 });
      let existing = "";
      try {
        existing = await fs.readFile(authKeysPath, "utf8");
      } catch {
        // file does not exist yet
      }
      if (!existing.includes(pubKey)) {
        const prefix = existing && !existing.endsWith("\n") ? "\n" : "";
        await fs.writeFile(authKeysPath, `${existing}${prefix}${pubKey}\n`, {
          mode: 0o600,
        });
      }
    } catch {
      // Non-fatal if home .ssh isn't writable
    }
  }

  return { pubKey, privateKey };
}

export async function ensureLocalSshdRunning() {
  const caps = await getLocalSshCapabilities();
  if (!caps.available) {
    throw new Error(
      "OpenSSH server (sshd / ssh-keygen) is not installed on this host. In Termux, run: pkg install -y openssh"
    );
  }

  const { privateKey } = await ensureLocalKeypair();

  if (await isPortOpen("127.0.0.1", LOCAL_SSH_PORT)) {
    return {
      host: "127.0.0.1",
      port: LOCAL_SSH_PORT,
      username: caps.username,
      privateKey,
      startedNow: false,
    };
  }

  const configText = [
    `Port ${LOCAL_SSH_PORT}`,
    "ListenAddress 127.0.0.1",
    `HostKey ${HOST_KEY_PATH}`,
    `PidFile ${PID_PATH}`,
    `AuthorizedKeysFile ${CLIENT_PUB_PATH}`,
    "PubkeyAuthentication yes",
    "PasswordAuthentication no",
    "KbdInteractiveAuthentication no",
    "StrictModes no",
    "PrintMotd no",
    "Subsystem sftp internal-sftp",
    "",
  ].join("\n");

  await fs.writeFile(CONFIG_PATH, configText, { mode: 0o600 });

  const sshdBin = (await execFileAsync("which", ["sshd"])).stdout.trim();
  const child = spawn(sshdBin, ["-f", CONFIG_PATH, "-E", LOG_PATH], {
    detached: true,
    stdio: "ignore",
  });
  child.unref();

  for (let i = 0; i < 20; i++) {
    if (await isPortOpen("127.0.0.1", LOCAL_SSH_PORT, 300)) {
      return {
        host: "127.0.0.1",
        port: LOCAL_SSH_PORT,
        username: caps.username,
        privateKey,
        startedNow: true,
      };
    }
    await new Promise((r) => setTimeout(r, 150));
  }

  let logHint = "";
  try {
    logHint = (await fs.readFile(LOG_PATH, "utf8")).trim();
  } catch {
    // ignore
  }
  throw new Error(
    `sshd failed to listen on 127.0.0.1:${LOCAL_SSH_PORT}${logHint ? `: ${logHint}` : ""}`
  );
}

/**
 * Starts local OpenSSH (if needed), verifies real ssh2 handshake, and saves/updates the server profile.
 */
export async function autoConnectLocalSsh() {
  const local = await ensureLocalSshdRunning();
  const telemetry = await testAndProbeDirect({
    host: local.host,
    port: local.port,
    username: local.username,
    privateKey: local.privateKey,
  });

  const encryptedSecret = await encryptSecret(local.privateKey);
  const existing = (await listServerProfiles()).find(
    (s) => s.host === local.host && s.port === local.port
  );

  if (existing) {
    const existingRecord = await getServerRecord(existing.id);
    if (existingRecord) {
      const updated = await updateServerState(existing.id, (curr) => ({
        ...curr,
        username: local.username,
        authType: "privateKey",
        online: true,
        lastError: null,
        telemetry,
        credentials: {
          authType: "privateKey",
          encryptedSecret,
        },
        logs: [
          makeServerLog(
            "local ssh auto-connect",
            0,
            `Connected to ${telemetry.hostname} (${local.host}:${local.port})`
          ),
          ...curr.logs,
        ].slice(0, 30),
      }));
      return { server: updated, created: false, startedSshd: local.startedNow };
    }
  }

  const record = createInitialRecord({
    id: makeServerId(),
    name: "Local Device SSH (8022)",
    host: local.host,
    port: local.port,
    username: local.username,
    credentials: {
      authType: "privateKey",
      encryptedSecret,
    },
    telemetry,
  });
  await saveNewServer(record);
  const { credentials: _ignored, ...pub } = record;
  return { server: pub, created: true, startedSshd: local.startedNow };
}

/**
 * Auto-connects on server boot using AUTO_SSH_* env vars (if set) or local sshd when available.
 */
export async function runBootAutoConnect() {
  const envHost = (process.env.AUTO_SSH_HOST || "").trim();
  if (envHost) {
    try {
      const envPort = Number(process.env.AUTO_SSH_PORT || 22);
      const envUser = (process.env.AUTO_SSH_USER || "ubuntu").trim();
      const envPass = process.env.AUTO_SSH_PASSWORD || "";
      const envKey = (process.env.AUTO_SSH_KEY || "").replace(/\\n/g, "\n");
      const envName = (process.env.AUTO_SSH_NAME || envHost).trim();
      const authType = envKey.trim() ? "privateKey" : "password";
      const secret = authType === "privateKey" ? envKey : envPass;
      if (secret.trim()) {
        const existing = (await listServerProfiles()).find(
          (s) => s.host === envHost && s.port === envPort
        );
        if (!existing) {
          const telemetry = await testAndProbeDirect({
            host: envHost,
            port: envPort,
            username: envUser,
            ...(authType === "password"
              ? { password: secret }
              : { privateKey: secret }),
          });
          const record = createInitialRecord({
            id: makeServerId(),
            name: envName,
            host: envHost,
            port: envPort,
            username: envUser,
            credentials: {
              authType,
              encryptedSecret: await encryptSecret(secret),
            },
            telemetry,
          });
          await saveNewServer(record);
          console.log(`[auto-connect] Connected env VPS ${envUser}@${envHost}:${envPort}`);
        }
      }
    } catch (err) {
      console.warn(
        "[auto-connect] AUTO_SSH_* connection failed:",
        err instanceof Error ? err.message : err
      );
    }
  }

  if (process.env.LOCAL_SSH_AUTO_CONNECT !== "false") {
    try {
      const caps = await getLocalSshCapabilities();
      const current = await listServerProfiles();
      const hasLocal = current.some(
        (s) => s.host === "127.0.0.1" && s.port === LOCAL_SSH_PORT
      );
      if (caps.available && (current.length === 0 || hasLocal)) {
        const res = await autoConnectLocalSsh();
        console.log(
          `[auto-connect] Local SSH ready at 127.0.0.1:${LOCAL_SSH_PORT} (${res.created ? "added" : "reconnected"})`
        );
      }
    } catch (err) {
      console.warn(
        "[auto-connect] Local SSH skipped:",
        err instanceof Error ? err.message : err
      );
    }
  }
}
