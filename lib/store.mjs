import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";

const DATA_DIR = path.join(process.cwd(), "data");
const STORE_PATH = path.join(DATA_DIR, "servers.json");
const KEY_PATH = path.join(DATA_DIR, ".master.key");

async function getMasterKey() {
  if (process.env.CLOUDFORGE_SECRET) {
    return crypto
      .createHash("sha256")
      .update(process.env.CLOUDFORGE_SECRET)
      .digest();
  }
  await fs.mkdir(DATA_DIR, { recursive: true });
  try {
    const hex = (await fs.readFile(KEY_PATH, "utf8")).trim();
    if (hex.length === 64) {
      return Buffer.from(hex, "hex");
    }
  } catch {
    // Generate local master key on first use
  }
  const key = crypto.randomBytes(32);
  await fs.writeFile(KEY_PATH, key.toString("hex"), {
    encoding: "utf8",
    mode: 0o600,
  });
  return key;
}

export async function encryptSecret(plaintext) {
  const key = await getMasterKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("hex")}:${tag.toString("hex")}:${enc.toString("hex")}`;
}

export async function decryptSecret(payload) {
  const [ivHex, tagHex, dataHex] = String(payload || "").split(":");
  if (!ivHex || !tagHex || !dataHex) {
    throw new Error("Corrupted credential payload");
  }
  const key = await getMasterKey();
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(ivHex, "hex")
  );
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  const dec = Buffer.concat([
    decipher.update(Buffer.from(dataHex, "hex")),
    decipher.final(),
  ]);
  return dec.toString("utf8");
}

async function readStore() {
  await fs.mkdir(DATA_DIR, { recursive: true });
  try {
    const raw = await fs.readFile(STORE_PATH, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed.servers) ? parsed : { servers: [] };
  } catch {
    return { servers: [] };
  }
}

async function writeStore(data) {
  await fs.mkdir(DATA_DIR, { recursive: true });
  const tmp = `${STORE_PATH}.${process.pid}.tmp`;
  await fs.writeFile(tmp, JSON.stringify(data, null, 2), {
    encoding: "utf8",
    mode: 0o600,
  });
  await fs.rename(tmp, STORE_PATH);
}

export function toPublicProfile(record) {
  const { credentials: _ignored, ...pub } = record;
  return pub;
}

export async function listServerProfiles() {
  const store = await readStore();
  return store.servers.map(toPublicProfile);
}

export async function getServerRecord(id) {
  const store = await readStore();
  return store.servers.find((s) => s.id === id) ?? null;
}

export async function saveNewServer(record) {
  const store = await readStore();
  store.servers.unshift(record);
  await writeStore(store);
}

export async function updateServerState(id, updater) {
  const store = await readStore();
  const idx = store.servers.findIndex((s) => s.id === id);
  if (idx === -1) return null;
  store.servers[idx] = updater(store.servers[idx]);
  await writeStore(store);
  return toPublicProfile(store.servers[idx]);
}

export async function deleteServerRecord(id) {
  const store = await readStore();
  const next = store.servers.filter((s) => s.id !== id);
  if (next.length === store.servers.length) return false;
  await writeStore({ servers: next });
  return true;
}

export function makeServerLog(command, exitCode, summary) {
  return {
    id: `log_${crypto.randomBytes(4).toString("hex")}`,
    timestamp: new Date().toISOString(),
    command,
    exitCode,
    summary,
  };
}

export function makeServerId() {
  return `srv_${crypto.randomBytes(4).toString("hex")}`;
}

export function createInitialRecord({
  id,
  name,
  host,
  port,
  username,
  credentials,
  telemetry,
}) {
  return {
    id,
    name,
    host,
    port,
    username,
    authType: credentials.authType,
    createdAt: new Date().toISOString(),
    online: true,
    lastError: null,
    telemetry,
    logs: [
      makeServerLog(
        "ssh handshake + system probe",
        0,
        `Connected to ${telemetry.hostname} (${telemetry.osPrettyName})`
      ),
    ],
    credentials,
  };
}
