import { Client } from "ssh2";
import { decryptSecret } from "./store.mjs";

export const REAL_DOCKER_STACKS = [
  {
    id: "nginx-alpine",
    name: "Nginx Web Server",
    image: "nginx:alpine",
    containerName: "cf-nginx",
    defaultPort: 8080,
    internalPort: 80,
    description: "Runs real nginx:alpine container exposed on your chosen port.",
    envFlags: [],
  },
  {
    id: "postgres-16",
    name: "PostgreSQL 16",
    image: "postgres:16-alpine",
    containerName: "cf-postgres",
    defaultPort: 5432,
    internalPort: 5432,
    description:
      "Runs real PostgreSQL 16 container (POSTGRES_PASSWORD=cloudforge_change_me).",
    envFlags: ["-e", "POSTGRES_PASSWORD=cloudforge_change_me"],
  },
  {
    id: "redis-7",
    name: "Redis 7 Cache",
    image: "redis:7-alpine",
    containerName: "cf-redis",
    defaultPort: 6379,
    internalPort: 6379,
    description: "Runs real Redis 7 in-memory data store container.",
    envFlags: [],
  },
  {
    id: "traefik-whoami",
    name: "HTTP Echo Service (whoami)",
    image: "traefik/whoami:latest",
    containerName: "cf-whoami",
    defaultPort: 8081,
    internalPort: 80,
    description: "Tiny Go HTTP server printing real request headers & server IP.",
    envFlags: [],
  },
];

export function shellEscape(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

async function resolveConnectConfig(record) {
  const secret = await decryptSecret(record.credentials.encryptedSecret);
  const config = {
    host: record.host,
    port: record.port,
    username: record.username,
    readyTimeout: 10000,
    keepaliveInterval: 5000,
  };
  if (record.credentials.authType === "password") {
    config.password = secret;
  } else {
    config.privateKey = secret;
    if (record.credentials.encryptedPassphrase) {
      config.passphrase = await decryptSecret(
        record.credentials.encryptedPassphrase
      );
    }
  }
  return config;
}

export function execWithConfig(config, command, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    const start = Date.now();
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        conn.end();
        reject(new Error(`SSH command timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    const finishError = (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        conn.end();
        reject(err);
      }
    };

    conn
      .on("ready", () => {
        conn.exec(command, (err, stream) => {
          if (err) {
            finishError(err);
            return;
          }
          let stdout = "";
          let stderr = "";
          stream
            .on("close", (code) => {
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                conn.end();
                resolve({
                  stdout,
                  stderr,
                  exitCode: code ?? 0,
                  durationMs: Date.now() - start,
                });
              }
            })
            .on("data", (chunk) => {
              stdout += chunk.toString("utf8");
            })
            .stderr.on("data", (chunk) => {
              stderr += chunk.toString("utf8");
            });
        });
      })
      .on("error", finishError)
      .connect(config);
  });
}

export async function runServerCommand(record, command, timeoutMs = 20000) {
  const config = await resolveConnectConfig(record);
  return execWithConfig(config, command, timeoutMs);
}

const PROBE_SCRIPT = [
  'echo "===HOST==="; hostname 2>/dev/null || echo unknown',
  'echo "===UNAME==="; uname -srm 2>/dev/null || uname -a',
  'echo "===OS==="; (if [ -r /etc/os-release ]; then grep -E "^PRETTY_NAME=" /etc/os-release | head -n 1 | cut -d= -f2- | tr -d \'"\'; elif command -v getprop >/dev/null 2>&1; then echo "Android $(getprop ro.build.version.release 2>/dev/null)"; else uname -o 2>/dev/null || echo Linux; fi)',
  'echo "===CORES==="; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1',
  'echo "===LOAD==="; cat /proc/loadavg 2>/dev/null || echo "0 0 0"',
  'echo "===MEM==="; free -m 2>/dev/null | awk "/^Mem:/ {print \\$2, \\$3, (\\$7 ? \\$7 : \\$4)}" || echo "0 0 0"',
  'echo "===DISK==="; df -P -k / 2>/dev/null | awk "NR==2 {print \\$2, \\$3, \\$4, \\$5}" || echo "0 0 0 0%"',
  'echo "===UPTIME==="; cat /proc/uptime 2>/dev/null | awk "{print int(\\$1)}" || echo 0',
  'echo "===CAPS==="; (command -v docker >/dev/null 2>&1 && echo docker=1 || echo docker=0); (command -v ufw >/dev/null 2>&1 && echo ufw=1 || echo ufw=0)',
].join("; ");

function extractSection(raw, marker) {
  const lines = String(raw || "").split(/\r?\n/);
  const target = `===${marker}===`;
  const collected = [];
  let inside = false;
  for (const line of lines) {
    if (line.trim() === target) {
      inside = true;
      continue;
    }
    if (inside && /^===[A-Z]+===$/.test(line.trim())) {
      break;
    }
    if (inside) {
      collected.push(line);
    }
  }
  return collected.join("\n").trim();
}

export function parseTelemetryOutput(raw) {
  const hostname = extractSection(raw, "HOST") || "unknown";
  const unameParts = extractSection(raw, "UNAME").split(/\s+/);
  const kernel = unameParts[1] || "unknown";
  const arch = unameParts[2] || unameParts[0] || "unknown";
  const osPrettyName = extractSection(raw, "OS") || "Linux";
  const cpuCores = Math.max(1, parseInt(extractSection(raw, "CORES"), 10) || 1);

  const loadParts = extractSection(raw, "LOAD").split(/\s+/);
  const loadAvg1m = parseFloat(loadParts[0]) || 0;
  const loadAvg5m = parseFloat(loadParts[1]) || 0;
  const loadAvg15m = parseFloat(loadParts[2]) || 0;

  const memParts = extractSection(raw, "MEM").split(/\s+/).map(Number);
  const ramTotalMb = memParts[0] || 0;
  const ramUsedMb = memParts[1] || 0;
  const ramAvailMb = memParts[2] || Math.max(0, ramTotalMb - ramUsedMb);
  const ramPercent =
    ramTotalMb > 0 ? Math.round((ramUsedMb / ramTotalMb) * 100) : 0;

  const diskParts = extractSection(raw, "DISK").split(/\s+/);
  const diskTotalKb = parseInt(diskParts[0], 10) || 0;
  const diskUsedKb = parseInt(diskParts[1], 10) || 0;
  const diskAvailKb = parseInt(diskParts[2], 10) || 0;
  const diskPercent = parseInt((diskParts[3] || "0").replace("%", ""), 10) || 0;

  const uptimeSeconds = parseInt(extractSection(raw, "UPTIME"), 10) || 0;
  const caps = extractSection(raw, "CAPS");

  return {
    hostname,
    osPrettyName,
    kernel,
    arch,
    cpuCores,
    loadAvg1m,
    loadAvg5m,
    loadAvg15m,
    ramTotalMb,
    ramUsedMb,
    ramAvailMb,
    ramPercent,
    diskTotalGb: Number((diskTotalKb / (1024 * 1024)).toFixed(1)),
    diskUsedGb: Number((diskUsedKb / (1024 * 1024)).toFixed(1)),
    diskAvailGb: Number((diskAvailKb / (1024 * 1024)).toFixed(1)),
    diskPercent,
    uptimeSeconds,
    hasDocker: caps.includes("docker=1"),
    hasUfw: caps.includes("ufw=1"),
    probedAt: new Date().toISOString(),
  };
}

export async function testAndProbeDirect(auth) {
  const config = {
    host: auth.host,
    port: auth.port,
    username: auth.username,
    readyTimeout: 10000,
    ...(auth.password ? { password: auth.password } : {}),
    ...(auth.privateKey ? { privateKey: auth.privateKey } : {}),
    ...(auth.passphrase ? { passphrase: auth.passphrase } : {}),
  };
  const result = await execWithConfig(config, PROBE_SCRIPT, 15000);
  return parseTelemetryOutput(result.stdout);
}

export async function probeServerFull(record) {
  const fullScript = [
    PROBE_SCRIPT,
    'echo "===DOCKER==="; if command -v docker >/dev/null 2>&1; then docker ps -a --format "{{.ID}}\\t{{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}" 2>&1 || true; else echo "__NO_DOCKER__"; fi',
    'echo "===PORTS==="; (ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null || true) | head -n 30',
    'echo "===PS==="; ps -eo pid,comm,%cpu,%mem --sort=-%cpu 2>/dev/null | head -n 12 || ps 2>/dev/null | head -n 12',
    'echo "===UFW==="; if command -v ufw >/dev/null 2>&1; then (ufw status numbered 2>/dev/null || sudo -n ufw status numbered 2>&1 || true); else echo "__NO_UFW__"; fi',
  ].join("; ");

  const res = await runServerCommand(record, fullScript, 20000);
  const telemetry = parseTelemetryOutput(res.stdout);

  const dockerRaw = extractSection(res.stdout, "DOCKER");
  const containers = [];
  if (dockerRaw && !dockerRaw.includes("__NO_DOCKER__")) {
    for (const line of dockerRaw.split("\n")) {
      const parts = line.split("\t");
      if (
        parts.length >= 4 &&
        !line.startsWith("Cannot connect") &&
        !line.startsWith("permission denied")
      ) {
        containers.push({
          id: parts[0],
          name: parts[1],
          image: parts[2],
          status: parts[3],
          ports: parts[4] || "",
          running: parts[3].toLowerCase().startsWith("up"),
        });
      }
    }
  }

  const portsRaw = extractSection(res.stdout, "PORTS");
  const ports = [];
  for (const line of portsRaw.split("\n").slice(1)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const cols = trimmed.split(/\s+/);
    if (cols.length >= 5) {
      ports.push({
        protocol: cols[0],
        localAddress: cols[4],
        process: cols.slice(6).join(" ") || "-",
      });
    }
  }

  const psRaw = extractSection(res.stdout, "PS");
  const processes = [];
  for (const line of psRaw.split("\n").slice(1)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length >= 4) {
      processes.push({
        pid: cols[0],
        command: cols[1],
        cpu: cols[2],
        mem: cols[3],
      });
    }
  }

  const ufwRaw = extractSection(res.stdout, "UFW");
  const rules = [];
  let available = false;
  let active = false;
  if (ufwRaw && !ufwRaw.includes("__NO_UFW__")) {
    available = true;
    active = /Status:\s*active/i.test(ufwRaw);
    for (const line of ufwRaw.split("\n")) {
      const m = line.match(
        /^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW IN|DENY IN|REJECT IN|ALLOW|DENY|LIMIT)\s+(.+)$/i
      );
      if (m) {
        rules.push({
          number: m[1],
          to: m[2].trim(),
          action: m[3].trim(),
          from: m[4].trim(),
        });
      }
    }
  }

  return {
    telemetry,
    containers,
    ports,
    processes,
    firewall: {
      available,
      active,
      rawStatus: ufwRaw || "UFW not installed",
      rules,
    },
  };
}
