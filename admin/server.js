const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { promisify } = require("node:util");

const scrypt = promisify(crypto.scrypt);
const HOST = process.env.ADMIN_HOST || "10.8.0.1";
const PORT = Number(process.env.ADMIN_PORT || 8787);
const ORIGINS = (process.env.ADMIN_ORIGIN || `http://${HOST}:${PORT}`)
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);
const CONTROL_SOCKET_PATH =
  process.env.CONTROL_SOCKET_PATH || "/run/osdc-wa/control.sock";
const STATE_DIRECTORY =
  process.env.STATE_DIRECTORY || "/var/lib/osdc-wa-admin";
const CREDENTIALS_PATH = path.join(STATE_DIRECTORY, "credentials.json");
const SIRI_LOG_PATH = process.env.SIRI_LOG_PATH || "/var/log/siri/siri.log";
const LOG_CHUNK_BYTES = 256 * 1024;
const PUBLIC_DIRECTORY = path.join(__dirname, "public");
const SESSION_LIFETIME_MS = 8 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 16 * 1024;
const sessions = new Map();
const loginAttempts = new Map();

function securityHeaders(contentType) {
  return {
    "Cache-Control": contentType?.startsWith("text/html")
      ? "no-store"
      : "public, max-age=300",
    "Content-Security-Policy":
      "default-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "Content-Type": contentType,
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy":
      "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  };
}

function sendJson(response, statusCode, body, extraHeaders = {}) {
  response.writeHead(statusCode, {
    ...securityHeaders("application/json; charset=utf-8"),
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  response.end(JSON.stringify(body));
}

async function readJson(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      const error = new Error("Request body is too large");
      error.statusCode = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
  } catch {
    const error = new Error("Request body must be valid JSON");
    error.statusCode = 400;
    throw error;
  }
}

function parseCookies(request) {
  return Object.fromEntries(
    (request.headers.cookie || "")
      .split(";")
      .map((part) => part.trim().split("="))
      .filter(([name, value]) => name && value)
  );
}

function getSession(request) {
  const token = parseCookies(request).osdc_admin_session;
  const session = token && sessions.get(token);
  if (!session) return undefined;
  if (session.expiresAt <= Date.now()) {
    sessions.delete(token);
    return undefined;
  }
  return { ...session, token };
}

function requireSession(request) {
  const session = getSession(request);
  if (!session) {
    const error = new Error("Authentication required");
    error.statusCode = 401;
    throw error;
  }
  return session;
}

function requireTrustedMutation(request, session) {
  if (!ORIGINS.includes(request.headers.origin)) {
    const error = new Error("Untrusted request origin");
    error.statusCode = 403;
    throw error;
  }
  if (session && request.headers["x-csrf-token"] !== session.csrfToken) {
    const error = new Error("Invalid CSRF token");
    error.statusCode = 403;
    throw error;
  }
}

function getClientAddress(request) {
  return request.socket.remoteAddress || "unknown";
}

function checkLoginRateLimit(request) {
  const address = getClientAddress(request);
  const now = Date.now();
  const recent = (loginAttempts.get(address) || []).filter(
    (timestamp) => now - timestamp < 15 * 60 * 1000
  );
  if (recent.length >= 5) {
    const error = new Error("Too many login attempts; try again later");
    error.statusCode = 429;
    throw error;
  }
  recent.push(now);
  loginAttempts.set(address, recent);
}

function clearLoginAttempts(request) {
  loginAttempts.delete(getClientAddress(request));
}

async function hashPassword(password, salt = crypto.randomBytes(16)) {
  const hash = await scrypt(password, salt, 64);
  return {
    hash: hash.toString("base64"),
    salt: salt.toString("base64"),
  };
}

async function verifyPassword(password) {
  if (!fs.existsSync(CREDENTIALS_PATH)) return false;
  const credentials = JSON.parse(fs.readFileSync(CREDENTIALS_PATH, "utf8"));
  const calculated = await hashPassword(
    password,
    Buffer.from(credentials.salt, "base64")
  );
  return crypto.timingSafeEqual(
    Buffer.from(calculated.hash, "base64"),
    Buffer.from(credentials.hash, "base64")
  );
}

async function savePassword(password) {
  if (typeof password !== "string" || password.length < 16) {
    const error = new Error("Use a password with at least 16 characters");
    error.statusCode = 400;
    throw error;
  }
  const credentials = await hashPassword(password);
  const temporaryPath = `${CREDENTIALS_PATH}.tmp`;
  fs.writeFileSync(temporaryPath, JSON.stringify(credentials), { mode: 0o600 });
  fs.renameSync(temporaryPath, CREDENTIALS_PATH);
  fs.chmodSync(CREDENTIALS_PATH, 0o600);
}

function createSession() {
  const token = crypto.randomBytes(32).toString("base64url");
  const session = {
    csrfToken: crypto.randomBytes(24).toString("base64url"),
    expiresAt: Date.now() + SESSION_LIFETIME_MS,
  };
  sessions.set(token, session);
  return { ...session, token };
}

function sessionCookie(token) {
  return `osdc_admin_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${
    SESSION_LIFETIME_MS / 1000
  }`;
}

function clearSessionCookie() {
  return "osdc_admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0";
}

async function proxyControl(request, response, controlPath, body) {
  await new Promise((resolve, reject) => {
    const upstream = http.request(
      {
        socketPath: CONTROL_SOCKET_PATH,
        path: controlPath,
        method: request.method,
        headers: body
          ? {
              "Content-Length": Buffer.byteLength(body),
              "Content-Type": "application/json",
            }
          : undefined,
      },
      (upstreamResponse) => {
        const chunks = [];
        upstreamResponse.on("data", (chunk) => chunks.push(chunk));
        upstreamResponse.on("end", () => {
          response.writeHead(upstreamResponse.statusCode || 502, {
            ...securityHeaders("application/json; charset=utf-8"),
            "Cache-Control": "no-store",
          });
          response.end(Buffer.concat(chunks));
          resolve();
        });
      }
    );
    upstream.on("error", reject);
    if (body) upstream.write(body);
    upstream.end();
  });
}

async function readSiriLog(cursor) {
  let handle;
  try {
    handle = await fs.promises.open(SIRI_LOG_PATH, "r");
  } catch (error) {
    if (error.code === "ENOENT") return { available: false, cursor: "", text: "" };
    throw error;
  }
  try {
    const { ino, size } = await handle.stat();
    const [cursorInode, cursorOffset] = String(cursor || "").split(":").map(Number);
    const resuming =
      cursorInode === ino && Number.isSafeInteger(cursorOffset) && cursorOffset <= size;
    const start = resuming ? cursorOffset : Math.max(0, size - LOG_CHUNK_BYTES);
    const length = Math.min(size - start, LOG_CHUNK_BYTES);
    const buffer = Buffer.alloc(length);
    await handle.read(buffer, 0, length, start);
    const firstLine = resuming || start === 0 ? 0 : buffer.indexOf(10) + 1;
    const lastLine = buffer.lastIndexOf(10) + 1;
    const end = Math.max(firstLine, lastLine);
    return {
      available: true,
      cursor: `${ino}:${start + end}`,
      text: buffer.subarray(firstLine, end).toString("utf8"),
    };
  } finally {
    await handle.close();
  }
}

function serveStatic(response, pathname) {
  const files = {
    "/": ["index.html", "text/html; charset=utf-8"],
    "/app.js": ["app.js", "application/javascript; charset=utf-8"],
    "/styles.css": ["styles.css", "text/css; charset=utf-8"],
  };
  const asset = files[pathname];
  if (!asset) return false;
  response.writeHead(200, securityHeaders(asset[1]));
  response.end(fs.readFileSync(path.join(PUBLIC_DIRECTORY, asset[0])));
  return true;
}

const server = http.createServer(async (request, response) => {
  try {
    const url = new URL(request.url, ORIGINS[0]);

    if (request.method === "GET" && url.pathname === "/api/auth/status") {
      const session = getSession(request);
      sendJson(response, 200, {
        authenticated: Boolean(session),
        csrfToken: session?.csrfToken,
        setupRequired: !fs.existsSync(CREDENTIALS_PATH),
      });
      return;
    }

    if (request.method === "POST" && url.pathname === "/api/auth/setup") {
      requireTrustedMutation(request);
      if (fs.existsSync(CREDENTIALS_PATH)) {
        const error = new Error("Admin password is already configured");
        error.statusCode = 409;
        throw error;
      }
      const { password } = await readJson(request);
      await savePassword(password);
      const session = createSession();
      sendJson(
        response,
        201,
        { authenticated: true, csrfToken: session.csrfToken },
        { "Set-Cookie": sessionCookie(session.token) }
      );
      return;
    }

    if (request.method === "POST" && url.pathname === "/api/auth/login") {
      requireTrustedMutation(request);
      checkLoginRateLimit(request);
      const { password } = await readJson(request);
      if (!(await verifyPassword(password))) {
        const error = new Error("Invalid password");
        error.statusCode = 401;
        throw error;
      }
      clearLoginAttempts(request);
      const session = createSession();
      sendJson(
        response,
        200,
        { authenticated: true, csrfToken: session.csrfToken },
        { "Set-Cookie": sessionCookie(session.token) }
      );
      return;
    }

    if (request.method === "POST" && url.pathname === "/api/auth/logout") {
      const session = requireSession(request);
      requireTrustedMutation(request, session);
      sessions.delete(session.token);
      sendJson(
        response,
        200,
        { authenticated: false },
        { "Set-Cookie": clearSessionCookie() }
      );
      return;
    }

    if (url.pathname === "/api/state" && request.method === "GET") {
      requireSession(request);
      await proxyControl(request, response, "/v1/state");
      return;
    }

    if (url.pathname === "/api/siri/logs" && request.method === "GET") {
      requireSession(request);
      sendJson(response, 200, await readSiriLog(url.searchParams.get("cursor")));
      return;
    }

    if (url.pathname === "/api/mappings" && request.method === "POST") {
      const session = requireSession(request);
      requireTrustedMutation(request, session);
      const body = JSON.stringify(await readJson(request));
      await proxyControl(request, response, "/v1/mappings", body);
      return;
    }

    if (
      url.pathname.startsWith("/api/mappings/") &&
      request.method === "DELETE"
    ) {
      const session = requireSession(request);
      requireTrustedMutation(request, session);
      await proxyControl(
        request,
        response,
        `/v1/mappings/${encodeURIComponent(
          decodeURIComponent(url.pathname.slice(14))
        )}`
      );
      return;
    }

    if (request.method === "GET" && serveStatic(response, url.pathname)) return;
    sendJson(response, 404, { error: "Not found" });
  } catch (error) {
    const statusCode = error.statusCode || 500;
    if (statusCode >= 500) console.error("Admin request failed:", error);
    sendJson(response, statusCode, {
      error: statusCode >= 500 ? "Admin service unavailable" : error.message,
    });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`OSdc bridge admin listening on http://${HOST}:${PORT}`);
});
