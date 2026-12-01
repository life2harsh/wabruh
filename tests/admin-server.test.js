const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function request({ body, cookie, csrfToken, method = "GET", origin, path, port }) {
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : undefined;
    const headers = {};
    if (payload) {
      headers["Content-Length"] = Buffer.byteLength(payload);
      headers["Content-Type"] = "application/json";
    }
    if (cookie) headers.Cookie = cookie;
    if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
    if (origin) headers.Origin = origin;
    const outgoing = http.request(
      { host: "127.0.0.1", port, path, method, headers },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({
            body: response.headers["content-type"]?.includes("json")
              ? JSON.parse(text)
              : text,
            headers: response.headers,
            statusCode: response.statusCode,
          });
        });
      }
    );
    outgoing.on("error", reject);
    if (payload) outgoing.write(payload);
    outgoing.end();
  });
}

function waitForReady(child) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(
      () => reject(new Error("Admin server did not start")),
      5000
    );
    child.stdout.on("data", (chunk) => {
      if (chunk.toString().includes("admin listening")) {
        clearTimeout(timeout);
        resolve();
      }
    });
    child.once("exit", (code) => {
      clearTimeout(timeout);
      reject(new Error(`Admin server exited with ${code}`));
    });
  });
}

test("admin server protects state and supports secure first-run setup", async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "osdc-admin-"));
  const socketPath = path.join(directory, "control.sock");
  const stateDirectory = path.join(directory, "state");
  const siriLogPath = path.join(directory, "siri.log");
  fs.mkdirSync(stateDirectory);
  const control = http.createServer((_request, response) => {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(
      JSON.stringify({
        channels: [],
        connections: { discord: true, whatsapp: true },
        groups: [],
        mappings: [],
      })
    );
  });
  await new Promise((resolve) => control.listen(socketPath, resolve));

  const port = await getFreePort();
  const origin = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, [path.join(__dirname, "..", "admin", "server.js")], {
    env: {
      ...process.env,
      ADMIN_HOST: "127.0.0.1",
      ADMIN_ORIGIN: origin,
      ADMIN_PORT: String(port),
      CONTROL_SOCKET_PATH: socketPath,
      SIRI_LOG_PATH: siriLogPath,
      STATE_DIRECTORY: stateDirectory,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  await waitForReady(child);
  t.after(() => {
    child.kill("SIGTERM");
    control.close();
    fs.rmSync(directory, { force: true, recursive: true });
  });

  const unauthenticated = await request({ path: "/api/state", port });
  assert.equal(unauthenticated.statusCode, 401);

  const status = await request({ path: "/api/auth/status", port });
  assert.equal(status.statusCode, 200);
  assert.equal(status.body.setupRequired, true);

  const untrusted = await request({
    body: { password: "a sufficiently long password" },
    method: "POST",
    path: "/api/auth/setup",
    port,
  });
  assert.equal(untrusted.statusCode, 403);

  const setup = await request({
    body: { password: "a sufficiently long password" },
    method: "POST",
    origin,
    path: "/api/auth/setup",
    port,
  });
  assert.equal(setup.statusCode, 201);
  assert.ok(setup.body.csrfToken);
  assert.match(setup.headers["set-cookie"][0], /HttpOnly/);
  assert.match(setup.headers["set-cookie"][0], /SameSite=Strict/);
  const cookie = setup.headers["set-cookie"][0].split(";")[0];

  const state = await request({ cookie, path: "/api/state", port });
  assert.equal(state.statusCode, 200);
  assert.equal(state.body.connections.whatsapp, true);

  const missingCsrf = await request({
    body: { chatId: "group", channelId: "channel" },
    cookie,
    method: "POST",
    origin,
    path: "/api/mappings",
    port,
  });
  assert.equal(missingCsrf.statusCode, 403);

  const lockedLogs = await request({ path: "/api/siri/logs", port });
  assert.equal(lockedLogs.statusCode, 401);

  const noLogs = await request({ cookie, path: "/api/siri/logs", port });
  assert.equal(noLogs.statusCode, 200);
  assert.equal(noLogs.body.available, false);

  fs.writeFileSync(siriLogPath, "2026-10-12 17:45:26.003 [info] hi\npartial");
  const firstLogs = await request({ cookie, path: "/api/siri/logs", port });
  assert.equal(firstLogs.body.available, true);
  assert.equal(firstLogs.body.text, "2026-10-12 17:45:26.003 [info] hi\n");

  fs.appendFileSync(siriLogPath, " line\n2026-10-12 17:45:27.000 [error] multi\nline\n");
  const nextLogs = await request({
    cookie,
    path: `/api/siri/logs?cursor=${encodeURIComponent(firstLogs.body.cursor)}`,
    port,
  });
  assert.equal(
    nextLogs.body.text,
    "partial line\n2026-10-12 17:45:27.000 [error] multi\nline\n"
  );

  const idleLogs = await request({
    cookie,
    path: `/api/siri/logs?cursor=${encodeURIComponent(nextLogs.body.cursor)}`,
    port,
  });
  assert.equal(idleLogs.body.text, "");
  assert.equal(idleLogs.body.cursor, nextLogs.body.cursor);

  fs.renameSync(siriLogPath, `${siriLogPath}.0`);
  fs.writeFileSync(siriLogPath, "2026-10-12 17:46:00.000 [info] rotated\n");
  const rotatedLogs = await request({
    cookie,
    path: `/api/siri/logs?cursor=${encodeURIComponent(idleLogs.body.cursor)}`,
    port,
  });
  assert.equal(rotatedLogs.body.text, "2026-10-12 17:46:00.000 [info] rotated\n");

  const page = await request({ path: "/", port });
  assert.equal(page.statusCode, 200);
  assert.match(page.headers["content-security-policy"], /default-src 'self'/);
  assert.match(page.body, /Bridge Control/);
  assert.match(page.body, /Siri logs/);
});
