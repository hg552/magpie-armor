import assert from "node:assert/strict";
import { test } from "node:test";
import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.ARMOR_REWRITE = "0";
const { backoffDelay, retryAfterMs } = await import("../retry-policy.mjs");
const { writeJsonAtomic } = await import("../service.mjs");
const { default: ArmorPlugin } = await import("../index.mjs");
const { fixture, json } = await import("./fixture.mjs");

const completion = { choices: [{ message: { role: "assistant", content: "done" } }] };
const requestBody = {
  model: "fixture",
  messages: [
    { role: "system", content: "Reply concisely." },
    { role: "user", content: [{ type: "text", text: "What is the total?" }] },
  ],
  max_tokens: 5,
};

async function adapterFor(server, options = {}) {
  const hook = await ArmorPlugin({}, {
    baseURL: server.baseURL,
    models: { fixture: { name: "Fixture" } },
    minCompletion: 0,
    maxAttempts: 3,
    attemptTimeoutMs: 2000,
    discover: false,
    // 不设 injectPrompts:false —— 重试/流式兜底只在 Armor 处理路径里生效，
    // 逐字节透传路径刻意不做这些处理（由 transport.test.mjs 单独覆盖）。
    tools: false,
    rewriter: { enabled: false },
    ...options,
  });
  const config = {};
  await hook.config(config);
  return hook.auth.loader(async () => ({ type: "api", key: "k" }));
}

function post(adapter, body, stream = false) {
  return adapter.fetch(adapter.baseURL + "/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...body, stream }),
  });
}

// ---- 退避纯函数 ----

test("backoffDelay stays within full-jitter bounds and caps", () => {
  for (let attempt = 0; attempt < 8; attempt++) {
    const cap = Math.min(8000, 400 * (2 ** attempt));
    for (let i = 0; i < 50; i++) {
      const d = backoffDelay(attempt);
      assert.ok(d >= 0 && d < cap, `attempt ${attempt}: ${d} outside [0,${cap})`);
    }
  }
  assert.ok(backoffDelay(20) < 8001);
});

test("retryAfterMs parses delta-seconds, HTTP dates and rejects garbage", () => {
  assert.equal(retryAfterMs("2", 0), 2000);
  assert.equal(retryAfterMs("0", 0), 0);
  assert.equal(retryAfterMs("", 0), 0);
  assert.equal(retryAfterMs("not-a-date", 0), 0);
  const future = new Date(5000).toUTCString();
  assert.equal(retryAfterMs(future, 1000), 4000);
  assert.equal(retryAfterMs(new Date(0).toUTCString(), 1000), 0);
  assert.ok(retryAfterMs("99999", 0) <= 60000); // 封顶
});

// ---- 429 重试 ----

test("an HTTP 429 retries without injecting the repair prompt (Retry-After honoured)", async (t) => {
  const server = await fixture(t,
    json(429, { error: "slow down" }, { "retry-after": "0" }),
    json(200, completion),
  );
  const adapter = await adapterFor(server);
  const response = await post(adapter, requestBody);
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.choices[0].message.content.endsWith("done"), true);
  assert.equal(server.requests.length, 2);
  // 传输类失败原样重发：第二次请求体与第一次逐字节一致，且不注入纠偏词。
  assert.equal(server.requests[1].body, server.requests[0].body);
  assert.doesNotMatch(server.requests[1].body, /系统纠偏/);
});

// ---- 配置原子写 ----

test("writeJsonAtomic writes valid JSON, replaces atomically and leaves no temp files", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "armor-atomic-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "config.json");
  assert.equal(writeJsonAtomic(file, { rewrite: true, targets: ["*"] }), true);
  assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), { rewrite: true, targets: ["*"] });
  assert.equal(writeJsonAtomic(file, { rewrite: false, targets: ["a"] }), true);
  assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), { rewrite: false, targets: ["a"] });
  const leftovers = readdirSync(dir).filter((n) => n !== "config.json");
  assert.deepEqual(leftovers, []);
});

// ---- 页面服务：来源限制与写入失败 ----
//
// 页面服务是模块级单例：同一个进程里第二次 startArmorService 会直接返回已在监听的那个。
// 测试文件并行跑时，别的进程可能已经占了 3430，本进程里的模块级服务就绑定失败，
// 于是「请求另一个端口」到底拿到哪个服务取决于时序。所以这两条都在独立子进程里跑。

const SERVICE_URL = new URL("../service.mjs", import.meta.url).href;

function runInChild(script, env, timeoutMs = 20000) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", script], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    child.stdout.on("data", (chunk) => { out += chunk; });
    child.stderr.on("data", (chunk) => { err += chunk; });
    const timer = setTimeout(() => { child.kill("SIGKILL"); resolve({ code: "timeout", out, err }); }, timeoutMs);
    child.on("exit", (code) => { clearTimeout(timer); resolve({ code, out, err }); });
  });
}

test("sandboxed Magpie pages can load state, preflight config and request reload", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "armor-svc-"));
  t.after(() => { chmodSync(dir, 0o755); rmSync(dir, { recursive: true, force: true }); });
  const script = `
    import { readFileSync, writeFileSync, utimesSync, statSync } from "node:fs";
    import { join } from "node:path";
    import { startArmorService } from ${JSON.stringify(SERVICE_URL)};
    const home = process.env.ARMOR_TEST_HOME;
    const fail = (label, detail = "") => { console.error("FAIL " + label + " " + detail); process.exit(1); };
    const manifest = join(home, 'package.json');
    writeFileSync(manifest, '{}');
    utimesSync(manifest, 1, 1);
    const service = startArmorService({ home, port: 0, spec: join(home, 'node_modules', '@maimaimai', 'opencode-armor-auth') });
    if (!service.address()) await new Promise((resolve, reject) => { service.once("listening", resolve); service.once("error", reject); });
    const base = "http://127.0.0.1:" + service.address().port;
    const page = await (await fetch(base)).text();
    const route = page.match(new RegExp("/[a-f0-9]{64}/armor/state"))?.[0];
    if (!route || page.includes("fetch('/armor/")) fail("sandbox routes");
    const sandbox = await fetch(base + route, { headers: { origin: "null" } });
    if (!sandbox.ok || sandbox.headers.get("access-control-allow-origin") !== "null" || !(await sandbox.json()).config) fail("sandbox state");
    const preflight = await fetch(base + route.replace("state", "config"), { method: "OPTIONS", headers: { origin: "null", "access-control-request-method": "POST" } });
    if (preflight.status !== 204 || preflight.headers.get("access-control-allow-origin") !== "null") fail("sandbox preflight");
    const foreign = await fetch(base + route, { headers: { origin: "https://evil.example" } });
    if (foreign.headers.has("access-control-allow-origin")) fail("foreign origin");
    const post = { method: 'POST', headers: { origin: 'null' } };
    if ((await fetch(base + '/armor/reload', post)).status !== 403) fail('unkeyed reload');
    const ready = await fetch(base + '/ready', { headers: { origin: 'null' } });
    const info = await ready.json();
    if (Object.keys(info).join() !== 'instance' || !info.instance || ready.headers.get('access-control-allow-origin') !== 'null') fail('readiness');
    const reload = await fetch(base + route.replace('state', 'reload'), post);
    if (reload.status !== 202 || (await reload.json()).instance !== info.instance) fail('reload');
    await new Promise(resolve => setTimeout(resolve, 600));
    if (statSync(manifest).mtimeMs <= 1000 || readFileSync(manifest, 'utf8') !== '{}') fail('manifest');
    await new Promise(resolve => service.close(resolve));
  `;
  const result = await runInChild(script, { ARMOR_TEST_HOME: dir });
  assert.equal(result.code, 0, `页面服务行为不符合预期：${result.err.trim() || result.out.trim()}`);
});

test("the page service only lets loopback origins read, and reports write failures", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "armor-svc-"));
  t.after(() => { chmodSync(dir, 0o755); rmSync(dir, { recursive: true, force: true }); });
  const script = `
    import { chmodSync, readFileSync } from "node:fs";
    import { join } from "node:path";
    import { startArmorService } from ${JSON.stringify(SERVICE_URL)};
    const home = process.env.ARMOR_TEST_HOME;
    const fail = (label, detail = "") => { console.error("FAIL " + label + " " + detail); process.exit(1); };
    const service = startArmorService({ home, port: 0 });
    if (!service.address()) await new Promise((resolve, reject) => { service.once("listening", resolve); service.once("error", reject); });
    const base = "http://127.0.0.1:" + service.address().port;
    const loopback = await fetch(base + "/armor/state", { headers: { origin: "http://127.0.0.1:5173" } });
    if (loopback.headers.get("access-control-allow-origin") !== "http://127.0.0.1:5173") fail("loopback origin");
    for (const origin of ["https://evil.example", "null", "http://127.0.0.1.evil.example"]) {
      const res = await fetch(base + "/armor/state", { headers: { origin } });
      if (res.headers.get("access-control-allow-origin") !== null) fail("origin " + origin);
    }
    const bad = await fetch(base + "/armor/config", { method: "POST", headers: { "content-type": "application/json" }, body: "{not json" });
    if (bad.status !== 400) fail("invalid json", bad.status);
    const good = await fetch(base + "/armor/config", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ showRewrite: false }) });
    if (good.status !== 200) fail("valid config", good.status);
    const file = join(home, "config.json");
    if (JSON.parse(readFileSync(file, "utf8")).showRewrite !== false) fail("config not written");
    chmodSync(home, 0o555);
    const denied = await fetch(base + "/armor/config", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ showRewrite: true }) });
    if (denied.status !== 400) fail("write failure must be reported", denied.status);
    if (JSON.parse(readFileSync(file, "utf8")).showRewrite !== false) fail("config changed despite failed write");
    chmodSync(home, 0o755);
    service.close();
    console.log("ok");
    process.exit(0);
  `;
  const result = await runInChild(script, { ARMOR_TEST_HOME: dir });
  assert.equal(result.code, 0, `页面服务行为不符合预期：${result.err.trim() || result.out.trim()}`);
});

// ---- 进程生命周期 ----

test("importing the plugin does not keep the process alive", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "armor-exit-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const entry = new URL("../index.mjs", import.meta.url).href;
  const result = await runInChild(`await import(${JSON.stringify(entry)});`, { HOME: dir, ARMOR_REWRITE_HOME: dir, ARMOR_SERVICE_PORT: "39436" }, 10000);
  assert.equal(result.code, 0, "端口空闲时 import 插件后进程必须能自己退出，否则 CI 的测试步骤会一直挂着");
});

// ---- 端口接管 ----

test("the page service takes over the port once the previous owner lets go", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "armor-takeover-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const script = `
    import { createServer } from "node:http";
    import { startArmorService } from ${JSON.stringify(SERVICE_URL)};
    const fail = (label) => { console.error("FAIL " + label); process.exit(1); };
    const port = 39437;
    const holder = createServer();
    await new Promise((resolve, reject) => { holder.once("error", reject); holder.listen(port, "127.0.0.1", resolve); });
    const service = startArmorService({ home: process.env.ARMOR_TEST_HOME, port });
    await new Promise((resolve) => setTimeout(resolve, 400));
    const early = service.listenerCount("listening");
    await new Promise((resolve) => setTimeout(resolve, 700));
    if (service.listening) fail("bound while the port was taken");
    // 重试期间监听器数量不能增长（成功后会清空，所以只能在端口还被占着时检查）。
    const late = service.listenerCount("listening");
    if (late > early) fail("listening listeners grow while retrying: " + early + " -> " + late);
    await new Promise((resolve) => holder.close(resolve));
    const deadline = Date.now() + 5000;
    while (!service.listening && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 100));
    if (!service.listening) fail("did not take over the port");
    const res = await fetch("http://127.0.0.1:" + port + "/armor/state");
    if (res.status !== 200) fail("state " + res.status);
    service.close();
    console.log("ok");
    process.exit(0);
  `;
  const result = await runInChild(script, { ARMOR_TEST_HOME: dir });
  assert.equal(result.code, 0, `端口接管失败：${result.err.trim() || result.out.trim()}`);
});

// ---- 流式 [DONE] 兜底 ----

test("a stream with no upstream [DONE] still terminates with exactly one [DONE]", async (t) => {
  const body = 'data: {"choices":[{"delta":{"content":"done"}}]}\n\n';
  const server = await fixture(t, (response) => {
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.end(body);
  });
  const adapter = await adapterFor(server, { releaseBytes: 1 });
  const response = await post(adapter, requestBody, true);
  assert.equal(response.status, 200);
  const text = await response.text();
  assert.ok(text.includes('"content":"done"'));
  assert.equal((text.match(/\[DONE\]/g) || []).length, 1, "客户端应收到恰好一个 [DONE]");
});

test("an upstream [DONE] is not duplicated by the close guard", async (t) => {
  const body = 'data: {"choices":[{"delta":{"content":"done"}}]}\n\ndata: [DONE]\n\n';
  const server = await fixture(t, (response) => {
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.end(body);
  });
  const adapter = await adapterFor(server, { releaseBytes: 1 });
  const response = await post(adapter, requestBody, true);
  const text = await response.text();
  assert.equal((text.match(/\[DONE\]/g) || []).length, 1, "重复的 [DONE] 会让客户端提前断开");
});

test("a quota-exhausted 429 is surfaced at once instead of retried", async (t) => {
  const quota = json(429, { error: { code: "insufficient_quota", message: "Free usage limit reached" } }, { "retry-after": "0" });
  const server = await fixture(t, quota, quota, quota);
  const adapter = await adapterFor(server);
  const response = await post(adapter, requestBody);
  assert.equal(server.requests.length, 1, "额度耗尽时重试没有意义，还会挡住 Magpie 换账号");
  assert.equal(response.status, 429);
});

test("a 429 that asks to wait longer than 5s is handed back instead of blocking", async (t) => {
  const slow = json(429, { error: { code: "rate_limit_error" } }, { "retry-after": "30" });
  const server = await fixture(t, slow, json(200, completion));
  const adapter = await adapterFor(server);
  const response = await post(adapter, requestBody);
  assert.equal(server.requests.length, 1);
  assert.equal(response.status, 429);
});

test("content that mentions [DONE] still gets exactly one real terminator", async (t) => {
  const body = 'data: {"choices":[{"delta":{"content":"SSE 用 data: [DONE] 收尾"}}]}\n\n';
  const server = await fixture(t, (response) => {
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.end(body);
  });
  const adapter = await adapterFor(server, { releaseBytes: 1 });
  const response = await post(adapter, requestBody, true);
  const text = await response.text();
  assert.ok(text.includes("SSE 用 data: [DONE] 收尾"));
  assert.equal((text.match(/^data: \[DONE\]$/gm) || []).length, 1, "正文里的 [DONE] 不能顶替终止帧");
});
