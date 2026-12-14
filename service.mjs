// Armor 页面的本地服务：随插件宿主启动，负责页面、配置、状态和开关。
// 改写本体在 opencode.mjs 的 fetch 里；这里只读写同一份 config.json / 缓存 / 日志。
import http from "node:http";
import { randomBytes } from "node:crypto";
import { utimesSync, statSync, chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync, openSync, writeSync, fsyncSync, closeSync, renameSync, unlinkSync } from "node:fs";
import { join } from "node:path";
const UI_HTML = (() => {
  try { return readFileSync(new URL("./page/ui.html", import.meta.url), "utf8"); }
  catch { return '<!doctype html><meta charset="utf-8"><body style="font:14px system-ui;padding:24px">UI 文件缺失：page/ui.html</body>'; }
})();

// 临时文件 → fsync → rename：进程被杀或写一半断电时留下的是旧文件，不是半个 JSON。
// tmp 带 pid + 随机后缀，避免并发写入互相踩；rename 在 Windows 上以 REPLACE_EXISTING 覆盖。
export function writeJsonAtomic(file, value) {
  const text = JSON.stringify(value, null, 2);
  const tmp = `${file}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  let fd;
  try {
    fd = openSync(tmp, "w");
    writeSync(fd, text);
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(tmp, file);
    return true;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) { try { closeSync(fd); } catch {} }
    try { unlinkSync(tmp); } catch {}
  }
}

let server = null;

export function startArmorService({ home, port, providerId = "", fallbackModels = [], defaultRewriterModel = "armor/opencode-go-deepseek-v4.1-flash", spec = "", cli = "" }) {
  if (server && server.listening) return server;
  if (server) {
    try { server.close(); } catch {}
    server = null;
  }
  try { mkdirSync(home, { recursive: true }); } catch {}
  const configFile = join(home, "config.json");
  const cacheFile = join(home, "rewrites.json");
  const logFile = join(home, "rewrites.jsonl");
  const DEFAULTS = {
    rewrite: true,
    showRewrite: true,
    rewriterModel: defaultRewriterModel,
    targets: ["*"],
    claudeModels: [],
  };

  const readConfig = () => {
    try { return { ...DEFAULTS, ...JSON.parse(readFileSync(configFile, "utf8")) }; }
    catch { return { ...DEFAULTS }; }
  };
  try {
    if (!existsSync(configFile)) writeJsonAtomic(configFile, DEFAULTS);
  } catch {}

  let modelsAt = 0;
  let modelsCache = { all: [], targets: [] };
  const fallbackTargets = fallbackModels.map((id) => ({ id, label: id }));
  async function listModels() {
    if (Date.now() - modelsAt < 15000 && modelsCache.all.length) return modelsCache;
    try {
      const res = await fetch("http://127.0.0.1:3425/v1/models", { signal: AbortSignal.timeout(5000) });
      const data = await res.json();
      const prefix = providerId ? providerId + "/" : "";
      const all = (data?.data || []).map((m) => {
        const id = String(m.id);
        const armor = !!prefix && id.startsWith(prefix);
        return {
          id,
          label: String(m.display_name || m.id),
          armor,
          bare: armor ? id.slice(prefix.length) : id.replace(/\//g, "-"),
        };
      });
      const targets = [];
      const seen = new Set();
      for (const m of all) {
        if (!m.armor) continue;
        if (seen.has(m.bare)) continue;
        seen.add(m.bare);
        targets.push({ id: m.bare, label: m.label });
      }
      modelsCache = { all, targets: targets.length ? targets : fallbackTargets };
      modelsAt = Date.now();
    } catch {
      if (!modelsCache.all.length) modelsCache = { all: fallbackTargets, targets: fallbackTargets };
    }
    return modelsCache;
  }

  const readLog = () => {
    const log = [];
    try {
      const lines = readFileSync(logFile, "utf8").trim().split("\n").filter(Boolean).slice(-20).reverse();
      for (const line of lines) { try { log.push(JSON.parse(line)); } catch {} }
    } catch {}
    return log;
  };
  const cacheCount = () => {
    try { return Object.keys(JSON.parse(readFileSync(cacheFile, "utf8"))).length; } catch { return 0; }
  };
  const payload = async () => {
    const models = await listModels();
    return { config: readConfig(), models: models.all, targets: models.targets, cache: cacheCount(), log: readLog() };
  };

  // 只对回环页面开放读取；不再下发通配 CORS，避免任意网页读改写日志。
  const CORS = {
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type",
    "access-control-max-age": "600",
  };
  const LOOPBACK_ORIGIN = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;
  const pageKey = randomBytes(32).toString('hex');
  const instance = randomBytes(16).toString('hex');
  const pageHtml = UI_HTML.replaceAll("fetch('/armor/", "fetch('/" + pageKey + "/armor/");
  function corsHeaders(req) {
    const origin = String(req.headers.origin || "");
    // Only the sandbox page served by this process knows the private route.
    if (origin === 'null' && req.url.startsWith('/' + pageKey + '/armor/')) {
      return { ...CORS, 'access-control-allow-origin': 'null', vary: 'Origin' };
    }
    if (origin && LOOPBACK_ORIGIN.test(origin)) {
      return { ...CORS, "access-control-allow-origin": origin, vary: "Origin" };
    }
    return CORS;
  }
  server = http.createServer(async (req, res) => {
    let pathname = new URL(req.url, "http://127.0.0.1").pathname;
    const privateRoute = pathname.startsWith('/' + pageKey + '/armor/');
    if (req.method === 'GET' && pathname === '/ready') {
      res.writeHead(200, { 'cache-control': 'no-store', 'content-type': 'application/json', 'access-control-allow-origin': 'null' });
      res.end(JSON.stringify({ instance }));
      return;
    }
    if (privateRoute) pathname = pathname.slice(pageKey.length + 1);
    if (req.method === "OPTIONS") {
      res.writeHead(204, corsHeaders(req));
      res.end();
      return;
    }
    if (req.method === "GET" && pathname === "/") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "content-security-policy": "default-src 'self'; connect-src 'self' http://127.0.0.1:" + port + "; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
        ...corsHeaders(req),
      });
      res.end(pageHtml);
      return;
    }
    if (req.method === "GET" && (pathname === "/armor/state" || pathname === "/armor/models")) {
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store", ...corsHeaders(req) });
      res.end(JSON.stringify(await payload()));
      return;
    }
    if (req.method === "POST" && pathname === "/armor/log/clear") {
      let ok = true;
      try {
        mkdirSync(home, { recursive: true });
        writeFileSync(logFile, "", { mode: 0o600 });
        chmodSync(logFile, 0o600);
      } catch { ok = false; }
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store", ...corsHeaders(req) });
      res.end(JSON.stringify({ ...(await payload()), ok }));
      return;
    }
    if (req.method === "POST" && pathname === "/armor/reload") {
      const reply = (status, data) => {
        res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...corsHeaders(req) });
        res.end(JSON.stringify(data));
      };
      if (!privateRoute && req.headers.origin) return reply(403, { ok: false });
      if (!spec) return reply(503, { ok: false });
      // Magpie compares the installed manifest mtime in listStamp(). Keep Armor enabled.
      try {
        const manifest = /[\\/]node_modules[\\/]/.test(spec)
          ? join(spec.split(/[\\/]node_modules[\\/]/)[0], 'package.json')
          : join(spec, 'package.json');
        const { atime } = statSync(manifest);
        reply(202, { ok: true, instance });
        setTimeout(() => {
          try { utimesSync(manifest, atime, new Date()); }
          catch (error) { console.error('[armor] reload:', error.message); }
        }, 300);
      } catch { reply(503, { ok: false }); }
      return;
    }
    if (req.method === "POST" && (pathname === "/armor/config" || pathname === "/armor/toggle")) {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      try {
        const patch = JSON.parse(raw || "{}");
        const next = { ...readConfig() };
        if (typeof patch.rewrite === "boolean") next.rewrite = patch.rewrite;
        if (typeof patch.showRewrite === "boolean") next.showRewrite = patch.showRewrite;
        if (typeof patch.rewriterModel === "string" && patch.rewriterModel) next.rewriterModel = patch.rewriterModel;
        if (Array.isArray(patch.targets)) next.targets = [...new Set(patch.targets.map(String))];
        if (Array.isArray(patch.claudeModels)) next.claudeModels = [...new Set(patch.claudeModels.map(String).filter(Boolean))].slice(0, 200);
        // 原子写之前先校验：坏数据不落盘，readConfig 始终能读回上一个有效版本。
        if (typeof next.rewrite !== "boolean" || typeof next.showRewrite !== "boolean") throw new Error("invalid config");
        if (!writeJsonAtomic(configFile, next)) throw new Error("write failed");
      } catch (error) {
        // 落盘失败要如实告诉页面：否则界面会显示已保存，实际配置还是旧的。
        res.writeHead(400, { "content-type": "application/json", "cache-control": "no-store", ...corsHeaders(req) });
        res.end(JSON.stringify({ error: String(error?.message || "invalid config") }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store", ...corsHeaders(req) });
      res.end(JSON.stringify(await payload()));
      return;
    }
    res.writeHead(404, { "content-type": "application/json", ...corsHeaders(req) });
    res.end('{"error":"not found"}');
  });
  server.on("close", () => { server = null; });
  // 升级插件时新旧宿主会短暂同时占着端口。旧宿主退出后要自己接上：
  // 否则页面会一直连不上，而 EADDRINUSE 原本是静默的，只能靠手动开关插件恢复。
  let bindAttempts = 0;
  // 回调只注册一次：每次重试都带回调会在同一个 Server 上越挂越多，超过 10 个就触发泄漏警告。
  server.once("listening", () => {
    try { console.error(`[armor] page service on http://127.0.0.1:${port}`); } catch {}
  });
  const listen = () => server.listen(port, "127.0.0.1");
  server.on("error", (error) => {
    if (error && error.code === "EADDRINUSE" && bindAttempts < 20) {
      bindAttempts++;
      const retry = setTimeout(() => {
        if (server && !server.listening) { try { listen(); } catch {} }
      }, 300);
      retry.unref?.();
      return;
    }
    if (error) {
      try { console.error("[armor] service:", error.message); } catch {}
    }
  });
  listen();
  // 页面服务不应该把进程「钉」在事件循环上：插件宿主和测试进程都有自己的生命周期。
  // 不 unref 的话，端口空闲的环境（CI、干净的机器）里只要 import 插件，进程就永远不退出。
  server.unref?.();
  return server;
}
