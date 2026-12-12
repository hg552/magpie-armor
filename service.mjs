// Armor 页面的本地服务：随插件宿主启动，负责页面、配置、状态和开关。
// 改写本体在 opencode.mjs 的 fetch 里；这里只读写同一份 config.json / 缓存 / 日志。
import http from "node:http";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawn } from "node:child_process";

const UI_HTML = (() => {
  try { return readFileSync(new URL("./page/ui.html", import.meta.url), "utf8"); }
  catch { return '<!doctype html><meta charset="utf-8"><body style="font:14px system-ui;padding:24px">UI 文件缺失：page/ui.html</body>'; }
})();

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
    if (!existsSync(configFile)) writeFileSync(configFile, JSON.stringify(DEFAULTS, null, 2));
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

  const CORS = {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type",
    "access-control-max-age": "600",
  };
  server = http.createServer(async (req, res) => {
    const pathname = new URL(req.url, "http://127.0.0.1").pathname;
    if (req.method === "OPTIONS") {
      res.writeHead(204, CORS);
      res.end();
      return;
    }
    if (req.method === "GET" && pathname === "/") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "content-security-policy": "default-src 'self'; connect-src 'self' http://127.0.0.1:" + port + "; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
        ...CORS,
      });
      res.end(UI_HTML);
      return;
    }
    if (req.method === "GET" && (pathname === "/armor/state" || pathname === "/armor/models")) {
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store", ...CORS });
      res.end(JSON.stringify(await payload()));
      return;
    }
    if (req.method === "POST" && pathname === "/armor/reload") {
      res.writeHead(202, { "content-type": "application/json", "cache-control": "no-store", ...CORS });
      res.end('{"ok":true}');
      const bin = [cli, process.env.MAGPIE_CLI, "/Applications/magpie.app/Contents/MacOS/magpie", "/usr/local/bin/magpie", "/opt/homebrew/bin/magpie"]
        .filter(Boolean)
        .find((p) => { try { return existsSync(p); } catch { return false; } }) || "magpie";
      if (spec) {
        const q = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
        const cmd = `sleep 0.4; ${q(bin)} plugin off ${q(spec)}; sleep 0.5; ${q(bin)} plugin on ${q(spec)}`;
        try { spawn("/bin/sh", ["-c", cmd], { detached: true, stdio: "ignore" }).unref(); } catch {}
      }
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
        writeFileSync(configFile, JSON.stringify(next, null, 2));
      } catch {}
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store", ...CORS });
      res.end(JSON.stringify(await payload()));
      return;
    }
    res.writeHead(404, { "content-type": "application/json", ...CORS });
    res.end('{"error":"not found"}');
  });
  server.on("close", () => { server = null; });
  server.on("error", (error) => {
    if (error && error.code !== "EADDRINUSE") {
      try { console.error("[armor] service:", error.message); } catch {}
    }
  });
  server.listen(port, "127.0.0.1", () => {
    try { console.error(`[armor] page service on http://127.0.0.1:${port}`); } catch {}
  });
  return server;
}
