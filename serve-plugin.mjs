// 把插件当成本地 provider 跑起来：测的就是插件本体（含重试/预算地板/流式），
// 后端仍是 magpie 网关 → 上游。生产里多的一跳是 magpie 自己的路由。
import { createServer } from "node:http";
import ArmorPlugin from "./index.mjs";
const PORT = Number(process.env.PORT || 3431);
const STREAM_PREFILL = process.env.STREAM_PREFILL !== "0";
const hook = await ArmorPlugin({}, {
  baseURL: "http://127.0.0.1:3425/v1",
  discover: true,
  attemptTimeoutMs: 200000,
  streamPrefill: STREAM_PREFILL,
});
const loader = await hook.auth.loader(async () => ({ type: "api", key: "armor-local" }));
createServer(async (req, res) => {
  if (req.method !== "POST" || !String(req.url).includes("/chat/completions")) { res.writeHead(404).end(); return; }
  const chunks = [];
  for await (const c of req) chunks.push(c);
  try {
    const r = await loader.fetch(loader.baseURL + "/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer armor-local" },
      body: Buffer.concat(chunks).toString("utf8"),
    });
    res.writeHead(r.status, { "content-type": r.headers.get("content-type") || "text/event-stream", "cache-control": "no-cache" });
    if (r.body) for await (const chunk of r.body) res.write(chunk);
    res.end();
  } catch (e) {
    res.writeHead(500, { "content-type": "application/json" }).end(JSON.stringify({ error: { message: String(e) } }));
  }
}).listen(PORT, "127.0.0.1", () => console.log("ready " + PORT + " prefill=" + STREAM_PREFILL));
