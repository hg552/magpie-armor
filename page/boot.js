// 带路页：整页跳到本机 3430 的 Armor 服务（页面 CSP 是 connect-src 'none'，不能 fetch 探测，只能整页跳）。
(async () => {
  let port = 3430;
  let service = "";
  try { await window.magpie?.ready; } catch {}
  try {
    const s = window.magpie?.service;
    if (typeof s === "string" && /^https?:\/\//.test(s)) service = s;
  } catch {}
  try {
    const o = await window.magpie?.options?.get?.();
    if (o && Number.isFinite(Number(o.port)) && Number(o.port) > 0) port = Number(o.port);
  } catch {}
  const base = (service || `http://127.0.0.1:${port}`).replace(/\/+$/, "");
  try {
    const said = document.getElementById("said");
    if (said) said.textContent = "正在连接 " + base + " …";
  } catch {}
  let tries = 0;
  const go = () => { try { location.replace(base + "/"); } catch {} };
  go();
  // 宿主还没起好时，WebKit 会静默停在带路页；隔 1.5s 再跳，最多 20 次。
  const timer = setInterval(() => {
    tries += 1;
    if (tries > 20) { clearInterval(timer); return; }
    const said = document.getElementById("said");
    if (said) said.textContent = "正在等待插件宿主启动… (" + tries + "/20)";
    go();
  }, 1500);
})();
