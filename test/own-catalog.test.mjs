import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// 与 ops-adapter 相同：插件导入时页面服务就会启动，先挑空闲端口并隔离 HOME。
const probe = createServer();
probe.listen(0, '127.0.0.1');
await once(probe, 'listening');
const pagePort = probe.address().port;
await new Promise((resolve) => probe.close(resolve));

const root = mkdtempSync(join(tmpdir(), 'armor-own-catalog-plugin-'));
process.env.HOME = root;
process.env.ARMOR_SERVICE_PORT = String(pagePort);
process.env.ARMOR_REWRITE = '1';
delete process.env.ARMOR_REWRITE_HOME;

const { default: ArmorPlugin } = await import('../index.mjs');

test('plugin catalog hook exposes opendesign armor aliases missing from /v1/models', async (t) => {
  const rows = [
    {
      id: 'armor/agy-app-claude-opus-5-5',
      display_name: 'Antigravity App (local) · Claude Opus 5.5',
      context_length: 1000000,
      reasoning: true,
      reasoning_levels: ['low', 'medium', 'high'],
    },
    {
      id: 'opendesign/deepseek-v4.1-flash-1214',
      display_name: 'DeepSeek V4.1 Flash 1214',
      magpie_label: 'DeepSeek V4.1 Flash 1214 · OpenDesign',
      context_length: 1048000,
      max_output_tokens: 384000,
      reasoning: true,
      reasoning_levels: ['low', 'high', 'max'],
    },
  ];
  const gateway = createServer((req, res) => {
    if (req.url === '/v1/models') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ data: rows }));
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end('{"error":"not found"}');
  });
  gateway.listen(0, '127.0.0.1');
  await once(gateway, 'listening');
  t.after(() => new Promise((resolve) => { gateway.closeAllConnections?.(); gateway.close(resolve); }));
  const baseURL = `http://127.0.0.1:${gateway.address().port}/v1`;
  const home = mkdtempSync(join(tmpdir(), 'armor-own-catalog-home-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));

  const hook = await ArmorPlugin({}, {
    baseURL,
    models: {},
    rewriter: { enabled: false, home },
    discover: true,
    tools: false,
    injectPrompts: false,
    normalize: false,
    rewrite: false,
    rewriteReview: false,
    minCompletion: 0,
    maxAttempts: 1,
    starvedMaxAttempts: 1,
    attemptTimeoutMs: 2000,
  });
  await hook.config({});

  let catalog = null;
  for (let i = 0; i < 150 && !catalog; i += 1) {
    try {
      const res = await fetch(`http://127.0.0.1:${pagePort}/armor/models?view=catalog`);
      if (res.ok) catalog = await res.json();
    } catch { }
    if (!catalog) await new Promise((resolve) => setTimeout(resolve, 30));
  }
  assert.ok(catalog, 'page catalog should become reachable');
  const ids = catalog.models.map((model) => model.id);
  const added = catalog.models.find((model) => model.id === 'armor/opendesign-deepseek-v4.1-flash-1214');
  assert.ok(added, 'armor alias for the opendesign model should be in the catalog: ' + ids.join(', '));
  assert.equal(added.label, 'OpenDesign · DeepSeek V4.1 Flash 1214');
  assert.equal(added.armor, true);
  assert.equal(added.bare, 'opendesign-deepseek-v4.1-flash-1214');
  assert.equal(ids.includes('opendesign/deepseek-v4.1-flash-1214'), true, 'raw upstream row stays');
  assert.equal(ids.filter((id) => id === 'armor/agy-app-claude-opus-5-5').length, 1, 'no duplicate armor rows');
  assert.equal(catalog.targets.some((target) => target.id === 'opendesign-deepseek-v4.1-flash-1214'), true);
  // 改写模型 / AI 审核模型可以保存这个别名。
  const save = await fetch(`http://127.0.0.1:${pagePort}/armor/config?view=config`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      rewriterModel: 'armor/opendesign-deepseek-v4.1-flash-1214',
      rewriteReviewModel: 'armor/opendesign-deepseek-v4.1-flash-1214',
    }),
  });
  assert.equal(save.status, 200);
  const saved = await save.json();
  assert.equal(saved.config.rewriterModel, 'armor/opendesign-deepseek-v4.1-flash-1214');
  assert.equal(saved.config.rewriteReviewModel, 'armor/opendesign-deepseek-v4.1-flash-1214');
});
