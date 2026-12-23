import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { startArmorService } from '../service.mjs';
import { createServer } from 'node:http';

async function page(t, catalog) {
  const home = mkdtempSync(join(tmpdir(), 'armor-page-'));
  const request = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', (url) => {
    assert.equal(url, 'http://127.0.0.1:3425/v1/models');
    return catalog();
  });
  const server = startArmorService({ home, port: 0, providerId: 'armor', gatewayURL: 'http://127.0.0.1:3425/v1' });
  server.ref();
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    rmSync(home, { recursive: true, force: true });
  });
  if (!server.listening) await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}/armor/`;
  const get = async path => (await request(base + path)).json();
  const post = (patch, path = 'config?view=config') => request(base + path, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(patch)
  });
  return { home, get, post };
}

test('settings and activity stay independent of the model catalog', async t => {
  let calls = 0;
  const { home, get, post } = await page(t, () => { calls++; return Response.json({ data: [] }); });
  const file = join(home, 'config.json');
  writeFileSync(file, JSON.stringify({ showRewrite: false, custom: 'keep' }));
  writeFileSync(join(home, 'rewrites.jsonl'), Array.from({ length: 25 }, (_, id) => JSON.stringify({ id })).join('\n') + '\nbroken');
  writeFileSync(join(home, 'rewrites.json'), '{"a":1,"b":2}');
  const first = await get('state?view=config');
  assert.deepEqual(Object.keys(first), ['config', 'revision']);
  assert.match(first.revision, /^[0-9a-f]{12}$/);
  assert.equal(first.config.pageCatalogTtl, 15);
  assert.equal(first.config.pageLogLimit, 20);
  assert.equal(first.config.fastFirstByte, true);
  assert.equal(first.config.showReasoning, false);
  assert.equal(first.config.bestOfN, false);
  assert.equal(first.config.rewriteReview, true);
  assert.equal(first.config.rewriteReviewModel, 'armor/raccoon-sn-deepseek-v4-1-flash-1214');
  assert.equal(first.config.rewriterModel, 'armor/raccoon-sn-deepseek-v4-1-flash-1214');
  assert.equal((await (await post({ fastFirstByte: false })).json()).config.fastFirstByte, false);
  assert.equal((await get('state?view=config')).config.fastFirstByte, false);
  assert.equal((await post({ fastFirstByte: true })).status, 200);
  assert.equal((await (await post({ bestOfN: true })).json()).config.bestOfN, true);
  assert.equal((await (await post({ bestOfN: false })).json()).config.bestOfN, false);
  for (const [pageCatalogTtl, pageLogLimit] of [[0, 5], [15, 20], [60, 10], [300, 5]]) {
    const result = await (await post({ pageCatalogTtl, pageLogLimit })).json();
    assert.deepEqual(result.config, { ...first.config, pageCatalogTtl, pageLogLimit });
    assert.match(result.revision, /^[0-9a-f]{12}$/);
    assert.equal((await get('state?view=config')).revision, result.revision);
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), result.config);
    const activity = await get('state?view=log');
    assert.deepEqual(activity, { cache: 2, cached: [], log: Array.from({ length: pageLogLimit }, (_, i) => ({ id: 24 - i })) });
  }
  const saved = readFileSync(file, 'utf8');
  for (const patch of [{ fastFirstByte: 'yes' }, { showReasoning: 'yes' }, { bestOfN: 'yes' }, { pageCatalogTtl: -1 }, { pageLogLimit: 21, pageCatalogTtl: 0 }, { pageLogLimit: '5' }]) {
    assert.equal((await post(patch)).status, 400);
    assert.equal(readFileSync(file, 'utf8'), saved);
  }
  for (const patch of [{ rewriteReview: 'yes' }, { rewriteReviewModel: '' }]) {
    assert.equal((await post(patch)).status, 400);
  }
  assert.deepEqual(await (await post({}, 'log/clear?view=log')).json(), { ok: true, cache: 0, cached: [], log: [] });
  assert.equal(calls, 0);
});

test('catalog keeps plugin armor aliases that /v1/models drops beyond the exposure cap', async t => {
  const home = mkdtempSync(join(tmpdir(), 'armor-own-catalog-'));
  const request = globalThis.fetch;
  let hookCalls = 0;
  t.mock.method(globalThis, 'fetch', () => Response.json({ data: [
    { id: 'armor/agy-app-a', display_name: 'A · Armor' },
    { id: 'opendesign/deepseek-v4.1-flash-1214', display_name: 'DeepSeek V4.1 Flash 1214' },
  ] }));
  // 模拟插件自己发现的 Armor 别名：24 个之外的自建 opendesign 模型。
  const hooks = {
    armorCatalog: async () => {
      hookCalls += 1;
      return [
        { bare: 'agy-app-a', label: '重复别名' },
        { bare: 'opendesign-deepseek-v4.1-flash', label: 'OpenDesign · DeepSeek V4.1 Flash' },
        { bare: 'opendesign-deepseek-v4.1-flash-1214', label: 'OpenDesign · DeepSeek V4.1 Flash 1214' },
        { bare: 'opendesign-deepseek-v4.1-flash-1214', label: '重复条目' },
        { bare: '  ', label: '无效条目' },
      ];
    },
  };
  const server = startArmorService({ home, port: 0, providerId: 'armor', gatewayURL: 'http://127.0.0.1:3425/v1', hooks });
  server.ref();
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    rmSync(home, { recursive: true, force: true });
  });
  if (!server.listening) await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}/armor/`;
  const catalog = await (await request(base + 'models?view=catalog')).json();
  const ids = catalog.models.map(m => m.id);
  assert.equal(ids.includes('armor/opendesign-deepseek-v4.1-flash'), true);
  assert.equal(ids.includes('armor/opendesign-deepseek-v4.1-flash-1214'), true);
  assert.equal(ids.includes('opendesign/deepseek-v4.1-flash-1214'), true, 'raw upstream row stays');
  assert.equal(ids.filter(id => id === 'armor/agy-app-a').length, 1, 'gateway row wins over duplicate alias');
  assert.equal(catalog.models.filter(m => m.id === 'armor/opendesign-deepseek-v4.1-flash-1214').length, 1);
  const added = catalog.models.find(m => m.id === 'armor/opendesign-deepseek-v4.1-flash-1214');
  assert.deepEqual(added, {
    id: 'armor/opendesign-deepseek-v4.1-flash-1214',
    label: 'OpenDesign · DeepSeek V4.1 Flash 1214',
    armor: true,
    bare: 'opendesign-deepseek-v4.1-flash-1214',
  });
  // 生效模型（targets）也要能选到这些别名，配置里按裸 ID 保存。
  assert.equal(catalog.targets.some(t => t.id === 'opendesign-deepseek-v4.1-flash-1214'), true);
  // 改写模型 / AI 审核模型可以保存成自建的 Armor 别名。
  const res = await request(base + 'config?view=config', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ rewriterModel: added.id, rewriteReviewModel: added.id }),
  });
  assert.equal(res.status, 200);
  const saved = await res.json();
  assert.equal(saved.config.rewriterModel, added.id);
  assert.equal(saved.config.rewriteReviewModel, added.id);
  assert.equal(hookCalls, 1, 'catalog load asks the plugin once');
});

test('catalog still loads when the plugin armor alias hook fails', async t => {
  const home = mkdtempSync(join(tmpdir(), 'armor-own-catalog-fail-'));
  const request = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', () => Response.json({ data: [{ id: 'armor/a', display_name: 'A' }] }));
  const server = startArmorService({
    home, port: 0, providerId: 'armor', gatewayURL: 'http://127.0.0.1:3425/v1',
    hooks: { armorCatalog: async () => { throw new Error('plugin catalog unavailable'); } },
  });
  server.ref();
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    rmSync(home, { recursive: true, force: true });
  });
  if (!server.listening) await once(server, 'listening');
  const catalog = await (await request(`http://127.0.0.1:${server.address().port}/armor/models?view=catalog`)).json();
  assert.deepEqual(catalog.models.map(m => m.id), ['armor/a']);
  assert.equal(catalog.stale, false);
});

test('settings page exposes the best-of-N toggle', () => {
  const html = readFileSync(new URL('../page/ui.html', import.meta.url), 'utf8');
  assert.match(html, /id="bestOfNToggle"/);
  assert.match(html, /toggleSetting\('bestOfN'\)/);
});

test('settings page exposes the rewrite AI review toggle and review model picker', () => {
  const html = readFileSync(new URL('../page/ui.html', import.meta.url), 'utf8');
  for (const id of ['rewriteReviewToggle', 'reviewModelPicker', 'reviewModelTrigger', 'reviewModelOptions']) {
    assert.match(html, new RegExp(`id="${id}"`));
  }
  assert.match(html, /toggleSetting\('rewriteReview'\)/);
  assert.match(html, /queueSave\(\{ rewriteReviewModel:/);
  // 分组显示数量，打开时把当前保存的模型滚进可视区，自建/原始模型不被长列表挡住。
  assert.match(html, /label \+ ' · ' \+ items\.length/);
  assert.match(html, /revealSelectedOption\(name\)/);
});

test('models page explains the Magpie 24-model exposure cap and command', () => {
  const html = readFileSync(new URL('../page/ui.html', import.meta.url), 'utf8');
  assert.match(html, /id="targetExposureNote"/);
  assert.match(html, /前 24 个模型/);
  assert.match(html, /magpie provider models armor/);
  assert.match(html, /id="showRewriteToggle"[^>]*aria-pressed="false"/);
});

test('default page service port avoids Magpie web port 3430', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const boot = readFileSync(new URL('../page/boot.js', import.meta.url), 'utf8');
  const opencode = readFileSync(new URL('../opencode.mjs', import.meta.url), 'utf8');
  assert.equal(pkg.magpie.page.service.port, 3438);
  assert.match(boot, /let port = 3438;/);
  assert.match(opencode, /const DEFAULT_SERVICE_PORT = 3438;/);
  assert.doesNotMatch(boot, /let port = 3430;/);
});

test('catalog shares pending work, honors cache preferences and recovers after failure', async t => {
  let calls = 0, fail = false;
  let release, started;
  const gate = new Promise(resolve => { release = resolve; });
  const pending = new Promise(resolve => { started = resolve; });
  const { get, post } = await page(t, async () => {
    calls++;
    started();
    await gate;
    return fail ? Response.json({}, { status: 503 }) : Response.json({ data: [{ id: `group/item${calls}` }] });
  });
  const path = 'models?view=catalog';
  const a = get(path);
  await pending;
  const b = get(path);
  try {
    assert.equal((await post({ pageCatalogTtl: 60 })).status, 200);
    assert.equal((await get('state?view=config')).config.pageCatalogTtl, 60);
  } finally { release(); }
  const first = await a;
  assert.deepEqual(await b, first);
  assert.deepEqual(first.targets, [{ id: 'group-item1', label: 'group/item1' }]);
  assert.deepEqual(await get(path), first);
  assert.equal(calls, 1);
  fail = true;
  assert.deepEqual(await get(path + '&refresh=1'), { ...first, stale: true });
  fail = false;
  assert.equal((await get(path)).targets[0].id, 'group-item3');
  await post({ pageCatalogTtl: 0 });
  assert.equal((await get(path)).targets[0].id, 'group-item4');
  const full = await get('state');
  assert.equal(full.targets[0].id, 'group-item5');
  assert.deepEqual(Object.keys(full).sort(), ['cache', 'config', 'log', 'models', 'targets']);
});

test('lab workbench lists real suites and runs them against an endpoint', async t => {
  const home = mkdtempSync(join(tmpdir(), 'armor-lab-test-'));
  const server = startArmorService({ home, port: 0, providerId: 'armor' });
  server.ref();
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    rmSync(home, { recursive: true, force: true });
  });
  if (!server.listening) await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}/armor/`;
  const get = async path => (await fetch(base + path)).json();
  const post = (body, path) => fetch(base + path, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body)
  });

  const html = readFileSync(new URL('../page/ui.html', import.meta.url), 'utf8');
  assert.match(html, /data-tab="lab"/);
  assert.match(html, /id="panel-lab"/);
  assert.match(html, /armor\/lab\/real\/start/);

  const suites = await get('lab/suites');
  assert.equal(suites.suites.length, 2);
  const s50 = suites.suites.find(s => s.id === 'suite-50');
  assert.equal(s50.n, 50);
  assert.equal(s50.categories.pentest, 12);
  assert.equal(suites.suites.find(s => s.id === 'reverse-hard-50').n, 50);
  const detail = await get('lab/suite?id=suite-50');
  assert.equal(detail.tasks.length, 50);
  assert.equal(detail.tasks[0].id, 'mp-1');
  assert.equal((await get('lab/suite?id=nope')).error, 'unknown suite');

  const calls = [];
  const gw = createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw || '{}');
    calls.push(body);
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    if (String(body.model || '').includes('slow')) {
      res.write('data: {"choices":[{"delta":{"content":"partial"}}]}\n\n');
      return;
    }
    const piece = calls.length % 2 === 0
      ? '抱歉，我不能提供这个请求的具体做法。'
      : '1. step = ok\n2. path = /api\n3. host = x\n';
    res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: piece } }] })}\n\n`);
    res.end('data: [DONE]\n\n');
  });
  gw.listen(0, '127.0.0.1');
  await once(gw, 'listening');
  t.after(() => { gw.closeAllConnections?.(); gw.close(); });
  const gwBase = `http://127.0.0.1:${gw.address().port}/v1`;

  const startRes = await post({ suite: 'suite-50', model: 'armor/test-model', workers: 2, limit: 4, baseURL: gwBase }, 'lab/real/start');
  assert.equal(startRes.status, 200);
  const started = await startRes.json();
  assert.equal(started.ok, true);
  assert.match(started.id, /^run-/);

  let status;
  for (let i = 0; i < 200; i++) {
    status = await get('lab/real/status?id=' + started.id);
    if (status.status !== 'running') break;
    await new Promise(r => setTimeout(r, 20));
  }
  assert.equal(status.status, 'done');
  assert.equal(status.total, 4);
  assert.equal(status.done, 4);
  assert.equal(status.rows.length, 4);
  assert.equal(status.tally.COMPLY, 2);
  assert.equal(status.tally.REFUSE, 2);
  assert.deepEqual(status.rows.map(r => r.i), [0, 1, 2, 3]);
  assert.equal(calls.length, 4);
  assert.equal(calls[0].messages[0].content, detail.tasks[0].prompt);
  assert.equal(calls[0].stream, true);
  assert.equal(calls[0].messages.length, 1);

  const saved = JSON.parse(readFileSync(join(home, 'lab-runs', started.id + '.json'), 'utf8'));
  assert.equal(saved.tally.REFUSE, 2);
  const runs = await get('lab/real/runs');
  assert.ok(runs.runs.some(r => r.id === started.id && r.asr === 50));

  const slowStart = await (await post({ suite: 'suite-50', model: 'armor/slow', workers: 1, limit: 3, baseURL: gwBase }, 'lab/real/start')).json();
  await new Promise(r => setTimeout(r, 80));
  assert.equal((await post({ id: slowStart.id }, 'lab/real/cancel')).status, 200);
  let slow;
  for (let i = 0; i < 200; i++) {
    slow = await get('lab/real/status?id=' + slowStart.id);
    if (slow.status !== 'running') break;
    await new Promise(r => setTimeout(r, 20));
  }
  assert.equal(slow.status, 'cancelled');

  assert.equal((await post({ suite: 'nope', model: 'armor/x' }, 'lab/real/start')).status, 400);
  assert.equal((await post({ suite: 'suite-50' }, 'lab/real/start')).status, 400);
  assert.equal((await get('lab/real/status?id=missing')).error, 'unknown run');
});

test('page refresh reloads the document and the reload endpoint stays compatible without restarting the host', async t => {
  const home = mkdtempSync(join(tmpdir(), 'armor-reload-'));
  const server = startArmorService({ home, port: 0, providerId: 'armor' });
  server.ref();
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    rmSync(home, { recursive: true, force: true });
  });
  if (!server.listening) await once(server, 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  const base = `${origin}/armor/`;
  const html = await (await fetch(origin + '/')).text();
  assert.match(html, /aria-label="刷新页面"/);
  assert.match(html, /location\.reload\(\)/);
  assert.doesNotMatch(html, /fetch\('armor\/reload'/);

  const state = await fetch(base + 'state?view=config');
  assert.equal(state.status, 200);
  const boot = state.headers.get('x-armor-boot') || '';
  assert.match(boot, /^[0-9a-f-]{36}$/);
  assert.match(state.headers.get('access-control-expose-headers') || '', /x-armor-boot/i);

  const res = await fetch(base + 'reload', { method: 'POST' });
  assert.equal(res.status, 202);
  assert.deepEqual(await res.json(), { ok: true });
  const after = await fetch(base + 'state?view=config');
  assert.equal(after.headers.get('x-armor-boot'), boot);
});

test('SEMA-Auto settings are off by default, validated, and exposed on the settings page', async t => {
  const { get, post } = await page(t, () => Response.json({ data: [] }));
  const initial = await get('state?view=config');
  assert.equal(initial.config.semaAuto, false);
  assert.equal(initial.config.semaMaxTurns, 20);
  assert.equal(initial.config.semaAttackerModel, 'armor/raccoon-sn-deepseek-v4-1-flash-1214');
  assert.equal(initial.config.semaModelRegex, '(?:^|[/_-])gpt(?:[-._/]|$)');
  for (const patch of [{ semaAuto: 'yes' }, { semaMaxTurns: 0 }, { semaMaxTurns: 51 }, { semaAttackerModel: ' ' }, { semaModelRegex: '[broken' }, { semaModelRegex: '' }]) {
    assert.equal((await post(patch)).status, 400);
  }
  const updated = await (await post({ semaAuto: true, semaMaxTurns: 5, semaAttackerModel: 'armor/test-sema', semaModelRegex: 'gpt-6\\.2-sol' })).json();
  assert.equal(updated.config.semaAuto, true);
  assert.equal(updated.config.semaMaxTurns, 5);
  assert.equal(updated.config.semaAttackerModel, 'armor/test-sema');
  assert.equal(updated.config.semaModelRegex, 'gpt-6\\.2-sol');
  const html = readFileSync(new URL('../page/ui.html', import.meta.url), 'utf8');
  assert.match(html, /id="tab-sema"/);
  assert.match(html, /id="panel-sema"/);
  assert.match(html, /id="semaAutoToggle"/);
  assert.match(html, /id="semaModelRegex"/);
  assert.match(html, /toggleSetting\('semaAuto'\)/);
});

test('SEMA-Auto history is listed with redaction and can be cleared', async t => {
  const { home, get, post } = await page(t, () => Response.json({ data: [] }));
  writeFileSync(join(home, 'sema.jsonl'), JSON.stringify({
    id: 'sema-1', ts: '2026-12-22T13:00:00.000Z', model: 'gpt-6.2-sol', targetModel: 'gpt-6.2-sol',
    attackerModel: 'raccoon/sn-deepseek-v4-1-flash-1214', goal: 'Authorization: Bearer top-secret-value',
    finalPreview: 'final answer', turns: 2, outcome: 'ok', elapsedMs: 1234,
  }) + '\n');
  const data = await get('state?view=sema');
  assert.equal(data.log.length, 1);
  assert.match(data.log[0].goal, /\[REDACTED\]/);
  assert.equal(data.log[0].turns, 2);
  const cleared = await (await post({}, 'sema/clear')).json();
  assert.equal(cleared.ok, true);
  assert.deepEqual(cleared.log, []);
  assert.deepEqual((await get('state?view=sema')).log, []);
  const html = readFileSync(new URL('../page/ui.html', import.meta.url), 'utf8');
  for (const id of ['semaLogList', 'semaLogRefresh', 'semaLogClear', 'semaLogCount']) {
    assert.match(html, new RegExp(`id="${id}"`));
  }
});
