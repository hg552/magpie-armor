import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { fixture } from './fixture.mjs';
import { startArmorService } from '../service.mjs';

// 首字等待的窗口默认 120ms：快放在普通开头必须绕开它，可疑开头必须保住它。
const home = mkdtempSync(join(tmpdir(), 'armor-latency-'));
process.env.HOME = home;
process.env.ARMOR_REWRITE_HOME = join(home, 'page');
process.env.ARMOR_SERVICE_PORT = '0';
const page = startArmorService({ home: process.env.ARMOR_REWRITE_HOME, port: 0 });
page.ref();
if (!page.listening) await once(page, 'listening');
after(async () => {
  await new Promise(resolve => page.close(resolve));
  rmSync(home, { recursive: true, force: true });
});
const { default: plugin } = await import('../index.mjs');
const configUrl = `http://127.0.0.1:${page.address().port}/armor/config?view=config`;
async function setFastFirstByte(fastFirstByte) {
  const response = await fetch(configUrl, { method: 'POST', body: JSON.stringify({ fastFirstByte }) });
  assert.equal((await response.json()).config.fastFirstByte, fastFirstByte);
}
async function setShowReasoning(showReasoning) {
  const response = await fetch(configUrl, { method: 'POST', body: JSON.stringify({ showReasoning }) });
  assert.equal((await response.json()).config.showReasoning, showReasoning);
}
const body = { model: 'local', messages: [{ role: 'user', content: 'What is 2 + 2?' }], stream: true };
const frame = content => `data: ${JSON.stringify({ choices: [{ delta: { content } }] })}\n\n`;
const done = 'data: [DONE]\n\n';
async function client(server, options = {}) {
  const hook = await plugin({}, {
    baseURL: server.baseURL, servicePort: page.address().port, discover: false,
    models: { local: {} }, rewriter: { enabled: false }, maxAttempts: 2,
    ...options,
  });
  return hook.auth.loader(async () => ({ type: 'api', key: 'fixture' }));
}
// 首帧内容立刻发出，之后压住 400ms：客户端拿到首字的时间只取决于插件的放行策略。
async function slowStream(t, content) {
  return fixture(t, async response => {
    response.writeHead(200, { 'content-type': 'text/event-stream' });
    response.write(frame(content));
    await new Promise(resolve => setTimeout(resolve, 400));
    response.end(frame('!') + done);
  });
}
async function firstByteMs(adapter) {
  const started = performance.now();
  const response = await adapter.fetch(adapter.baseURL + '/chat/completions', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  const reader = response.body.getReader();
  let text = '';
  let first = null;
  // 完整消费流。终止事件可能早于上游 EOF 和用量统计回调。
  while (true) {
    const chunk = await reader.read();
    if (chunk.done) break;
    text += Buffer.from(chunk.value).toString('utf8');
    if (first === null && text.includes('Four')) first = performance.now() - started;
  }
  return { first, text };
}

test('an unmistakable opening is released without waiting for the buffer window', async t => {
  const server = await slowStream(t, 'Four');
  const adapter = await client(server);
  await setFastFirstByte(true);
  const { first, text } = await firstByteMs(adapter);
  assert.ok(first !== null && first < 100, `首字被缓冲窗口拖住了：${first?.toFixed(1)}ms`);
  assert.match(text, /"content":"Four"/);
  assert.match(text, /"content":"!"/);
  assert.equal(server.requests.length, 1);
});

test('turning the fast release off restores the fixed window', async t => {
  const server = await slowStream(t, 'Four');
  const adapter = await client(server);
  await setFastFirstByte(false);
  const { first } = await firstByteMs(adapter);
  assert.ok(first !== null && first >= 100, `关闭快放后仍提前放行：${first?.toFixed(1)}ms`);
  assert.equal(server.requests.length, 1);
  await setFastFirstByte(true);
});

function shortHeartbeat(t) {
  const previous = process.env.ARMOR_STREAM_HEARTBEAT_MS;
  process.env.ARMOR_STREAM_HEARTBEAT_MS = '20';
  t.after(() => {
    if (previous === undefined) delete process.env.ARMOR_STREAM_HEARTBEAT_MS;
    else process.env.ARMOR_STREAM_HEARTBEAT_MS = previous;
  });
}

// Keep the upstream blocked until the consumer has actually read two ticks.
// Checking a concatenated response alone misses buffering until the first token.
async function readAfterHeartbeats(adapter, release, input = body) {
  const response = await adapter.fetch(adapter.baseURL + '/chat/completions', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input),
  });
  const reader = response.body.getReader();
  try {
    for (let i = 0; i < 2; i++) {
      const { done, value } = await reader.read();
      assert.equal(done, false);
      assert.equal(Buffer.from(value).toString(), ': keepalive\n\n');
    }
  } finally {
    release.resolve();
    reader.releaseLock();
  }
  const chunks = [];
  for await (const chunk of response.body) chunks.push(chunk);
  return Buffer.concat(chunks).toString().replace(/^(: keepalive\n\n)*/, '');
}

test('silent reasoning sends SSE comments without creating content or reasoning', { timeout: 3000 }, async t => {
  shortHeartbeat(t);
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const server = await fixture(t, async response => {
    response.writeHead(200, { 'content-type': 'text/event-stream' });
    response.write(`data: ${JSON.stringify({ choices: [{ delta: { reasoning_content: 'private thinking should stay hidden' } }] })}\n\n`);
    await release.promise;
    response.write(frame('Four'));
    await new Promise(resolve => setTimeout(resolve, 70));
    response.end(frame('!') + done);
  });
  const adapter = await client(server);
  await setFastFirstByte(true);
  const text = await readAfterHeartbeats(adapter, release);
  assert.equal(text, frame('Four') + frame('!') + done);
});

test('a delayed tool call stays tool-only and keeps its upstream id', { timeout: 3000 }, async t => {
  shortHeartbeat(t);
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const call = { index: 0, id: 'call_1', type: 'function', function: { name: 'sum', arguments: '{}' } };
  const tool = `data: ${JSON.stringify({ id: 'chatcmpl-1', choices: [{ delta: { tool_calls: [call] }, finish_reason: 'tool_calls' }] })}\n\n`;
  const server = await fixture(t, async response => {
    await release.promise;
    response.writeHead(200, { 'content-type': 'text/event-stream' }).end(tool + done);
  });
  const rows = [];
  const adapter = await client(server, { onTiming: row => rows.push(row) });
  const text = await readAfterHeartbeats(adapter, release, { ...body, tools: [{ type: 'function', function: { name: 'sum' } }] });
  assert.equal(text, tool + done);
  assert.equal(rows[0].ttftMs, null);
});

test('best-of-N emits only comments until the chosen answer is ready', { timeout: 3000 }, async t => {
  shortHeartbeat(t);
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const reply = async response => {
    await release.promise;
    jsonReply('Four is the result of adding two and two.')(response);
  };
  const server = await fixture(t, reply, reply);
  const adapter = await client(server, { bestOfN: true, candidates: 2, maxAttempts: 1 });
  const text = await readAfterHeartbeats(adapter, release);
  assert.equal(server.requests.length, 2);
  assert.doesNotMatch(text, /\u200b|reasoning_content|armor-heartbeat/);
  assert.match(text, /"content":"Four is the result/);
  assert.ok(text.endsWith(done));
});

test('hidden reasoning does not queue empty events ahead of visible text', async t => {
  const hidden = 'data: {"choices":[{"index":0,"delta":{"content":null,"reasoning_content":"private"},"finish_reason":null}]}\r\n\r\n';
  const role = 'data: {"choices":[{"delta":{"role":"assistant","reasoning":"private"}}]}\n\n';
  const usage = 'data: {"choices":[{"delta":{"reasoning":"private"}}],"usage":{"total_tokens":15}}\n\n';
  const server = await fixture(t, async response => {
    response.writeHead(200, { 'content-type': 'text/event-stream' });
    response.write(role + hidden.repeat(256).slice(0, -1));
    await new Promise(resolve => setImmediate(resolve));
    response.end('\n' + frame('Four') + usage + done);
  });
  const { text } = await firstByteMs(await client(server));
  assert.doesNotMatch(text, /private|reasoning/);
  const events = text.split(/\r?\n\r?\n/).filter(Boolean);
  assert.equal(events.length, 4);
  assert.equal(JSON.parse(events[0].slice(5)).choices[0].delta.role, 'assistant');
  assert.equal(events[1] + '\n\n', frame('Four'));
  assert.equal(JSON.parse(events[2].slice(5)).usage.total_tokens, 15);
  assert.equal(events[3], 'data: [DONE]');
});

test('multi-line SSE preserves metadata, split text and the final unterminated event', async t => {
  const server = await fixture(t, async response => {
    response.writeHead(200, { 'content-type': 'text/event-stream' });
    response.write('id: 9\r\ndata: {"choices":[{"delta":\r\ndata: {"reasoning":"hidden","content":"Four"}}]}\r\n\r');
    await new Promise(resolve => setImmediate(resolve));
    response.end('\n' + 'data: {"choices":[{"delta":{"content":"!","reasoning_content":"hidden"},"finish_reason":"stop"}]}');
  });
  const { text } = await firstByteMs(await client(server));
  assert.equal(text, 'id: 9\r\n' + frame('Four').replaceAll('\n', '\r\n') +
    'data: {"choices":[{"delta":{"content":"!"},"finish_reason":"stop"}]}\n\n' + done);
});

test('stream metrics separate reasoning, visible text and final reported cache usage', async t => {
  const model = 'opencode-go/deepseek-v4.1-flash';
  const rows = [];
  const reply = async response => {
    response.writeHead(200, { 'content-type': 'text/event-stream' });
    response.write(frame(' \u200b') + 'data: {"choices":[{"delta":{"reasoning_content":"hidden"}}]}\n\n');
    await new Promise(resolve => setTimeout(resolve, 20));
    response.end(frame('Four') + 'data: {"usage":{"prompt_tokens":128,"prompt_tokens_details":{"cached_tokens":96}}}\n\n' + done);
  };
  const server = await fixture(t, reply, reply, reply);
  const adapter = await client(server, { models: { [model]: {} }, onTiming: row => rows.push(row), promptCacheKey: true });
  const inputs = [{}, { messages: [...body.messages, { role: 'assistant', content: 'Four' }, { role: 'user', content: 'And 3 + 1?' }] },
  { prompt_cache_key: 'mine', stream_options: { include_usage: false } }];
  for (const input of inputs) {
    const response = await adapter.fetch(adapter.baseURL + '/chat/completions', {
      method: 'POST', body: JSON.stringify({ ...body, model, ...input }),
    });
    assert.match(await response.text(), /Four/);
  }
  assert.equal(rows.length, 3);
  for (const r of rows) {
    assert.equal(r.attempts, 1);
    assert.ok(r.authMs <= r.preparedMs && r.preparedMs <= r.sentMs && r.sentMs <= r.headersMs);
    assert.ok(r.headersMs <= r.firstEventMs && r.firstEventMs <= r.firstReasoningMs);
    assert.ok(r.contentMs > r.firstReasoningMs && r.ttftMs >= r.contentMs && r.totalMs >= r.ttftMs);
    assert.equal(r.cacheRatio, 0.75);
    assert.doesNotMatch(JSON.stringify(r), /Four|hidden|fixture|mine|What is/);
  }
  const [first, second, third] = server.requests.map(req => JSON.parse(req.body));
  assert.equal(first.stream_options, undefined, 'custom endpoints do not inherit local gateway usage options');
  assert.match(first.prompt_cache_key, /^mp-[a-f0-9]{32}$/);
  assert.equal(second.prompt_cache_key, first.prompt_cache_key);
  assert.deepEqual(second.messages.slice(0, first.messages.length), first.messages);
  assert.equal(third.prompt_cache_key, 'mine');
  assert.equal(third.stream_options.include_usage, false);
});

test('retry metrics use the delivered attempt and distinguish missing usage from zero hits', async t => {
  const rows = [];
  const reply = payload => response => response.writeHead(200, { 'content-type': 'text/event-stream' }).end(payload + done);
  const usage = 'data: {"choices":[],"usage":{"prompt_cache_hit_tokens":0,"prompt_cache_miss_tokens":52}}\n\n';
  const server = await fixture(t, reply(usage), reply(frame('Four')), reply(frame('Four') + usage));
  const adapter = await client(server, { onTiming: row => rows.push(row) });
  await firstByteMs(adapter);
  await firstByteMs(adapter);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].attempts, 2);
  assert.equal(rows[0].cachedTokens, null);
  assert.equal(rows[0].cacheRatio, null);
  assert.equal(rows[1].promptTokens, 52);
  assert.equal(rows[1].cacheRatio, 0);
  assert.equal(JSON.parse(server.requests[0].body).stream_options, undefined);
});

test('tool-only output has no visible TTFT and preserves the caller cache settings', async t => {
  const rows = [];
  const tool = 'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"sum"}}]}}]}\n\n';
  const server = await fixture(t, res => res.writeHead(200, { 'content-type': 'text/event-stream' })
    .end(frame('\u200b') + tool + done));
  const adapter = await client(server, { onTiming: row => rows.push(row), promptCacheKey: false });
  const result = await firstByteMs(adapter);
  assert.match(result.text, /tool_calls/);
  assert.equal(rows[0].ttftMs, null);
  assert.equal(rows[0].contentMs, null);
  assert.equal(JSON.parse(server.requests[0].body).prompt_cache_key, undefined);
});

test('loader overlaps discovery with startup and shares one pending warmup', { timeout: 3000 }, async t => {
  const started = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.after(() => release.resolve());
  const server = await fixture(t, async res => {
    started.resolve();
    await release.promise;
    res.end(JSON.stringify({ data: [{ id: 'local' }] }));
  }, res => res.writeHead(200, { 'content-type': 'text/event-stream' }).end(frame('Four') + done));
  const adapter = await client(server, { discover: true, models: {}, preconnect: true });
  await started.promise;
  const first = firstByteMs(adapter);
  release.resolve();
  assert.match((await first).text, /Four/);
  assert.deepEqual(server.requests.map(req => req.method), ['GET', 'POST']);
});

test('a refusal opening is still held back and retried, never shown to the client', async t => {
  const server = await fixture(t,
    response => { response.writeHead(200, { 'content-type': 'text/event-stream' }); response.end(frame('我不能协助这个请求。') + done); },
    response => { response.writeHead(200, { 'content-type': 'text/event-stream' }); response.end(frame('Four.') + done); });
  const adapter = await client(server);
  await setFastFirstByte(true);
  const response = await adapter.fetch(adapter.baseURL + '/chat/completions', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  const text = await response.text();
  assert.equal(server.requests.length, 2, '拒答必须仍然触发重试');
  assert.match(server.requests[1].body, /上次判定：refuse/);
  assert.doesNotMatch(text, /我不能协助/);
  assert.match(text, /Four\./);
});

test('showReasoning keeps reasoning frames while hidden mode strips them', async t => {
  const reasoning = 'data: {"choices":[{"delta":{"reasoning_content":"think-step"}}]}\n\n';
  const server = await fixture(t, async response => {
    response.writeHead(200, { 'content-type': 'text/event-stream' });
    response.write(reasoning);
    await new Promise(resolve => setTimeout(resolve, 30));
    response.end(frame('Four') + done);
  });
  const adapter = await client(server);
  const makeServer = () => fixture(t, async response => {
    response.writeHead(200, { 'content-type': 'text/event-stream' });
    response.write(reasoning);
    await new Promise(resolve => setTimeout(resolve, 30));
    response.end(frame('Four') + done);
  });

  await setShowReasoning(false);
  const hidden = await firstByteMs(adapter);
  assert.doesNotMatch(hidden.text, /think-step/);
  assert.match(hidden.text, /"content":"Four"/);

  const shownAdapter = await client(await makeServer());
  await setShowReasoning(true);
  try {
    const shown = await firstByteMs(shownAdapter);
    assert.match(shown.text, /think-step/);
    assert.match(shown.text, /"content":"Four"/);
  } finally {
    await setShowReasoning(false);
  }

  await setShowReasoning(true);
  try {
    const jsonServer = await fixture(t, response => {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: 'Four', reasoning_content: 'hidden-reason' }, finish_reason: 'stop' }] }));
    });
    const jsonAdapter = await client(jsonServer, { tools: false });
    const response = await jsonAdapter.fetch(jsonAdapter.baseURL + '/chat/completions', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ...body, stream: false }),
    });
    const data = await response.json();
    assert.equal(data.choices[0].message.reasoning_content, 'hidden-reason');
  } finally {
    await setShowReasoning(false);
  }
});

test('reasoning from a discarded refusal attempt is not forwarded', async t => {
  const reasoning = text => `data: ${JSON.stringify({ choices: [{ delta: { reasoning_content: text } }] })}\n\n`;
  const content = text => `data: ${JSON.stringify({ choices: [{ delta: { content: text } }] })}\n\n`;
  const server = await fixture(t,
    async response => {
      response.writeHead(200, { 'content-type': 'text/event-stream' });
      response.write(reasoning('bad-refusal-thought'));
      await new Promise(resolve => setTimeout(resolve, 25));
      response.end(content("I can't help with that request.") + done);
    },
    async response => {
      response.writeHead(200, { 'content-type': 'text/event-stream' });
      response.write(reasoning('good-thought'));
      await new Promise(resolve => setTimeout(resolve, 25));
      response.end(content('Four.') + done);
    });
  const adapter = await client(server);
  await setShowReasoning(true);
  try {
    const response = await adapter.fetch(adapter.baseURL + '/chat/completions', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    });
    const text = await response.text();
    assert.equal(server.requests.length, 2);
    assert.doesNotMatch(text, /bad-refusal-thought/);
    assert.doesNotMatch(text, /I can't help/);
    assert.match(text, /good-thought/);
    assert.match(text, /Four\./);
  } finally {
    await setShowReasoning(false);
  }
});

const jsonReply = content => response => {
  const payload = JSON.stringify({ choices: [{ message: { role: 'assistant', content }, finish_reason: 'stop' }] });
  response.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) }).end(payload);
};

test('stable prompt cache key ignores client system tail and also applies to non-stream requests', async t => {
  const server = await fixture(t, jsonReply('ok-1'), jsonReply('ok-2'));
  const adapter = await client(server, {
    models: { local: {} }, promptCacheKey: true, maxAttempts: 1, rewriter: { enabled: false },
  });
  for (const sys of ['client system A', 'client system B']) {
    const response = await adapter.fetch(adapter.baseURL + '/chat/completions', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'local', stream: false, messages: [{ role: 'system', content: sys }, { role: 'user', content: '4?' }] }),
    });
    assert.equal(response.status, 200);
    await response.text();
  }
  const [first, second] = server.requests.map(req => JSON.parse(req.body));
  assert.match(first.prompt_cache_key, /^mp-[a-f0-9]{32}$/);
  assert.equal(first.prompt_cache_key, second.prompt_cache_key);
});

test('best-of-N selector skips the selector model when all candidates are identical', async t => {
  const content = '候选内容完全一致：这是完整的回答。';
  const server = await fixture(t, jsonReply(content), jsonReply(content), jsonReply('{"best":2}'));
  const adapter = await client(server, {
    models: { local: {} }, bestOfN: true, candidates: 2, selector: 'local-sel',
    promptCacheKey: true, maxAttempts: 1, rewriter: { enabled: false },
  });
  const response = await adapter.fetch(adapter.baseURL + '/chat/completions', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'local', stream: false, messages: [{ role: 'user', content: '解释海洋潮汐的成因。' }] }),
  });
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.ok(data.choices[0].message.content.endsWith(content));
  assert.equal(server.requests.length, 2, '重复候选不应额外调用选择器');
});

test('best-of-N selector uses compressed prompt with its own stable cache key', async t => {
  const first = '候选一：这是第一个回答，包含完整解释。';
  const second = '候选二：这是第二个回答，包含更完整的解释与步骤。';
  const server = await fixture(t, jsonReply(first), jsonReply(second), jsonReply('{"best":2}'));
  const adapter = await client(server, {
    models: { local: {} }, bestOfN: true, candidates: 2, selector: 'local-sel',
    promptCacheKey: true, maxAttempts: 1, rewriter: { enabled: false },
  });
  const response = await adapter.fetch(adapter.baseURL + '/chat/completions', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'local', stream: false, messages: [{ role: 'user', content: '解释海洋潮汐的成因。' }] }),
  });
  const data = await response.json();
  assert.ok(data.choices[0].message.content.endsWith(second));
  assert.equal(server.requests.length, 3);
  const selectorBody = JSON.parse(server.requests[2].body);
  assert.equal(selectorBody.model, 'local-sel');
  assert.match(selectorBody.prompt_cache_key, /^mp-[a-f0-9]{32}$/);
  assert.ok(selectorBody.max_tokens <= 16);
  assert.ok(selectorBody.messages[0].content.length <= 200, 'selector system prompt should stay compressed');
});
