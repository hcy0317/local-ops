import test from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as settle } from 'node:timers/promises';

/* 加载真正的入口和业务模块，只替换浏览器环境、计时器和网络。 */
class Element extends EventTarget {
  children = [];
  dataset = {};
  attributes = new Map();
  style = { setProperty() {} };
  classList = {
    add() {}, remove() {}, toggle() {},
    contains: name => this.className?.split(' ').includes(name),
  };
  get firstChild() { return this.children[0]; }
  get firstElementChild() { return this.firstChild; }
  get childElementCount() { return this.children.length; }
  get lastElementChild() { return this.children.at(-1); }
  appendChild(child) { this.append(child); return child; }
  append(...nodes) { for (const node of nodes) this.insertBefore(node, null); }
  replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
  insertBefore(node, anchor) {
    node.remove?.();
    node.parentNode = this;
    this.children.splice(anchor ? this.children.indexOf(anchor) : this.children.length, 0, node);
  }
  removeChild(node) { this.children.splice(this.children.indexOf(node), 1); }
  remove() { this.parentNode?.removeChild(this); this.parentNode = null; }
  before(node) { this.parentNode.insertBefore(node, this); }
  setAttribute(key, value) { this.attributes.set(key, String(value)); }
  getAttribute(key) { return this.attributes.get(key) ?? null; }
  removeAttribute(key) { this.attributes.delete(key); }
  querySelector(sel) { return sel === 'polyline' ? new Element() : null; }
  querySelectorAll() { return []; }
}

function fixture(t) {
  const nodes = new Map();
  const requests = [];
  const streams = [];
  class Stream extends EventTarget {
    constructor(url) { super(); this.url = url; this.readyState = 0; streams.push(this); }
    close() { this.readyState = 2; }
    open() { this.readyState = 1; this.dispatchEvent(new Event('open')); }
    send(version, state) {
      this.dispatchEvent(new MessageEvent('state', { data: JSON.stringify({ version, state }) }));
    }
    reconnect() { this.readyState = 0; this.onerror(); }
  }
  function node(sel) {
    if (!nodes.has(sel)) nodes.set(sel, new Element());
    return nodes.get(sel);
  }
  const location = new URL('http://127.0.0.1/');
  const document = Object.assign(new EventTarget(), {
    hidden: false, documentElement: { dataset: { uiTheme: 'ops' } },
    querySelector: node, querySelectorAll: () => [],
    createElement: () => new Element(), createTextNode: text => ({ textContent: text }),
  });
  const globals = {
    document, location, EventSource: Stream, MutationObserver: class { observe() {} },
    window: { matchMedia: () => new EventTarget(), location },
    localStorage: { getItem() { return null; }, setItem() {} },
    fetch(url) {
      const request = Promise.withResolvers();
      requests.push({
        url, reject: request.reject,
        respond(status, data) {
          request.resolve({ ok: status === 200, status, json: async () => data });
        },
      });
      return request.promise;
    },
  };
  for (const [key, value] of Object.entries(globals)) {
    const before = Object.getOwnPropertyDescriptor(globalThis, key);
    t.after(() => {
      if (before) Object.defineProperty(globalThis, key, before);
      else delete globalThis[key];
    });
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  }
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1000 });
  t.mock.method(console, 'error', () => {});
  return {
    requests, streams, node,
    visible(value) {
      document.hidden = !value;
      document.dispatchEvent(new Event('visibilitychange'));
    },
  };
}

const frame = (marker, ...ports) => ({
  marker, apps: [], logicalCpuCount: 4,
  services: ports.map(port => ({
    port, pid: port, name: 'demo', instanceKey: port + ':' + port, group: 'mine',
  })),
});

test('入口协调轮询、推送和恢复后的发现基线', async t => {
  const { requests, streams, node, visible } = fixture(t);
  await import('../../static/app.js');
  const { state } = await import('../../static/js/core.js');
  const first = streams[0];
  first.open();
  first.send(10, frame('first'));
  requests.shift().respond(200, frame('old'));
  await settle();
  assert.equal(state.data.marker, 'first');
  assert.equal(node('#banner').getAttribute('data-connection'), 'up');

  const forced = window.__poll();
  const body = Promise.withResolvers();
  requests.shift().respond(200, body.promise);
  await settle();
  first.send(11, frame('second'));
  body.resolve(frame('old-force'));
  assert.equal(await forced, false, '被新帧取代的请求不能作为强制停止确认依据');
  assert.equal(state.data.marker, 'second');

  const dropped = window.__poll();
  first.send(12, frame('live'));
  requests.shift().reject(new Error('old connection'));
  assert.equal(await dropped, false);
  assert.equal(requests.length, 0, '旧请求失败时不再发健康探测');

  const denied = window.__poll();
  first.send(13, frame('third'));
  requests.shift().respond(403);
  assert.equal(await denied, false);
  assert.equal(node('#banner').getAttribute('data-connection'), 'up');

  const unhealthy = window.__poll();
  requests.shift().respond(500);
  await settle();
  assert.equal(requests[0].url, '/api/health');
  first.send(14, frame('fourth'));
  requests.shift().respond(503);
  assert.equal(await unhealthy, false);
  const failure = window.__poll();
  requests.shift().respond(500);
  await settle();
  requests.shift().respond(503);
  assert.equal(await failure, false);
  assert.equal(node('#banner').getAttribute('data-connection'), 'up', '过时探测不能累计失败');

  first.reconnect();
  t.mock.timers.tick(1);
  first.open();
  first.send(1, frame('reconnected', 6000));
  requests.shift().respond(200, frame('stale-fallback'));
  await settle();
  assert.equal(state.data.marker, 'reconnected');
  assert.equal(node('#portDiscoveryCount').textContent, '0');

  first.reconnect();
  t.mock.timers.tick(1);
  first.open();
  requests.shift().respond(200, frame('fallback', 6000));
  await settle();
  assert.equal(state.data.marker, 'fallback');
  first.send(1, frame('after-fallback', 6000, 6500));
  assert.equal(node('#portDiscoveryCount').textContent, '0', '重连首帧建立新基线');

  visible(false);
  const hidden = streams.at(-1);
  hidden.open();
  hidden.send(2, frame('hidden', 6000, 7000));
  hidden.send(3, frame('hidden-again', 6000, 7000, 8000));
  t.mock.timers.tick(60000);
  assert.equal(requests.length, 0);
  assert.equal(node('#portDiscoveryCount').textContent, '0');
  visible(true);
  const shown = streams.at(-1);
  shown.open();
  shown.send(4, frame('restored', 6000, 7000, 8000, 9000));
  assert.equal(node('#portDiscoveryCount').textContent, '0');
  assert.equal(node('#feedListL').firstChild.className, 'feed-empty');
  shown.send(5, frame('normal', 6000, 7000, 8000, 9000, 10000));
  assert.equal(node('#portDiscoveryCount').textContent, '1');
  assert.equal(node('#feedListL').firstChild.className, 'feed-item');

  const current = window.__poll();
  requests.shift().respond(403);
  assert.equal(await current, false);
  assert.equal(node('#banner').getAttribute('data-connection'), 'down', '当前的拒绝仍须提示');
  const recovered = window.__poll();
  requests.shift().respond(200, frame('ok'));
  assert.equal(await recovered, true);
  assert.equal(state.data.marker, 'ok');
  assert.equal(node('#banner').getAttribute('data-connection'), 'up');
});
