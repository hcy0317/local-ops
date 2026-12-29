import test from 'node:test';
import assert from 'node:assert/strict';
import {
  POLL_INTERVAL_MS,
  STREAM_SILENCE_MS,
  createStateStream,
  decodeStateEvent,
  nextPollDelay,
  stateStreamUrl,
  streamIsLive,
  streamIsSilent,
} from '../../static/js/refresh.js';

function fixture() {
  let now = 1000;
  const timers = new Map();
  const sources = [];
  const events = [];
  const host = {
    Date: { now: () => now },
    setTimeout(fn, ms) {
      const id = Symbol();
      timers.set(id, { at: now + ms, fn });
      return id;
    },
    clearTimeout(id) { timers.delete(id); },
    EventSource: class {
      constructor(url) {
        sources.push(this);
        this.url = url;
        this.readyState = 0;
        this.handlers = {};
      }
      addEventListener(name, fn) { this.handlers[name] = fn; }
      close() { this.readyState = 2; }
      open() { this.readyState = 1; this.handlers.open(); }
      state(version) {
        this.handlers.state({ data: JSON.stringify({ version, state: { version } }) });
      }
    },
  };
  const stream = createStateStream({
    onState: state => events.push(state.version),
    onOpen: () => events.push('open'),
    onUnavailable: () => events.push('fallback'),
  }, host);
  const advance = ms => {
    const end = now + ms;
    while (timers.size) {
      const [id, timer] = [...timers].sort((a, b) => a[1].at - b[1].at)[0];
      if (timer.at > end) break;
      now = timer.at;
      timers.delete(id);
      timer.fn();
    }
    now = end;
  };
  return { stream, events, sources, advance, timers, host };
}

test('心跳只延长静默期限，超过期限后自动切回轮询并退避重连', () => {
  const { stream, events, sources, advance, timers } = fixture();
  stream.open(true);
  const first = sources[0];
  first.open();
  for (let i = 0; i < 8; i++) {
    advance(10000);
    first.handlers.heartbeat();
    assert.equal(timers.size, 1);
  }
  advance(STREAM_SILENCE_MS);
  assert.equal(stream.live(), true);
  assert.deepEqual(events, ['open']);
  advance(1);
  assert.equal(first.readyState, 2);
  assert.equal(stream.live(), false);
  assert.deepEqual(events, ['open', 'fallback']);
  advance(4999);
  assert.equal(sources.length, 1);
  advance(1);
  assert.equal(sources[1].url, '/api/events?visible=1');
  sources[1].open();
  sources[1].state(1);
  assert.deepEqual(events, ['open', 'fallback', 'open', 1]);
});

test('后台没有前台静默计时，旧订阅不能推动新页面版本或恢复轮询', () => {
  const { stream, sources, advance, timers, events } = fixture();
  stream.open(true);
  sources[0].open();
  sources[0].state(7);
  stream.open(false);
  sources[1].open();
  sources[0].state(100);
  advance(300000);
  assert.equal(sources[1].url, '/api/events?visible=0');
  assert.equal(timers.size, 0);
  assert.equal(sources.length, 2);
  assert.deepEqual(events, ['open', 7, 'open']);
  stream.open(true);
  sources[2].open();
  sources[2].state(1);
  sources[2].state(1);
  assert.deepEqual(events, ['open', 7, 'open', 'open', 1]);
  stream.close();
  assert.equal(timers.size, 0);
});

test('浏览器正在重连时保留轮询，重新握手接受归零后的版本', () => {
  const { stream, sources, advance, events } = fixture();
  stream.open(true);
  const source = sources[0];
  source.open();
  source.state(27);
  advance(10000);
  source.readyState = 0;
  source.onerror();
  assert.equal(stream.live(), false);
  advance(9000);
  source.open();
  advance(2000);
  source.state(1);
  assert.equal(stream.live(), true);
  assert.deepEqual(events, ['open', 27, 'fallback', 'open', 1]);
  assert.equal(sources.length, 1);
});

test('构造失败会退避重试，切换可见性会取消原订阅的重试', () => {
  const { stream, host, sources, advance, timers, events } = fixture();
  const Source = host.EventSource;
  host.EventSource = class { constructor() { throw new Error('offline'); } };
  stream.open(true);
  advance(5000);
  assert.deepEqual(events, ['fallback', 'fallback']);
  assert.equal(timers.size, 1);
  host.EventSource = Source;
  stream.open(false);
  advance(30000);
  assert.equal(sources.length, 1);
  assert.equal(timers.size, 0);
  stream.close();
});

test('关闭旧连接失败也能切换订阅，迟到的帧和心跳不影响新连接', () => {
  const { stream, sources, advance, events } = fixture();
  stream.open(true);
  const old = sources[0];
  old.open();
  old.close = () => { throw new Error('already closed'); };
  stream.open(true);
  sources[1].open();
  advance(15000);
  old.state(99);
  old.handlers.heartbeat();
  advance(5001);
  assert.deepEqual(events, ['open', 'open', 'fallback']);
  assert.equal(stream.live(), false);
});

test('事件流地址带上页面可见性，服务端据此决定推送节奏', () => {
  assert.equal(stateStreamUrl(true), '/api/events?visible=1');
  assert.equal(stateStreamUrl(false), '/api/events?visible=0');
});

test('解析事件帧并丢弃非法或回退的版本', () => {
  const frame = JSON.stringify({ version: 7, state: { services: [] } });

  assert.deepEqual(decodeStateEvent(frame, '7', 6), {
    version: 7,
    state: { services: [] },
  });
  assert.equal(decodeStateEvent(frame, '7', 7), null);
  assert.equal(decodeStateEvent('not json', '8', 0), null);
  assert.equal(decodeStateEvent(JSON.stringify({ version: 9 }), '9', 0), null);
  assert.equal(decodeStateEvent('', '1', 0), null);
});

test('缺 id 时退回帧内版本号，缺版本时丢弃', () => {
  const frame = JSON.stringify({ version: 12, state: { apps: [] } });

  assert.deepEqual(decodeStateEvent(frame, '', 0), {
    version: 12,
    state: { apps: [] },
  });
  assert.equal(decodeStateEvent(
    JSON.stringify({ state: { apps: [] } }), '', 0), null);
});

test('推送可用时不安排轮询，静默或断开才退回固定间隔', () => {
  assert.equal(nextPollDelay({ streamLive: true, silent: false }), null);
  assert.equal(nextPollDelay({ streamLive: true, silent: true }), POLL_INTERVAL_MS);
  assert.equal(nextPollDelay({ streamLive: false }), POLL_INTERVAL_MS);
  assert.equal(nextPollDelay(), POLL_INTERVAL_MS);
});

test('静默判据以最近一次事件为基准，未连接时不算静默', () => {
  assert.equal(streamIsSilent({ now: 1000, lastEventAt: 0, connectedAt: 0 }), false);
  assert.equal(streamIsSilent({
    now: 1000, lastEventAt: 0, connectedAt: 950,
  }), false);
  assert.equal(streamIsSilent({
    now: STREAM_SILENCE_MS + 1001, lastEventAt: 1000, connectedAt: 1000,
  }), true);
});

test('只有完成握手且未静默的长连接才接管刷新', () => {
  assert.equal(streamIsLive({
    available: true, readyState: 0, opened: false, silent: false,
  }), false);
  assert.equal(streamIsLive({
    available: true, readyState: 1, opened: true, silent: false,
  }), true);
  assert.equal(streamIsLive({
    available: true, readyState: 1, opened: true, silent: true,
  }), false);
  assert.equal(streamIsLive({
    available: true, readyState: 2, opened: true, silent: false,
  }), false);
});
