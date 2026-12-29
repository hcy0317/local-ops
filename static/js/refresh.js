'use strict';

/* 状态刷新节奏：正常情况下由服务端事件推送驱动，只有推送不可用时才退回轮询。
   轮询间隔是保底手段，不再是对外承诺的刷新频率。 */

export const POLL_INTERVAL_MS = 2000;
/* 推送静默超过该时长即视为不可用（代理缓冲、连接半死），退回轮询。 */
export const STREAM_SILENCE_MS = 20000;

export function stateStreamUrl(visible) {
  return '/api/events?visible=' + (visible ? '1' : '0');
}

/* 服务端推送帧 → {version, state}；缺字段或版本回退一律丢弃。 */
export function decodeStateEvent(rawData, lastEventId, appliedVersion = 0) {
  if (typeof rawData !== 'string' || !rawData) return null;
  let payload;
  try {
    payload = JSON.parse(rawData);
  } catch (error) {
    return null;
  }
  if (!payload || typeof payload !== 'object') return null;
  const state = payload.state;
  if (!state || typeof state !== 'object') return null;
  const version = Number(lastEventId !== undefined && lastEventId !== null
    && lastEventId !== '' ? lastEventId : payload.version);
  if (!Number.isFinite(version)) return null;
  if (version <= Number(appliedVersion || 0)) return null;
  return { version, state };
}

/* 推送可用（且没有静默）时不安排轮询；返回 null 表示交给事件驱动。 */
export function nextPollDelay({ streamLive = false, silent = false } = {}) {
  if (streamLive && !silent) return null;
  return POLL_INTERVAL_MS;
}

export function streamIsSilent({ now, lastEventAt, connectedAt }) {
  const anchor = Number(lastEventAt) || Number(connectedAt) || 0;
  if (!anchor) return false;
  return now - anchor > STREAM_SILENCE_MS;
}

/* CONNECTING 不是可用状态：只有服务端真的完成过握手才由推送接管，
   否则必须保留轮询兜底。 */
export function streamIsLive({
  available = false,
  readyState,
  opened = false,
  silent = false,
} = {}) {
  return !!available && readyState !== 2 && opened === true && !silent;
}

/* 连接、版本和计时器归同一个订阅所有。UI 只负责应用快照及接管轮询。 */
export function createStateStream({ onState, onFirstState, onOpen, onUnavailable }, host = globalThis) {
  let source = null;
  let opened = false;
  let lastActivity = 0;
  let retryDelay = 0;
  let retryTimer = null;
  let silenceTimer = null;

  const silent = () => streamIsSilent({ now: host.Date.now(), lastEventAt: lastActivity });
  const live = () => streamIsLive({
    available: !!source, readyState: source?.readyState, opened, silent: silent(),
  });

  function close() {
    host.clearTimeout(retryTimer);
    host.clearTimeout(silenceTimer);
    retryTimer = silenceTimer = null;
    opened = false;
    lastActivity = 0;
    if (!source) return;
    const previous = source;
    source = null;
    previous.onerror = null;
    try {
      previous.close();
    } catch {
      // 旧连接已解绑，关闭时的异常不能阻断下一次订阅。
    }
  }

  function retry(visible) {
    close();
    retryDelay = Math.min(retryDelay ? retryDelay * 2 : 5000, 60000);
    retryTimer = host.setTimeout(() => open(visible), retryDelay);
    onUnavailable();
  }

  function open(visible) {
    close();
    if (typeof host.EventSource !== 'function') return;
    try {
      source = new host.EventSource(stateStreamUrl(visible));
    } catch {
      retry(visible);
      return;
    }
    const current = source;
    let version = 0;
    lastActivity = host.Date.now();
    // 正常推送时没有轮询定时器。只在静默期限到达时检查，心跳无需重建定时器。
    function checkSilence() {
      if (source !== current) return;
      if (silent()) {
        retry(visible);
        return;
      }
      const elapsed = Math.max(0, host.Date.now() - lastActivity);
      silenceTimer = host.setTimeout(checkSilence, Math.max(1, STREAM_SILENCE_MS + 1 - elapsed));
    }
    if (visible) checkSilence();
    current.addEventListener('open', () => {
      if (source !== current) return;
      // EventSource 自动重连时，服务端可能已重启并将版本归零。
      version = 0;
      opened = true;
      retryDelay = 0;
      lastActivity = host.Date.now();
      onOpen();
    });
    current.addEventListener('state', event => {
      if (source !== current) return;
      const decoded = decodeStateEvent(event.data, event.lastEventId, version);
      if (!decoded) return;
      lastActivity = host.Date.now();
      // 握手和首帧之间，尚未完成的轮询也可能交付快照。
      if (version === 0) onFirstState?.();
      version = decoded.version;
      onState(decoded.state);
    });
    current.addEventListener('heartbeat', () => {
      if (source === current) lastActivity = host.Date.now();
    });
    current.onerror = () => {
      if (source !== current) return;
      if (current.readyState === 0) {
        // 浏览器正在自动重连，握手成功前仍由轮询兜底。
        opened = false;
        onUnavailable();
      } else {
        retry(visible);
      }
    };
  }

  return { open, close, live };
}
