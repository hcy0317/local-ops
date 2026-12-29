/* 入口注入会话动作；独立加载视图时不发起网络请求。 */
let handlers = {};

export function registerRuntimeHandlers({ poll, streamLive, commitMutation, openPalette }) {
  handlers = { poll, streamLive, commitMutation, openPalette };
}

export function requestPoll(...args) {
  return handlers.poll?.(...args) ?? Promise.resolve(false);
}

export function isStreamLive() {
  return !!handlers.streamLive?.();
}

export function emitMutation(mutation) {
  return handlers.commitMutation?.(mutation);
}

export function openCommandPalette() {
  return handlers.openPalette?.();
}
