import { $ } from '../dom.js';
import { openLayer, closeLayer, hasCapability } from '../core.js';

export function createLogDrawer({ decode, enableHistory }) {
  const drawerMask = $('#drawerMask'), logDrawer = $('#logDrawer');
  const drawerTitle = $('#drawerTitle'), drawerClose = $('#drawerClose');
  const logBody = $('#logBody'), logPre = $('#logPre');
  const logSourceStatus = $('#logSourceStatus'), logSourceText = $('#logSourceText');
  const logTaskHistoryEnable = $('#logTaskHistoryEnable');

  let logTimer = null;
  let logAppId = null;
  let logRequestSeq = 0;
  let logController = null;
  let logIsConsole = false;

  function logEndpoint(appId) {
    return logIsConsole ? '/api/console/log?tail=300'
      : '/api/apps/' + appId + '/logs?tail=300';
  }

  function openLogs(app) {
    openLogDrawer(app.id, (app.name || '') + ' · 日志');
  }
  function openConsoleLog() {
    openLogDrawer('console', '总控台 · 日志');
  }
  function openLogDrawer(appId, title) {
    closeLogs();
    logAppId = appId;
    logIsConsole = appId === 'console';
    const requestSeq = ++logRequestSeq;
    drawerTitle.textContent = title;
    logPre.textContent = '加载中…';
    logSourceStatus.hidden = true;
    logTaskHistoryEnable.hidden = true;
    logBody.setAttribute('aria-busy', 'true');
    openLayer(logDrawer, drawerClose);
    drawerMask.classList.add('open');
    drawerMask.setAttribute('aria-hidden', 'false');
    fetchLogs(appId, requestSeq);
  }
  async function fetchLogs(appId, requestSeq) {
    if (!logAppId || logAppId !== appId || requestSeq !== logRequestSeq) return;
    const controller = new AbortController();
    logController = controller;
    try {
      const r = await fetch(logEndpoint(appId), {
        cache: 'no-store',
        signal: controller.signal,
      });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const j = await r.json();
      if (logAppId !== appId || requestSeq !== logRequestSeq) return;
      const firstLoad = logPre.textContent === '加载中…';
      const nearBottom = firstLoad ||
        logBody.scrollHeight - logBody.scrollTop - logBody.clientHeight < 48;
      const { text, taskHistory } = decode(j);
      renderTaskHistorySource(taskHistory);
      /* 增量追加新行：全量重写会打断用户选区并让滚动位置漂移。 */
      const previous = firstLoad ? '' : logPre.textContent;
      if (previous && text.startsWith(previous)) {
        logPre.append(document.createTextNode(text.slice(previous.length)));
      } else {
        logPre.textContent = text;
      }
      logBody.setAttribute('aria-busy', 'false');
      if (nearBottom) requestAnimationFrame(() => {
        if (logAppId === appId && requestSeq === logRequestSeq) {
          logBody.scrollTop = logBody.scrollHeight;
        }
      });
    } catch (e) {
      if (e.name !== 'AbortError' && logAppId === appId && requestSeq === logRequestSeq) {
        if (logPre.textContent === '加载中…') logPre.textContent = '日志加载失败，正在重试…';
        logBody.setAttribute('aria-busy', 'false');
      }
    } finally {
      if (logController === controller) logController = null;
      if (!document.hidden && logAppId === appId && requestSeq === logRequestSeq) {
        logTimer = setTimeout(() => fetchLogs(appId, requestSeq), 1500);
      }
    }
  }

  function renderTaskHistorySource(taskHistory) {
    const applicable = !!(taskHistory && taskHistory.applicable);
    logSourceStatus.hidden = !applicable;
    if (!applicable) {
      logTaskHistoryEnable.hidden = true;
      return;
    }
    const count = Number(taskHistory.eventCount) || 0;
    if (taskHistory.enabled === true) {
      logSourceText.textContent = 'Windows 任务历史已启用 · ' + count + ' 条事件';
    } else if (taskHistory.enabled === false) {
      logSourceText.textContent = 'Windows 任务历史未启用 · 当前显示已有记录';
    } else {
      logSourceText.textContent = 'Windows 任务历史状态不可用';
    }
    logTaskHistoryEnable.hidden = taskHistory.enabled !== false
      || !hasCapability('manage_scheduled_task_history');
  }

  logTaskHistoryEnable.addEventListener('click', async () => {
    if (!logAppId || logIsConsole || logTaskHistoryEnable.disabled) return;
    logTaskHistoryEnable.disabled = true;
    try {
      const appId = logAppId;
      if (await enableHistory(appId) && logAppId === appId) {
        fetchLogs(logAppId, ++logRequestSeq);
      }
    } finally {
      logTaskHistoryEnable.disabled = false;
    }
  });
  function closeLogs() {
    logRequestSeq += 1;
    if (logTimer) { clearTimeout(logTimer); logTimer = null; }
    if (logController) { logController.abort(); logController = null; }
    logAppId = null;
    logSourceStatus.hidden = true;
    logTaskHistoryEnable.hidden = true;
    logBody.setAttribute('aria-busy', 'false');
    closeLayer(logDrawer);
    drawerMask.classList.remove('open');
    drawerMask.setAttribute('aria-hidden', 'true');
  }
  function initLogDrawer() {
    drawerClose.addEventListener('click', closeLogs);
    drawerMask.addEventListener('click', closeLogs);
    document.addEventListener('visibilitychange', () => {
      if (!logAppId) return;
      if (document.hidden) {
        logRequestSeq += 1;
        if (logTimer) { clearTimeout(logTimer); logTimer = null; }
        if (logController) { logController.abort(); logController = null; }
      } else {
        fetchLogs(logAppId, ++logRequestSeq);
      }
    });
  }

  return { openLogs, openConsoleLog, closeLogs, initLogDrawer };
}
