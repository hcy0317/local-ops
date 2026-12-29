'use strict';
/* ============================================================
   services.js — 服务监控：表格行 / 关注进程 / 折叠分区
   ============================================================ */
import { requestPoll } from './runtime-bus.js';
import { $, el, setText, setAttr, setStyleProp, toggleClass, setHidden, setDisabled, setChildren, setKpi,
  setKpiUnit, reconcile, filterRows } from './dom.js';
import { icon, iconBtn,
  post, act, toast, state, truncateMiddle,
  fmtUptime, fmtPct, fmtClock, localServiceUrl, hasCapability,
  platformPresentation } from './core.js';
import { confirmKill, openAppModal } from './overlays.js';
import { configuredPort, actualPorts } from './ports.js';
import { normalizeHostCpuPercent } from './metrics.js';

const mineList = $('#mineList'), mineEmpty = $('#mineEmpty');
const bgHeader = $('#bgHeader'), bgBody = $('#bgBody'), bgList = $('#bgList');
const bgEmpty = $('#bgEmpty'), bgCount = $('#bgCount');
const hiddenPanel = $('#hiddenPanel'), hiddenHeader = $('#hiddenHeader');
const hiddenBody = $('#hiddenBody'), hiddenList = $('#hiddenList'), hiddenCount = $('#hiddenCount');
const watchChips = $('#watchChips'), watchInput = $('#watchInput');
const watchList = $('#watchList'), watchEmpty = $('#watchEmpty'), watchEmptyText = $('#watchEmptyText');
const statMine = $('#statMine'), statBg = $('#statBg'), statTime = $('#statTime');
const statCpu = $('#statCpu'), statMem = $('#statMem'), statWarn = $('#statWarn');
const portDiscovery = $('#portDiscovery'), portDiscoveryList = $('#portDiscoveryList');
const portDiscoveryCount = $('#portDiscoveryCount'), portDiscoveryIcon = $('#portDiscoveryIcon');
let serviceCommandId = 0;

function serviceCpuPercent(value) {
  const data = state.data || {};
  return normalizeHostCpuPercent(
    value, data.logicalCpuCount || navigator.hardwareConcurrency,
  );
}

function findSvc(key) {
  return ((state.data && state.data.services) || [])
    .find(s => serviceKey(s) === key);
}
function findWatch(key) { return ((state.data && state.data.watched) || []).find(w => String(w.pid) === key); }

/* ---------------- 本页会话内的新端口发现 ----------------
   seenKeys 故意不写入 localStorage：刷新页面后以当时的真实监听状态重新建立
   静默基线。只有用户明确选择的“忽略”或“加入启动台”才进入持久配置。 */
const discoverySeenKeys = new Set();
const discoveryItems = new Map();
let discoveryNeedsBaseline = true;

setChildren(portDiscoveryIcon, icon('activity', 17));

function serviceSnapshotHealthy(data) {
  return !(data.degradedReasons || [])
    .some(item => item && item.component === 'services');
}

function serviceKey(svc) {
  if (!svc) return '';
  if (typeof svc.instanceKey === 'string' && svc.instanceKey) return svc.instanceKey;
  return typeof svc.key === 'string' && svc.key ? svc.key : '';
}

function appKnownPorts(apps) {
  const ports = new Set();
  for (const app of apps || []) {
    if (!app || !app.running) continue;
    /* 停止的卡片只“配置”了端口，并不拥有后来出现的监听者。运行中的
       卡片也只在确实监听（或兼容旧后端未返回 listening）时排除配置端口。 */
    const configured = configuredPort(app);
    if (configured && app.listening !== false) ports.add(configured);
    /* 受管服务可能另外开启调试端口；actual ports 也必须排除。 */
    for (const port of actualPorts(app)) ports.add(port);
  }
  return ports;
}

function discoveryEligible(svc, knownPorts) {
  const port = Number(svc && svc.port);
  return !!svc
    && svc.group === 'mine'
    && !svc.hidden
    && !svc.pinned
    && !svc.promoted
    && Number.isInteger(port)
    && port > 0
    && !knownPorts.has(port);
}

export function suspendPortDiscovery() {
  discoveryNeedsBaseline = true;
}

export function observePortDiscovery(data) {
  if (!data || !serviceSnapshotHealthy(data)) {
    suspendPortDiscovery();
    return;
  }
  const services = Array.isArray(data.services) ? data.services : [];
  const current = new Map();
  for (const svc of services) {
    const key = serviceKey(svc);
    if (key) current.set(key, svc);
  }
  const knownPorts = appKnownPorts(data.apps || []);

  /* 断线、后台恢复和首次加载后的第一个健康快照只建立基线。 */
  if (discoveryNeedsBaseline) {
    for (const key of current.keys()) discoverySeenKeys.add(key);
    discoveryNeedsBaseline = false;
  } else {
    const fresh = [];
    for (const [key, svc] of current) {
      const unseen = !discoverySeenKeys.has(key);
      discoverySeenKeys.add(key);
      if (unseen && discoveryEligible(svc, knownPorts)) fresh.push(svc);
    }
    for (const svc of fresh) {
      discoveryItems.set(serviceKey(svc), { ...svc, present: true });
    }
    if (fresh.length) {
      const detail = fresh.length === 1
        ? '：' + (fresh[0].project || fresh[0].name || '本地服务') + ' :' + fresh[0].port
        : '，共 ' + fresh.length + ' 个';
      toast('发现新的监听端口' + detail + '，可在服务监控中处理', 5200);
    }
  }

  /* 发现栏只显示当前仍在监听且尚未处理的服务。测试服务器、热重载端口等
     短命监听一旦结束立即移除，避免累积成无法操作的“当前已停止”记录。 */
  for (const [key] of [...discoveryItems]) {
    const svc = current.get(key);
    if (svc && discoveryEligible(svc, knownPorts)) {
      discoveryItems.set(key, { ...svc, present: true });
    } else {
      discoveryItems.delete(key);
    }
  }
}

function openServiceAppModal(s) {
  if (!s) return;
  if (s.appId) {
    const linked = ((state.data && state.data.apps) || [])
      .find(app => app.id === s.appId);
    if (linked) openAppModal(linked);
    if (linked) return;
  }
  const draft = {
    name: s.appName || s.project || s.name || '',
    command: s.cmd || '',
    cwd: s.cwd || null,
    port: s.port != null ? s.port : null,
  };
  if (hasCapability('attach_external')) {
    draft.attachPid = s.pid;
    draft.attachInstanceKey = s.instanceKey || null;
  }
  openAppModal(draft);
}

async function setServiceFlag(key, flag, value) {
  const result = await act(post('/api/services/flag', { key, flag, value }));
  if (result && result.ok !== false) requestPoll();
  return result;
}

/* pinned 在前，其余按端口升序 */
function svcSort(a, b) {
  if (!!a.pinned !== !!b.pinned) return a.pinned ? -1 : 1;
  const pa = a.port == null ? Infinity : a.port;
  const pb = b.port == null ? Infinity : b.port;
  if (pa !== pb) return pa - pb;
  return (a.name || '').localeCompare(b.name || '');
}

/* ---------------- 负载单元格（标签 + 数值 + CPU 迷你条） ---------------- */
function loadCell() {
  const wrap = el('span', 'c-load');
  wrap.setAttribute('role', 'cell');
  const mk = (lab, withBar) => {
    const s = el('span', 'ld');
    const l = el('span', 'ld-lab');
    l.textContent = lab;
    const v = el('span', 'ld-v');
    s.append(l, v);
    let fill = null;
    if (withBar) {
      const bar = el('span', 'ld-bar');
      bar.setAttribute('aria-hidden', 'true');
      fill = el('i');
      bar.append(fill);
      s.append(bar);
    }
    return { s, v, fill };
  };
  const cpu = mk('CPU', true), mem = mk('MEM', false);
  wrap.append(cpu.s, mem.s);
  return { wrap, cpu: cpu.v, mem: mem.v, cpuFill: cpu.fill };
}

function createServiceRow(kind) {
  const row = el('div', 'tr');
  row.setAttribute('role', 'row');

  const cDot = el('span', 'c-dot');
  cDot.setAttribute('role', 'cell');
  cDot.setAttribute('aria-label', kind === 'background' ? '状态：后台应用' : '状态：运行中');
  /* 运行绿，后台灰 */
  const dot = el('span', 'status-dot' + (kind === 'background' ? '' : ' running'));
  dot.setAttribute('aria-hidden', 'true');
  cDot.append(dot);

  const cTitle = el('span', 'c-title');
  cTitle.setAttribute('role', 'cell');
  const tMain = el('span', 't-main');
  const mark = el('span', 'app-mark');
  mark.title = '来自启动台';
  mark.setAttribute('aria-hidden', 'true');
  mark.hidden = true;
  mark.appendChild(icon('link-2', 12));
  const name = el('span', 't-name');
  tMain.append(mark, name);
  const sub = el('span', 't-sub');
  const subIcon = el('span', 'origin-ic');
  subIcon.setAttribute('aria-hidden', 'true');
  subIcon.hidden = true;
  const subText = el('span', 't-sub-text');
  sub.append(subIcon, subText);
  cTitle.append(tMain, sub);

  const cPort = el('button', 'c-port');
  cPort.type = 'button';
  const cPortCell = el('span', 'c-port-cell');
  cPortCell.setAttribute('role', 'cell');
  cPortCell.append(cPort);
  const cPid = el('span', 'c-pid');
  cPid.setAttribute('role', 'cell');
  const cCwd = el('span', 'c-cwd');
  cCwd.setAttribute('role', 'cell');
  const load = loadCell();
  const cUp = el('span', 'c-up');
  cUp.setAttribute('role', 'cell');
  const cStatus = el('span', 'c-status');
  cStatus.setAttribute('role', 'cell');
  const statusPill = el('span', 'status-pill' + (kind === 'mine' ? ' on' : ''));
  statusPill.textContent = kind === 'mine' ? '运行中'
    : kind === 'background' ? '后台' : '已隐藏';
  cStatus.append(statusPill);
  const cAct = el('span', 'c-act');
  cAct.setAttribute('role', 'cell');
  cAct.setAttribute('aria-label', '操作');
  const cmdRow = el('div', 'tr-cmd');
  cmdRow.id = 'service-command-' + (++serviceCommandId);
  cmdRow.setAttribute('role', 'note');
  cmdRow.setAttribute('aria-label', '完整命令');
  const cmdCode = el('code');
  cmdRow.append(cmdCode);

  row.append(cDot, cTitle, cPid, cPortCell, cCwd, load.wrap, cUp, cStatus, cAct, cmdRow);
  row._r = { name, mark, subText, subIcon, pid: cPid, port: cPort, cwd: cCwd,
    ldCpu: load.cpu, ldMem: load.mem, ldCpuFill: load.cpuFill, up: cUp, cmdCode };

  const key = () => row.dataset.key;
  cPort.addEventListener('click', () => {
    const s = findSvc(key());
    if (s && s.port) {
      window.open(localServiceUrl(s, s.port), '_blank', 'noopener,noreferrer');
    }
  });

  const flag = (f, value) => {
    const svc = findSvc(key());
    return svc ? setServiceFlag(svc.key, f, value) : null;
  };

  if (kind === 'mine') {
    const bAdd = iconBtn('plus', '添加到启动台');
    bAdd.addEventListener('click', () => {
      const s = findSvc(key());
      openServiceAppModal(s);
    });
    const bDemote = iconBtn('download', '移回应用后台');
    bDemote.hidden = true;   // 仅被提升(promoted)的服务显示
    bDemote.addEventListener('click', () => flag('promoted', false));
    row._r.demote = bDemote;
    const bCmd = iconBtn('terminal', '展开完整命令');
    bCmd.setAttribute('aria-expanded', 'false');
    bCmd.setAttribute('aria-controls', cmdRow.id);
    bCmd.addEventListener('click', () => {
      row.classList.toggle('expanded');
      bCmd.classList.toggle('active', row.classList.contains('expanded'));
      bCmd.setAttribute('aria-expanded', String(row.classList.contains('expanded')));
    });
    row._r.pin = iconBtn('pin-off', '置顶 / 取消置顶');
    row._r.pin.addEventListener('click', async () => {
      const s = findSvc(key());
      if (s) flag('pinned', !s.pinned);
    });
    const bHide = iconBtn('eye-off', '移入已隐藏列表');
    bHide.addEventListener('click', () => flag('hidden', true));
    const bKill = iconBtn('power', '结束进程', 'danger');
    bKill.hidden = !hasCapability('kill_external');
    bKill.addEventListener('click', () => {
      if (!hasCapability('kill_external')) return;
      const s = findSvc(key());
      if (s) confirmKill(s);
    });
    cAct.append(bAdd, bDemote, bCmd, row._r.pin, bHide, bKill);
    Object.assign(row._r, {
      add: bAdd, demote: bDemote, command: bCmd, hide: bHide, kill: bKill,
    });
  } else if (kind === 'background') {
    const bPromote = iconBtn('upload', '移到我的服务');
    bPromote.addEventListener('click', () => flag('promoted', true));
    const bKill = iconBtn('power', '结束进程', 'danger');
    bKill.hidden = !hasCapability('kill_external');
    bKill.addEventListener('click', () => {
      if (!hasCapability('kill_external')) return;
      const s = findSvc(key());
      if (s) confirmKill(s);
    });
    cAct.append(bPromote, bKill);
    Object.assign(row._r, { promote: bPromote, kill: bKill });
  } else { // hidden
    const bUnhide = iconBtn('eye', '取消隐藏');
    bUnhide.addEventListener('click', () => flag('hidden', false));
    cAct.append(bUnhide);
    row._r.unhide = bUnhide;
  }
  return row;
}

function updateServiceRow(row, svc, appIds) {
  const r = row._r;
  /* 主标题：关联启动台应用 > 项目名 > 进程名；副标题：进程名 · PID */
  const title = svc.appName || svc.project || svc.name || '';
  setText(r.name, title);
  setAttr(r.name, 'title', title);
  setHidden(r.mark, !svc.appId);
  /* 来源徽标：哪个应用/AI 助手启动了这个进程（尽力判断） */
  const origin = svc.origin && svc.origin.label ? svc.origin : null;
  setText(r.subText, (svc.name || '') + (origin ? ' · ' + origin.label : ''));
  setHidden(r.subIcon, !origin);
  if (origin) {
    if (r._originIcon !== origin.icon) {
      r._originIcon = origin.icon;
      setChildren(r.subIcon, icon(origin.icon || 'package', 10));
    }
    setAttr(r.subIcon, 'title', '由 ' + origin.label + ' 启动');
  } else {
    r._originIcon = null;
    setAttr(r.subIcon, 'title', null);
  }
  setText(r.pid, svc.pid ? String(svc.pid) : '—');
  const cpuPercent = serviceCpuPercent(svc.cpu);
  if (r.ldCpuFill) {
    setStyleProp(r.ldCpuFill, 'width', cpuPercent <= 0
      ? '0%' : Math.max(2, cpuPercent) + '%');
  }
  setHidden(r.port, svc.port == null);
  if (svc.port != null) {
    setText(r.port, ':' + svc.port);
    setAttr(r.port, 'title', '打开 ' + localServiceUrl(svc, svc.port));
    setAttr(r.port, 'aria-label', '打开 ' + title + '，端口 ' + svc.port);
  } else {
    setAttr(r.port, 'aria-label', null);
  }
  const full = svc.cwd || '';
  setText(r.cwd, full ? truncateMiddle(full) : '');
  setAttr(r.cwd, 'title', full);
  setText(r.ldCpu, fmtPct(cpuPercent));
  setText(r.ldMem, fmtPct(svc.mem));
  setText(r.up, fmtUptime(svc.uptimeSec));
  if (r.pin) {
    if (r._pinned !== !!svc.pinned) {
      r._pinned = !!svc.pinned;
      setChildren(r.pin, icon(svc.pinned ? 'pin' : 'pin-off', 15));
    }
    toggleClass(r.pin, 'active', !!svc.pinned);
  }
  if (r.demote) setHidden(r.demote, !svc.promoted);
  if (r.kill) setHidden(r.kill, !hasCapability('kill_external'));
  setText(r.cmdCode, svc.cmd || '');
  if (r.add) {
    const linked = !!svc.appId;
    if (r._linkedApp !== linked) {
      r._linkedApp = linked;
      setChildren(r.add, icon(linked ? 'pencil' : 'plus', 15));
    }
    toggleClass(r.add, 'active', linked);
    setDisabled(r.add, linked && !appIds.has(svc.appId));
  }
  const label = (action, button) => {
    if (!button) return;
    const text = action + '：' + title;
    setAttr(button, 'title', text);
    setAttr(button, 'aria-label', text);
  };
  label(svc.appId ? '编辑启动台应用' : hasCapability('attach_external')
    ? '添加到启动台并认领进程' : '创建未认领的启动台应用', r.add);
  label('移回应用后台', r.demote);
  label(row.classList.contains('expanded') ? '收起完整命令' : '展开完整命令', r.command);
  label(svc.pinned ? '取消置顶' : '置顶', r.pin);
  label('移入已隐藏列表', r.hide);
  label('结束进程', r.kill);
  label('移到我的服务', r.promote);
  label('取消隐藏', r.unhide);
}

function createDiscoveryRow() {
  const row = el('article', 'port-discovery-item');
  row.setAttribute('role', 'listitem');

  const copy = el('div', 'port-discovery-copy');
  const titleRow = el('div', 'port-discovery-title-row');
  const title = el('strong', 'port-discovery-name');
  const status = el('span', 'port-discovery-status');
  titleRow.append(title, status);
  const meta = el('div', 'port-discovery-meta');
  const detail = el('div', 'port-discovery-detail');
  copy.append(titleRow, meta, detail);

  const actions = el('div', 'port-discovery-actions');
  const add = el('button', 'btn btn-accent port-discovery-add');
  add.type = 'button';
  add.textContent = '加入启动台';
  add.addEventListener('click', () => {
    /* 只打开模态框，不立即移除发现项：用户取消后该项仍可再次操作；
       创建成功且应用开始监听后，轮询清理循环会按端口归属自动移除。 */
    openServiceAppModal(discoveryItems.get(row.dataset.key));
  });
  const ignore = el('button', 'btn port-discovery-ignore');
  ignore.type = 'button';
  ignore.textContent = '忽略并隐藏';
  ignore.addEventListener('click', async () => {
    const key = row.dataset.key;
    const svc = discoveryItems.get(key);
    if (!svc) return;
    const result = await setServiceFlag(svc.key, 'hidden', true);
    if (!result || result.ok === false) return;
    discoveryItems.delete(key);
    renderPortDiscovery();
  });
  const dismiss = el('button', 'btn port-discovery-dismiss');
  dismiss.type = 'button';
  dismiss.textContent = '暂时关闭';
  dismiss.addEventListener('click', () => {
    discoveryItems.delete(row.dataset.key);
    renderPortDiscovery();
  });
  actions.append(add, ignore, dismiss);
  row.append(copy, actions);
  row._r = { title, status, meta, detail, add, ignore, dismiss };
  return row;
}

function updateDiscoveryRow(row, svc) {
  const r = row._r;
  const title = svc.project || svc.name || '本地服务';
  const process = svc.name || '未知进程';
  setText(r.title, title);
  setText(r.status, '刚刚发现');
  setText(r.meta, process +
    (svc.pid ? ' · PID ' + svc.pid : '') +
    (svc.port != null ? ' · :' + svc.port : ''));
  const detail = svc.cwd || svc.cmd || '';
  setText(r.detail, detail ? truncateMiddle(detail, 72) : '未能读取工作目录');
  setAttr(r.detail, 'title', detail);
  toggleClass(row, 'is-offline', false);
  const canAttach = hasCapability('attach_external');
  setText(r.add, canAttach ? '加入启动台' : '创建未认领卡片');
  setAttr(r.add, 'title', canAttach ? '' : platformPresentation().lifecycleNotice);
  setAttr(r.add, 'aria-label', canAttach
    ? '将 ' + title + ' 加入启动台并认领进程'
    : '为 ' + title + ' 创建未认领的启动台应用');
  setAttr(r.ignore, 'aria-label', '忽略并隐藏 ' + title + ' 的端口 ' + svc.port);
  setAttr(r.dismiss, 'aria-label', '暂时关闭 ' + title + ' 的新端口提醒');
}

function renderPortDiscovery() {
  const items = [...discoveryItems.values()];
  /* 先解除 hidden，再插入 live region 内容，确保首次发现可被读屏宣布。 */
  setHidden(portDiscovery, items.length === 0);
  reconcile(portDiscoveryList, items, serviceKey,
    createDiscoveryRow, updateDiscoveryRow, true);
  setText(portDiscoveryCount, String(items.length));
  setAttr(portDiscoveryCount, 'aria-label', items.length + ' 个待处理的新端口');
}

/* ---------------- 关注的进程 ---------------- */
function createWatchRow() {
  const row = el('div', 'tr');
  row.setAttribute('role', 'row');
  const cTitle = el('span', 'w-title');
  cTitle.setAttribute('role', 'cell');
  const name = el('span', 'w-name');
  const kw = el('span', 'kw-tag');
  cTitle.append(name, kw);
  const cPid = el('span', 'c-pid');
  cPid.setAttribute('role', 'cell');
  const load = loadCell();
  const cUp = el('span', 'c-up');
  cUp.setAttribute('role', 'cell');
  const cAct = el('span', 'c-act');
  cAct.setAttribute('role', 'cell');
  cAct.setAttribute('aria-label', '操作');
  const bUnwatch = iconBtn('eye-off', '取消关注');
  bUnwatch.addEventListener('click', async () => {
    if (bUnwatch.dataset.busy === 'true') return;
    const w = findWatch(row.dataset.key);
    if (!w) return;
    const keywords = (Array.isArray(w.keywords)
      ? w.keywords
      : String(w.keyword || '').split('、'))
      .map(keyword => String(keyword).trim()).filter(Boolean);
    if (!keywords.length) return;
    bUnwatch.dataset.busy = 'true';
    bUnwatch.disabled = true;
    let removed = 0;
    try {
      for (const keyword of keywords) {
        const result = await act(post('/api/watch', { keyword, action: 'remove' }));
        if (result && result.ok !== false) removed += 1;
      }
      if (removed) toast('已取消关注；不会结束进程');
      requestPoll();
    } finally {
      delete bUnwatch.dataset.busy;
      bUnwatch.disabled = false;
    }
  });
  const bKill = iconBtn('power', '结束进程', 'danger');
  bKill.hidden = !hasCapability('kill_external');
  bKill.addEventListener('click', () => {
    if (!hasCapability('kill_external')) return;
    const w = findWatch(row.dataset.key);
    if (w) confirmKill({ pid: w.pid, name: w.name, port: null });
  });
  cAct.append(bUnwatch, bKill);
  row.append(cTitle, cPid, load.wrap, cUp, cAct);
  row._r = {
    name, kw, pid: cPid, ldCpu: load.cpu, ldMem: load.mem, up: cUp,
    unwatch: bUnwatch, kill: bKill,
  };
  return row;
}

function updateWatchRow(row, w) {
  const r = row._r;
  setText(r.name, w.name || '');
  setAttr(r.name, 'title', w.cmd || w.name || '');
  setText(r.kw, w.keyword || '');
  setText(r.pid, String(w.pid));
  setText(r.ldCpu, fmtPct(serviceCpuPercent(w.cpu)));
  setText(r.ldMem, fmtPct(w.mem));
  setText(r.up, fmtUptime(w.uptimeSec));
  const target = w.name || ('PID ' + w.pid);
  setAttr(r.unwatch, 'title', '取消关注：' + target + '（不会结束进程）');
  setAttr(r.unwatch, 'aria-label', '取消关注：' + target + '，不会结束进程');
  setHidden(r.kill, !hasCapability('kill_external'));
  setAttr(r.kill, 'title', '结束进程：' + target);
  setAttr(r.kill, 'aria-label', '结束进程：' + target);
}

function createChip(kw) {
  const c = el('span', 'chip');
  const t = el('span');
  t.textContent = kw;
  const x = el('button');
  x.type = 'button';
  x.textContent = '×';
  x.title = '删除关键字';
  x.setAttribute('aria-label', '删除关注关键字：' + kw);
  x.addEventListener('click', async () => {
    await act(post('/api/watch', { keyword: kw, action: 'remove' }));
    requestPoll();
  });
  c.append(t, x);
  return c;
}

/* ---------------- 服务监控渲染 ---------------- */
const cpuHistory = [], memHistory = [];
const SPARK_CAP = 40;

/* 窗口填满且所有样本相同时，下一帧相同样本不会改变折线。 */
function pushSample(history, value) {
  if (history.length === SPARK_CAP && history.every(sample => sample === value)) return false;
  history.push(value);
  if (history.length > SPARK_CAP) history.shift();
  return true;
}

function renderSpark(id, history) {
  const svg = $(id);
  if (!svg) return;
  const line = svg.querySelector('polyline');
  const n = history.length;
  if (n < 2) return;
  const max = Math.max(5, ...history);
  const step = 100 / (SPARK_CAP - 1);
  const offset = 100 - step * (n - 1);
  const points = history.map((v, i) =>
    (offset + step * i).toFixed(1) + ',' + (25 - (v / max) * 22).toFixed(1));
  setAttr(line, 'points', points.join(' '));
}

const MINE_FILTERS = [['all', '全部'], ['linked', '关联启动台'], ['pinned', '已置顶']];
let mineFilter = 'all';
/* 芯片按钮只创建一次，点击时必须读取当轮数据而不是首次渲染的闭包快照 */
let latestMine = [];

function matchMineFilter(svc, filter) {
  if (filter === 'linked') return !!svc.appId;
  if (filter === 'pinned') return !!svc.pinned;
  return true;
}

function renderMineFilterChips(mine, onPick) {
  const row = $('#mineFilter');
  if (!row) return;
  if (!row._btns) {
    row._btns = new Map();
    for (const [key, label] of MINE_FILTERS) {
      const btn = el('button', 'fchip');
      btn.type = 'button';
      const text = el('span');
      text.textContent = label;
      const count = el('span', 'fc-n');
      btn.append(text, count);
      btn.addEventListener('click', () => onPick(key));
      row.appendChild(btn);
      row._btns.set(key, { btn, count });
    }
  }
  for (const [key] of MINE_FILTERS) {
    const item = row._btns.get(key);
    toggleClass(item.btn, 'active', key === mineFilter);
    setText(item.count, String(mine.filter(s => matchMineFilter(s, key)).length));
  }
}

function syncMineFilterUI() {
  renderMineFilterChips(latestMine, key => {
    mineFilter = key;
    syncMineFilterUI();
  });
  filterRows(mineList, latestMine, serviceKey, mineFilter, matchMineFilter);
}

export function renderServices(d, firstRender) {
  const svcs = d.services || [];
  const mine = svcs.filter(s => s.group === 'mine' && !s.hidden).sort(svcSort);
  const bg = svcs.filter(s => s.group === 'background' && !s.hidden).sort(svcSort);
  const hid = svcs.filter(s => s.hidden).sort(svcSort);
  const watched = d.watched || [];
  const keywords = d.watchedKeywords || [];

  setKpi(statMine, String(mine.length));
  setText($('#statMineSub'), '监听中');
  setKpi(statBg, String(bg.length));
  if (state.lastUpdate) {
    const clock = fmtClock(state.lastUpdate);
    setKpiUnit(statTime, clock.slice(0, 5), clock.slice(5));
  } else {
    setKpiUnit(statTime, '--:--', ':--');
  }
  /* 全局概览：我的服务负载合计 + 启动台端口警告数 */
  let cpuSum = 0, memSum = 0;
  const seenPids = new Set();
  for (const s of mine) {
    if (seenPids.has(s.pid)) continue;
    seenPids.add(s.pid);
    cpuSum += s.cpu || 0;
    memSum += s.mem || 0;
  }
  const cpuPercent = normalizeHostCpuPercent(
    cpuSum, d.logicalCpuCount || navigator.hardwareConcurrency,
  );
  setKpiUnit(statCpu, cpuPercent.toFixed(1), '%');
  setKpiUnit(statMem, memSum.toFixed(1), '%');
  if (pushSample(cpuHistory, cpuPercent)) renderSpark('#sparkCpu', cpuHistory);
  if (pushSample(memHistory, memSum)) renderSpark('#sparkMem', memHistory);
  const warnCount = ((state.data && state.data.apps) || [])
    .filter(a => a.portOccupied).length;
  setText(statWarn, String(warnCount));
  toggleClass(statWarn, 'bad', warnCount > 0);
  setText($('#statWarnSub'), warnCount ? '需要处理' : '无需处理');
  renderPortDiscovery();

  const appIds = new Set((d.apps || []).map(app => app.id));
  const update = (row, svc) => updateServiceRow(row, svc, appIds);
  reconcile(mineList, mine, serviceKey, () => createServiceRow('mine'), update, firstRender);
  reconcile(bgList, bg, serviceKey, () => createServiceRow('background'), update, firstRender);
  reconcile(hiddenList, hid, serviceKey, () => createServiceRow('hidden'), update, firstRender);
  reconcile(watchList, watched, w => w.pid, createWatchRow, updateWatchRow, firstRender);
  reconcile(watchChips, keywords, k => k, createChip, () => {}, firstRender);
  latestMine = mine;
  syncMineFilterUI();

  setText($('#mineSecCount'), mine.length ? String(mine.length) : '');
  setText(bgCount, String(bg.length));
  setHidden(hiddenPanel, hid.length === 0);
  setText(hiddenCount, '已隐藏 ' + hid.length + ' 个');

  setHidden(mineEmpty, mine.length > 0);
  setHidden(bgEmpty, bg.length > 0);
  setHidden(watchEmpty, watched.length > 0);
  if (!watched.length) {
    setText(watchEmptyText, keywords.length
      ? '暂无匹配「' + keywords.join('、') + '」的进程'
      : '添加关键字后，匹配的进程会显示在这里');
  }
}

/* 折叠分区 */
bgHeader.addEventListener('click', () => {
  bgBody.hidden = !bgBody.hidden;
  bgHeader.classList.toggle('open', !bgBody.hidden);
  bgHeader.setAttribute('aria-expanded', String(!bgBody.hidden));
});
hiddenHeader.addEventListener('click', () => {
  hiddenBody.hidden = !hiddenBody.hidden;
  hiddenHeader.classList.toggle('open', !hiddenBody.hidden);
  hiddenHeader.setAttribute('aria-expanded', String(!hiddenBody.hidden));
});

/* 添加关注关键字 */
watchInput.addEventListener('keydown', async e => {
  if (e.key !== 'Enter') return;
  const kw = watchInput.value.trim();
  if (!kw) return;
  const r = await act(post('/api/watch', { keyword: kw, action: 'add' }));
  if (r && r.ok !== false) watchInput.value = '';
  requestPoll();
});
