'use strict';
/* ============================================================
   overlays.js — 浮层：确认框 / 应用编辑模态 / 日志抽屉
   ============================================================ */
import { $, el, setText, setChildren } from './dom.js';
import { icon, escapeHtml,
  post, postReadonly, put, del, act, toast, state, openLayer, closeLayer,
  GLYPHS, findApp, bumpMutationEpoch, hasCapability,
  platformPresentation, currentPlatform } from './core.js';
import { lifecyclePayload, lifecycleSnapshot, sameLifecycleGeneration,
  isGenerationMismatch, isStopTimeout, runLifecycleMutation,
  runConfirmedForceStop } from './lifecycle.js';

import { normalizeOpenUrl } from './ports.js';

import { createFormDraftStore } from './overlays/form-state.js';
import { openConfirm, closeConfirm } from './overlays/confirm-modal.js';
import { createBrokerModal } from './overlays/broker-modal.js';
import { createLogDrawer } from './overlays/log-drawer.js';
import { requestPoll, isStreamLive, emitMutation } from './runtime-bus.js';

export { openConfirm, closeConfirm };
const brokerModal = createBrokerModal({
  install: '/api/windows/elevation-broker/install',
  unlock: '/api/windows/elevation-broker/unlock',
  installNote: '管理员代理只能由冻结 Windows 包安装或升级；操作会显示一次 UAC。密码仅保存为不可逆 verifier。',
  fieldError,
  onUnlocked: () => typeof window.__commitMutation === 'function'
    ? window.__commitMutation({ type: 'broker-unlocked' })
    : emitMutation({ type: 'broker-unlocked' }),
});

export function openBrokerPassword(mode = null) {
  brokerModal.openBrokerPassword(mode === 'install');
}
export const closeBrokerPassword = brokerModal.closeBrokerPassword;

export const { openLogs, openConsoleLog, closeLogs, initLogDrawer } = createLogDrawer({
  decode(j) {
    const text = j.text || '暂无日志';
    return { text, taskHistory: j.taskHistory };
  },
  async enableHistory(logAppId) {
    const result = await act(post(
      '/api/apps/' + logAppId + '/scheduled-history', { enabled: true }
    ));
    if (result && result.ok) toast('已启用 Windows 任务历史');
    return !!result?.ok;
  },
});

/* ---------------- DOM 引用 ---------------- */
const appModalMask = $('#appModalMask'), appModal = $('#appModal'), appModalTitle = $('#appModalTitle');
const fName = $('#fName'), fCmd = $('#fCmd'), fCwd = $('#fCwd'), fPort = $('#fPort');
const kindRow = $('#kindRow'), portField = $('#portField'), fCmdLabel = $('#fCmdLabel');
const fOpenUrl = $('#fOpenUrl');
const scheduledTaskField = $('#scheduledTaskField');
const fScheduledTaskPath = $('#fScheduledTaskPath');
const btnRefreshScheduledTasks = $('#btnRefreshScheduledTasks');
const dockerResourceField = $('#dockerResourceField');
const fDockerResource = $('#fDockerResource');
const btnRefreshDockerResources = $('#btnRefreshDockerResources');
const cwdField = $('#cwdField');
const programArgsField = $('#programArgsField'), fProgramArgs = $('#fProgramArgs');
const elevatedField = $('#elevatedField'), fElevated = $('#fElevated');
const btnPickScript = $('#btnPickScript'), btnPickCwd = $('#btnPickCwd');
const btnDetectProject = $('#btnDetectProject');
const detectPanel = $('#detectPanel'), detectSummary = $('#detectSummary');
const detectFiles = $('#detectFiles'), detectList = $('#detectList');
const iconFile = $('#iconFile'), btnPickIcon = $('#btnPickIcon'), btnRemoveIcon = $('#btnRemoveIcon');
const glyphGrid = $('#glyphGrid');
const iconPreview = $('#iconPreview');
const iconPreviewImg = $('#iconPreviewImg'), iconPreviewGlyph = $('#iconPreviewGlyph');
const iconPreviewTxt = $('#iconPreviewTxt');
const appearanceDetails = $('#appearanceDetails'), appearanceChevron = $('#appearanceChevron');
const appCancel = $('#appCancel'), appSave = $('#appSave');
const appStopEdit = $('#appStopEdit'), editRunningNotice = $('#editRunningNotice');
const commandCompatibility = $('#commandCompatibility');

const iconVer = new Map();   // appId → 图标版本号，上传/删除后刷新浏览器缓存
setChildren(appearanceChevron, icon('chevron-down', 16));
export function bumpIconVer(id) { iconVer.set(id, (iconVer.get(id) || 0) + 1); }
export function getIconVer(id) { return iconVer.get(id) || 0; }

/* ---------------- 结束进程确认 ---------------- */
export function confirmKill(svc) {
  if (!hasCapability('kill_external')) {
    toast(platformPresentation().lifecycleNotice);
    return;
  }
  openConfirm({
    title: '结束进程',
    bodyHtml: '确定要结束进程 <b>' + escapeHtml(svc.name || '') + '</b> 吗？' +
      '<div class="confirm-detail mono">PID ' + escapeHtml(String(svc.pid)) +
      (svc.port ? ' · 端口 :' + escapeHtml(String(svc.port)) : '') + '</div>',
    okText: '结束',
    showForce: true,
    onOk: async force => {
      if (!hasCapability('kill_external')) {
        toast(platformPresentation().lifecycleNotice);
        return;
      }
      await act(post('/api/kill', { pid: svc.pid, force }));
    },
  });
}

export async function refreshLifecycleState(result, { preferStream = false } = {}) {
  if (preferStream && isStreamLive()) {
    /* 成功的写操作会让服务端强制下发权威快照，无需再拉一次全量状态。 */
    return true;
  }
  const stateIsFresh = await requestPoll() === true;
  if (isGenerationMismatch(result)) {
    toast('应用状态已变化，本次操作未执行；已刷新最新状态');
  }
  return stateIsFresh;
}

/* Graceful timeout never escalates on its own. A fresh same-generation state
   is required before presenting a separate force confirmation. */
export function offerForceStopAfterTimeout(
  result, intent, appId, appName, stateIsFresh, onStopped,
) {
  if (!isStopTimeout(result)) return false;
  const latest = findApp(appId);
  if (!stateIsFresh || !hasCapability('force_stop_managed')
      || !sameLifecycleGeneration(intent, latest, currentPlatform())) {
    toast('停止超时；当前状态已变化或无法安全强制停止，请查看诊断');
    return true;
  }
  const forceIntent = lifecycleSnapshot(latest, currentPlatform());
  openConfirm({
    title: '强制停止应用',
    bodyHtml: '<b>' + escapeHtml(appName || '应用') + '</b> 未能在限定时间内停止。' +
      '<div class="confirm-detail">强制停止只会终止已重新验证、仍属于同一代的受管 Job。</div>',
    okText: '强制停止',
    onOk: async () => {
      const current = findApp(appId);
      const forceOutcome = await runConfirmedForceStop({
        confirmed: true,
        timeoutResult: result,
        intent: forceIntent,
        currentApp: current,
        platform: currentPlatform(),
        stateIsFresh,
        forceCapable: hasCapability('force_stop_managed'),
        mutate: payload => act(post('/api/apps/' + appId + '/stop', payload)),
        refresh: refreshLifecycleState,
      });
      if (!forceOutcome.forced) {
        toast('应用状态已变化，未执行强制停止');
        await refreshLifecycleState(null);
        return;
      }
      /* runConfirmedForceStop creates lifecyclePayload(forceIntent, { force: true })
         only after the confirmation-time generation check succeeds. */
      const forceResult = forceOutcome.result;
      if (forceResult && forceResult.ok !== false) {
        toast('已强制停止 ' + (appName || '应用'));
        if (onStopped) onStopped(findApp(appId));
      }
    },
  });
  return true;
}

/* ============================================================
   添加 / 编辑应用模态（图标库 + 上传）
   ============================================================ */
const draft = createFormDraftStore();
let editorEpoch = 0;

/* 编辑器的解析调度状态：请求失效序号和定时器跨草稿延续。 */
let commandSpecSource = null; // 'stored' | 'picker' | 'detect' | 'parsed' | null
let commandParseSeq = 0;
let commandParseTimer = null;
let commandSpecDirty = false;
let contextValidationDirty = false;
let modalKind = 'service';

function selectedScheduledTaskPath() {
  const value = fScheduledTaskPath.value.trim();
  return value || null;
}

function scheduledTaskMode() {
  return currentPlatform() === 'windows' && !!selectedScheduledTaskPath();
}

function dockerResourceKey(resource) {
  if (!resource || typeof resource !== 'object') return '';
  return resource.kind === 'container'
    ? 'container:' + (resource.containerId || '')
    : resource.kind === 'compose' ? 'compose:' + (resource.projectName || '') : '';
}

function selectedDockerResource() {
  const key = fDockerResource.value;
  const row = draft.dockerResourceRows.find(item => item.key === key);
  return row ? row.resource : null;
}

function dockerResourceMode() {
  return !!selectedDockerResource();
}

function externalResourceMode() {
  return scheduledTaskMode() || dockerResourceMode();
}

function scheduledTaskCommand(path) {
  return 'schtasks.exe /Run /TN "' + path + '"';
}

function renderScheduledTaskOptions(selectedPath) {
  const selected = selectedPath || '';
  fScheduledTaskPath.replaceChildren();
  const local = document.createElement('option');
  local.value = '';
  local.textContent = '不关联计划任务（使用本地命令）';
  fScheduledTaskPath.appendChild(local);
  for (const task of draft.scheduledTaskRows) {
    const option = document.createElement('option');
    option.value = task.path || '';
    const state = task.state === 'running' ? '运行中'
      : task.state === 'ready' ? '就绪'
        : task.state === 'disabled' ? '已禁用'
          : task.state === 'queued' ? '已排队' : '未知';
    option.textContent = (task.path || task.name || '未命名任务') + ' · ' + state;
    fScheduledTaskPath.appendChild(option);
  }
  if (selected && !draft.scheduledTaskRows.some(task => task.path === selected)) {
    const missing = document.createElement('option');
    missing.value = selected;
    missing.textContent = selected + ' · 当前未找到';
    fScheduledTaskPath.appendChild(missing);
  }
  fScheduledTaskPath.value = selected;
}

function syncScheduledTaskMode({ inferKind = false } = {}) {
  const path = selectedScheduledTaskPath();
  const scheduled = scheduledTaskMode();
  const docker = selectedDockerResource();
  const external = scheduled || !!docker;
  const program = modalKind === 'program';
  const elevatedTask = modalKind === 'task' && fElevated.checked
    && currentPlatform() === 'windows' && !external;
  const wasExternal = cwdField.hidden;
  cwdField.hidden = external;
  detectPanel.hidden = external || detectPanel.hidden;
  btnPickScript.hidden = external;
  btnDetectProject.hidden = external || program || elevatedTask;
  fCmd.readOnly = external || program || elevatedTask;
  if (scheduled) {
    fElevated.checked = false;
    fCwd.value = '';
    fPort.value = '';
    fCmd.value = scheduledTaskCommand(path);
    resetCommandParse();
    setStructuredCommand(null, { status: 'ready', reasons: [] });
    const row = draft.scheduledTaskRows.find(task => task.path === path);
    if (!fName.value.trim() && row) fName.value = row.name || row.path || '';
    if (inferKind && row && row.state === 'running') setModalKind('service');
  } else if (docker) {
    fElevated.checked = false;
    fCwd.value = docker.kind === 'compose' ? docker.workingDir || '' : '';
    fPort.value = '';
    fCmd.value = dockerResourceCommand(docker);
    resetCommandParse();
    setStructuredCommand(null, { status: 'ready', reasons: [] });
    const row = draft.dockerResourceRows.find(item => item.key === dockerResourceKey(docker));
    if (!fName.value.trim() && row) {
      fName.value = row.label.split(' · ')[1] || row.label;
    }
    if (inferKind) setModalKind('service');
  } else if (wasExternal && !program) {
    fCmd.value = '';
    resetCommandParse();
    setStructuredCommand(null, null);
  }
  setText(fCmdLabel, scheduled ? '计划任务入口' : docker ? 'Docker 启动入口'
    : modalKind === 'task' ? '执行命令' : '启动命令');
  elevatedField.hidden = !(program || modalKind === 'task') || external
    || currentPlatform() !== 'windows';
  portField.hidden = external || modalKind !== 'service';
  fPort.disabled = external || modalKind !== 'service';
  refreshEditSaveMode();
}

async function loadScheduledTasks(selectedPath = selectedScheduledTaskPath()) {
  if (!hasCapability('monitor_scheduled_tasks') || currentPlatform() !== 'windows') return;
  btnRefreshScheduledTasks.disabled = true;
  try {
    const response = await fetch('/api/windows/scheduled-tasks', {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    const result = await response.json();
    if (!response.ok || !result || result.ok === false) {
      throw new Error((result && result.error) || '计划任务列表读取失败');
    }
    draft.scheduledTaskRows = Array.isArray(result.tasks) ? result.tasks : [];
    renderScheduledTaskOptions(selectedPath);
    syncScheduledTaskMode();
  } catch (error) {
    renderScheduledTaskOptions(selectedPath);
    toast('Windows 计划任务读取失败：' + error.message);
  } finally {
    btnRefreshScheduledTasks.disabled = false;
  }
}

function dockerResourceCommand(resource) {
  if (!resource) return '';
  if (resource.kind === 'container') {
    return 'docker container start ' + resource.containerId;
  }
  const files = (resource.configFiles || [])
    .map(path => ' --file "' + path + '"').join('');
  return 'docker compose --project-name "' + resource.projectName + '"' +
    ' --project-directory "' + resource.workingDir + '"' + files + ' up --detach';
}

function renderDockerResourceOptions(selectedResource) {
  const selected = dockerResourceKey(selectedResource);
  fDockerResource.replaceChildren();
  const local = document.createElement('option');
  local.value = '';
  local.textContent = '不关联 Docker 资源（使用本地命令）';
  fDockerResource.appendChild(local);
  if (selectedResource && !draft.dockerResourceRows.some(row => row.key === selected)) {
    draft.dockerResourceRows.push({
      key: selected, resource: selectedResource,
      label: selected + ' · 当前未发现',
    });
  }
  for (const row of draft.dockerResourceRows) {
    const option = document.createElement('option');
    option.value = row.key;
    option.textContent = row.label;
    fDockerResource.appendChild(option);
  }
  fDockerResource.value = selected;
}

async function loadDockerResources(selectedResource = selectedDockerResource()) {
  if (!hasCapability('monitor_docker')) return;
  btnRefreshDockerResources.disabled = true;
  try {
    const response = await fetch('/api/docker/resources', {
      method: 'GET', headers: { Accept: 'application/json' },
    });
    const result = await response.json();
    if (!response.ok || !result || result.ok === false) {
      throw new Error((result && result.error) || 'Docker 资源读取失败');
    }
    const projects = (result.projects || []).map(project => ({
      key: dockerResourceKey({ kind: 'compose', ...project }),
      resource: {
        kind: 'compose', projectName: project.projectName,
        workingDir: project.workingDir, configFiles: project.configFiles || [],
      },
      label: 'Compose · ' + project.projectName +
        (project.running ? ' · 运行中' : ' · 已停止'),
    })).filter(row => row.resource.workingDir && row.resource.configFiles.length);
    const containers = (result.containers || []).map(container => ({
      key: 'container:' + container.id,
      resource: { kind: 'container', containerId: container.id },
      label: '容器 · ' + (container.name || container.id.slice(0, 12)) +
        ' · ' + (container.running ? '运行中' : container.state || '已停止'),
    }));
    draft.dockerResourceRows = [...projects, ...containers];
    renderDockerResourceOptions(selectedResource);
    syncScheduledTaskMode();
  } catch (error) {
    renderDockerResourceOptions(selectedResource);
    toast('Docker 资源读取失败：' + error.message);
  } finally {
    btnRefreshDockerResources.disabled = false;
  }
}

function compatibilityStatus(value) {
  if (value && ['ready', 'needs_review', 'blocked'].includes(value.status)) {
    return value.status;
  }
  return null;
}

function renderCommandCompatibility() {
  const status = compatibilityStatus(draft.selectedCompatibility)
    || (draft.selectedCommandSpec && draft.selectedCommandSpec.needsReview ? 'needs_review' : null);
  commandCompatibility.classList.toggle('needs-review', status === 'needs_review');
  commandCompatibility.classList.toggle('blocked', status === 'blocked');
  if (!status) {
    commandCompatibility.hidden = true;
    commandCompatibility.textContent = '';
    return;
  }
  const label = status === 'ready' ? '可用于当前平台'
    : status === 'needs_review' ? '保存后仍需人工复核，当前平台不会执行'
      : '当前命令或路径不可用';
  const reasons = draft.selectedCompatibility && Array.isArray(draft.selectedCompatibility.reasons)
    ? draft.selectedCompatibility.reasons.map(reason => reason && reason.message).filter(Boolean)
    : [];
  commandCompatibility.textContent = label + (reasons.length ? '：' + reasons.join('；') : '');
  commandCompatibility.hidden = false;
}

function setStructuredCommand(commandSpec, compatibility, source = undefined) {
  draft.selectedCommandSpec = commandSpec && typeof commandSpec === 'object' ? commandSpec : null;
  draft.selectedCompatibility = compatibility && typeof compatibility === 'object'
    ? compatibility : null;
  if (!draft.selectedCommandSpec) {
    commandSpecSource = null;
    contextValidationDirty = false;
  } else if (source !== undefined) {
    commandSpecSource = source;
  }
  renderCommandCompatibility();
}

function invalidateCommandCompatibility() {
  draft.selectedCompatibility = null;
  renderCommandCompatibility();
}

function cancelPendingCommandParse() {
  commandParseSeq += 1;
  clearTimeout(commandParseTimer);
  commandParseTimer = null;
  draft.commandParseMode = null;
}

function resetCommandParse() {
  cancelPendingCommandParse();
  commandSpecDirty = false;
  contextValidationDirty = false;
}

function isElevatedTaskMode() {
  return modalKind === 'task' && fElevated.checked && !externalResourceMode();
}

function hasTrustedElevatedTaskSource() {
  return commandSpecSource === 'picker'
    || (commandSpecSource === 'stored' && !!(draft.editingAppOriginal && draft.editingAppOriginal.elevated));
}

function shouldParseTextCommand() {
  return modalKind !== 'program'
    && !externalResourceMode()
    && !isElevatedTaskMode()
    && !!fCmd.value.trim();
}

function canPreflightCommandSpec() {
  return modalKind !== 'program'
    && !externalResourceMode()
    && !commandSpecDirty
    && !!draft.selectedCommandSpec
    && draft.selectedCommandSpec.mode !== 'legacy-posix';
}

async function parseCurrentCommand({ silent = true, mode = 'text' } = {}) {
  clearTimeout(commandParseTimer);
  commandParseTimer = null;
  draft.commandParseMode = null;
  const isContextMode = mode === 'context';
  if (isContextMode) {
    if (!canPreflightCommandSpec()) return null;
    if (isElevatedTaskMode() && commandSpecSource === 'parsed') return null;
  } else if (!shouldParseTextCommand()) {
    return null;
  }
  const seq = ++commandParseSeq;
  const command = fCmd.value.trim();
  const cwd = fCwd.value.trim() || null;
  const kind = modalKind;
  const elevated = modalKind === 'task' && fElevated.checked && !externalResourceMode();
  const requestSpec = isContextMode ? draft.selectedCommandSpec : null;
  const payload = isContextMode
    ? { commandSpec: requestSpec, cwd, kind, elevated }
    : { command, cwd, kind, elevated };
  try {
    const result = await postReadonly('/api/command/parse', payload);
    if (seq !== commandParseSeq || !appModalMask.classList.contains('open')
        || fCmd.value.trim() !== command || (fCwd.value.trim() || null) !== cwd
        || modalKind !== kind
        || (modalKind === 'task' && fElevated.checked && !externalResourceMode()) !== elevated) {
      return null;
    }
    if (isContextMode && (commandSpecDirty || draft.selectedCommandSpec !== requestSpec)) {
      return null;
    }
    if (!result || result.ok === false) {
      if (!silent) toast((result && result.error) || '命令解析失败');
      return null;
    }
    if (isContextMode) {
      const compatibility = result.platformCompatibility
        && typeof result.platformCompatibility === 'object'
        ? result.platformCompatibility : null;
      if (!compatibility) {
        if (!silent) toast('命令兼容性预检结果无效');
        return null;
      }
      draft.selectedCompatibility = compatibility;
      renderCommandCompatibility();
      contextValidationDirty = false;
    } else {
      setStructuredCommand(result.commandSpec, result.platformCompatibility, 'parsed');
      commandSpecDirty = false;
      contextValidationDirty = false;
    }
    refreshEditSaveMode();
    return result;
  } catch (error) {
    if (!silent && seq === commandParseSeq) {
      toast('命令解析失败：' + (error && error.message ? error.message : String(error)));
    }
    return null;
  }
}

function scheduleCommandParse(delayMs = 220, mode = 'text') {
  clearTimeout(commandParseTimer);
  commandParseTimer = null;
  commandParseSeq += 1;
  draft.commandParseMode = mode;
  if (mode === 'context') contextValidationDirty = true;
  commandParseTimer = setTimeout(() => {
    commandParseTimer = null;
    const scheduledMode = draft.commandParseMode || mode;
    draft.commandParseMode = null;
    parseCurrentCommand({ silent: true, mode: scheduledMode });
  }, delayMs);
}

function scheduleCommandRevalidateForContextChange(delayMs = 220) {
  if (canPreflightCommandSpec()) {
    if (isElevatedTaskMode() && commandSpecSource === 'parsed') {
      contextValidationDirty = false;
      cancelPendingCommandParse();
      return;
    }
    contextValidationDirty = true;
    scheduleCommandParse(delayMs, 'context');
  } else if (commandSpecDirty && shouldParseTextCommand()) {
    contextValidationDirty = false;
    scheduleCommandParse(delayMs, 'text');
  } else {
    contextValidationDirty = false;
    cancelPendingCommandParse();
  }
}

export function buildGlyphGrid() {
  GLYPHS.forEach(g => {
    const b = el('button', 'glyph-btn');
    b.type = 'button';
    b.title = g;
    b.setAttribute('aria-label', '选择图标 ' + g);
    b.setAttribute('aria-pressed', 'false');
    b.dataset.glyph = g;
    b.appendChild(icon(g, 17));
    b.addEventListener('click', () => {
      const selecting = draft.selectedGlyph !== g;
      draft.selectedGlyph = selecting ? g : null;
      if (selecting) {
        clearPendingIcon();
        const app = draft.editingAppId ? findApp(draft.editingAppId) : null;
        if (app && app.icon) draft.removeStoredIcon = true;
      }
      syncGlyphGrid();
      renderIconPreview();
    });
    glyphGrid.appendChild(b);
  });
}
function syncGlyphGrid() {
  for (const b of glyphGrid.children) {
    const selected = b.dataset.glyph === draft.selectedGlyph;
    b.classList.toggle('sel', selected);
    b.setAttribute('aria-pressed', String(selected));
  }
}

function clearPendingIcon() {
  if (draft.pendingIcon) URL.revokeObjectURL(draft.pendingIcon.url);
  draft.pendingIcon = null;
}
function setPendingIcon(file) {
  clearPendingIcon();
  draft.selectedGlyph = null;
  draft.removeStoredIcon = false;
  draft.pendingIcon = { blob: file, type: file.type || 'image/png', url: URL.createObjectURL(file) };
  syncGlyphGrid();
  renderIconPreview();
}
/* 预览优先级：待上传图片 > 已上传图片 > glyph > 名称首字 */
function renderIconPreview() {
  const app = draft.editingAppId ? findApp(draft.editingAppId) : null;
  const showImg = draft.pendingIcon || (!draft.removeStoredIcon && app && app.icon);
  const glyph = draft.selectedGlyph;
  if (showImg) {
    const v = getIconVer(app && app.id);
    iconPreviewImg.src = draft.pendingIcon ? draft.pendingIcon.url : app.icon + (v ? '?v=' + v : '');
    iconPreviewImg.hidden = false;
    iconPreviewGlyph.hidden = true;
    iconPreviewTxt.hidden = true;
  } else if (glyph && window.LUCIDE && window.LUCIDE[glyph]) {
    iconPreviewImg.hidden = true;
    iconPreviewGlyph.hidden = false;
    iconPreviewTxt.hidden = true;
    setChildren(iconPreviewGlyph, icon(glyph, 20));
  } else {
    iconPreviewImg.hidden = true;
    iconPreviewGlyph.hidden = true;
    iconPreviewTxt.hidden = false;
    const nm = fName.value.trim();
    iconPreviewTxt.textContent = nm ? [...nm][0].toUpperCase() : '?';
  }
  btnRemoveIcon.hidden = !(draft.pendingIcon || draft.selectedGlyph ||
    (!draft.removeStoredIcon && app && (app.icon || app.glyph)));
}

function readPortValue() {
  const raw = fPort.value.trim();
  if (!raw) return null;
  if (!/^\d+$/.test(raw)) return NaN;
  const value = Number(raw);
  return Number.isInteger(value) && value >= 1 && value <= 65535 ? value : NaN;
}

function resetDetection(clearAutoPort = false) {
  draft.detectRequestSeq += 1;
  draft.detectingProject = false;
  if (clearAutoPort && draft.detectedPortValue != null &&
      fPort.value.trim() === String(draft.detectedPortValue)) fPort.value = '';
  draft.detectedPortValue = null;
  btnDetectProject.disabled = false;
  btnPickCwd.disabled = false;
  detectPanel.hidden = true;
  detectList.replaceChildren();
  detectSummary.textContent = '';
  detectFiles.textContent = '';
}

function modalLifecycleChanged() {
  const { selectedCommandSpec } = draft;
  if (!draft.editingAppOriginal) return false;
  const currentPort = modalKind === 'task' || externalResourceMode() ? null
    : readPortValue();
  return fCmd.value.trim() !== (draft.editingAppOriginal.command || '') ||
    (fCwd.value.trim() || null) !== (draft.editingAppOriginal.cwd || null) ||
    currentPort !== (draft.editingAppOriginal.port == null ? null : draft.editingAppOriginal.port) ||
    modalKind !== (draft.editingAppOriginal.kind || 'service') ||
    ((modalKind === 'program' || modalKind === 'task')
      && fElevated.checked !== draft.editingAppOriginal.elevated) ||
    JSON.stringify(selectedCommandSpec) !==
      JSON.stringify(draft.editingAppOriginal.commandSpec) ||
    selectedScheduledTaskPath() !== (draft.editingAppOriginal.scheduledTaskPath || null) ||
    dockerResourceKey(selectedDockerResource()) !==
      dockerResourceKey(draft.editingAppOriginal.dockerResource);
}

function refreshEditSaveMode() {
  const { detectingProject } = draft;
  const lifecycle = draft.editingAppOriginal && draft.editingAppOriginal.lifecycle;
  const externalMonitor = !!(draft.editingAppOriginal && (
    draft.editingAppOriginal.scheduledTaskPath || draft.editingAppOriginal.dockerResource
  ));
  const observedRunning = !!(lifecycle && lifecycle.status === 'running');
  const running = observedRunning && !externalMonitor;
  const lifecycleUnavailable = !externalMonitor
    && !!(lifecycle && !lifecycle.canStart && !lifecycle.canManage);
  const needsStop = running && modalLifecycleChanged();
  const isTask = modalKind === 'task';
  const stopVerb = isTask ? '中止任务' : '停止服务';
  const canStop = hasCapability('stop_managed');
  const commandBlocked = compatibilityStatus(draft.selectedCompatibility) === 'blocked';
  editRunningNotice.hidden = !running && !lifecycleUnavailable && !observedRunning;
  if (externalMonitor && observedRunning) {
    setText(editRunningNotice, '该 Guard 正由 Windows 任务计划程序运行；这里只修改监控卡片，不会停止外部任务。');
  } else if (lifecycleUnavailable) {
    setText(editRunningNotice, '运行身份暂时无法验证；生命周期配置和进程控制已安全禁用。');
  } else if (running) {
    setText(editRunningNotice, !canStop ? platformPresentation().lifecycleNotice
      : needsStop ? '修改内容已保留。请先' + stopVerb + '，再继续保存。'
        : (isTask ? '任务' : '服务') + '正在运行。可在这里先' + stopVerb +
          '，编辑面板不会关闭，当前填写内容也不会丢失。');
  }
  setText(appStopEdit, stopVerb);
  appStopEdit.hidden = externalMonitor || !running || !canStop || !lifecycle.canManage;
  appStopEdit.disabled = draft.appSaving || !canStop || !lifecycle || !lifecycle.canManage;
  appSave.hidden = false;
  const willAttach = !!(!draft.editingAppId && draft.pendingAttach && modalKind === 'service'
    && !externalResourceMode()
    && readPortValue() === draft.pendingAttach.port);
  setText(appSave, willAttach ? '保存并认领' : '保存');
  setKindButtonsDisabled(draft.appSaving);
  appSave.disabled = draft.appSaving || needsStop || commandBlocked
    || (lifecycleUnavailable && modalLifecycleChanged())
    || (willAttach && detectingProject);
  appSave.title = commandBlocked ? '当前命令或路径不可用，请先修正'
    : lifecycleUnavailable && modalLifecycleChanged()
      ? '运行身份无法验证，不能修改生命周期配置'
      : needsStop ? (canStop ? '请先在当前面板' + stopVerb
      : platformPresentation().lifecycleNotice)
      : (willAttach && draft.detectingProject ? '正在识别可靠的项目启动命令' : '');
}

function setModalKind(kind) {
  modalKind = ['service', 'task', 'program'].includes(kind) ? kind : 'service';
  if (modalKind === 'program') {
    fScheduledTaskPath.value = '';
    fDockerResource.value = '';
  }
  kindRow.querySelectorAll('.kind-btn').forEach(b => {
    const active = b.dataset.kind === modalKind;
    b.classList.toggle('active', active);
    b.setAttribute('aria-pressed', String(active));
  });
  const program = modalKind === 'program';
  const task = modalKind === 'task';
  const elevatedTask = task && fElevated.checked
    && currentPlatform() === 'windows' && !externalResourceMode();
  scheduledTaskField.hidden = program || currentPlatform() !== 'windows'
    || !hasCapability('monitor_scheduled_tasks');
  dockerResourceField.hidden = program || !hasCapability('monitor_docker');
  programArgsField.hidden = !program;
  elevatedField.hidden = !(program || task) || externalResourceMode()
    || currentPlatform() !== 'windows';
  portField.hidden = modalKind !== 'service' || externalResourceMode();
  fPort.disabled = modalKind !== 'service' || externalResourceMode();
  fCmd.readOnly = externalResourceMode() || program || elevatedTask;
  btnDetectProject.hidden = program || elevatedTask || externalResourceMode();
  btnPickScript.hidden = externalResourceMode();
  setText(btnPickScript, program ? '选择 EXE' : '选择脚本…');
  setText(fCmdLabel, scheduledTaskMode() ? '计划任务入口'
    : dockerResourceMode() ? 'Docker 启动入口'
    : modalKind === 'program' ? 'EXE 路径'
      : modalKind === 'task' ? '执行命令' : '启动命令');
  fName.placeholder = modalKind === 'task' ? '如：每日备份'
    : modalKind === 'program' ? '如：设备管理器' : '如：本地博客';
  fCmd.placeholder = modalKind === 'program' ? '请选择一个 EXE'
    : modalKind === 'task'
    ? '选择脚本后自动生成执行命令，也可以手动填写'
    : '选择项目后自动识别启动命令，也可以手动填写';
  appModalTitle.textContent = (draft.editingAppId ? '编辑' : '添加') +
    (modalKind === 'task' ? '批处理任务'
      : modalKind === 'program' ? '程序' : '服务');
  refreshEditSaveMode();
}
function setKindButtonsDisabled(disabled) {
  kindRow.querySelectorAll('.kind-btn').forEach(b => {
    b.disabled = !!disabled;
  });
}

function handleModalKindChange(nextKind) {
  if (draft.appSaving) return;
  const targetKind = ['service', 'task', 'program'].includes(nextKind) ? nextKind : 'service';
  if (targetKind === modalKind) return;
  cancelPendingCommandParse();
  invalidateCommandCompatibility();
  setModalKind(targetKind);
  if (modalKind === 'program') {
    resetCommandParse();
    invalidateCommandCompatibility();
    refreshEditSaveMode();
    return;
  }
  if (externalResourceMode()) return;
  if (commandSpecDirty && shouldParseTextCommand()) {
    contextValidationDirty = false;
    scheduleCommandParse(0, 'text');
  } else if (canPreflightCommandSpec()) {
    if (isElevatedTaskMode() && commandSpecSource === 'parsed') {
      contextValidationDirty = false;
      toast('管理员批处理必须使用“选择脚本”重新选择脚本');
      return;
    }
    contextValidationDirty = true;
    scheduleCommandParse(0, 'context');
  } else if (!draft.selectedCommandSpec && shouldParseTextCommand()) {
    commandSpecDirty = true;
    contextValidationDirty = false;
    scheduleCommandParse(0, 'text');
  } else if (isElevatedTaskMode() && fCmd.value.trim()) {
    contextValidationDirty = false;
    toast('管理员批处理必须使用“选择脚本”重新选择脚本');
  }
}
kindRow.querySelectorAll('.kind-btn').forEach(b =>
  b.addEventListener('click', () => handleModalKindChange(b.dataset.kind)));

export function openAppModal(app, presetKind, focusAction = '') {
  editorEpoch++;
  draft.appSaving = false;
  draft.editingAppId = app ? app.id : null;
  let pendingAttach = null;
  if (!draft.editingAppId && app && Number.isInteger(app.attachPid)
      && app.attachPid > 0 && Number.isInteger(Number(app.port))) {
    pendingAttach = hasCapability('attach_external') ? {
      pid: app.attachPid,
      port: Number(app.port),
      instanceKey: app.attachInstanceKey || null,
      command: (app.command || '').trim(),
    } : null;
  }
  draft.pendingAttach = pendingAttach;
  draft.editingAppOriginal = app ? {
    command: app.command || '', cwd: app.cwd || null,
    port: app.port == null ? null : app.port,
    kind: app.kind || 'service', running: !!app.running,
    commandSpec: app.commandSpec || null,
    scheduledTaskPath: app.scheduledTaskPath || null,
    dockerResource: app.dockerResource || null,
    elevated: app.elevated === true,
    lifecycle: lifecycleSnapshot(app, currentPlatform()),
  } : null;
  resetDetection();
  resetCommandParse();
  clearPendingIcon();
  draft.removeStoredIcon = false;
  draft.selectedGlyph = (app && app.glyph) || null;
  setStructuredCommand(
    app && app.commandSpec,
    app && app.platformCompatibility,
    app && app.commandSpec ? 'stored' : null,
  );
  fName.value = (app && app.name) || '';
  fCmd.value = (app && app.command) || '';
  fCwd.value = (app && app.cwd) || '';
  fPort.value = app && app.port != null ? app.port : '';
  fOpenUrl.value = (app && app.openUrl) || '';
  const programArgs = app && app.commandSpec && app.commandSpec.mode === 'direct'
    && Array.isArray(app.commandSpec.args) ? app.commandSpec.args : [];
  fProgramArgs.value = programArgs.join('\n');
  const initialKind = presetKind || (app && app.kind) || 'service';
  fElevated.checked = app ? app.elevated === true
    : initialKind === 'program' && currentPlatform() === 'windows';
  scheduledTaskField.hidden = currentPlatform() !== 'windows'
    || !hasCapability('monitor_scheduled_tasks');
  dockerResourceField.hidden = !hasCapability('monitor_docker');
  renderScheduledTaskOptions((app && app.scheduledTaskPath) || '');
  renderDockerResourceOptions((app && app.dockerResource) || null);
  [fName, fCmd, fCwd, fPort, fOpenUrl].forEach(clearFieldError);
  cwdField.hidden = false;
  setModalKind(initialKind);
  syncScheduledTaskMode();
  if (currentPlatform() === 'windows'
      && !(app && app.running)
      && initialKind !== 'program'
      && !externalResourceMode()
      && shouldParseTextCommand()
      && app && app.commandSpec && app.commandSpec.mode === 'legacy-posix'
      && fCmd.value.trim()) {
    commandSpecDirty = true;
    scheduleCommandParse(0, 'text');
  }
  appearanceDetails.open = !!(app && (app.icon || app.glyph));
  syncGlyphGrid();
  renderIconPreview();
  const focusTarget = focusAction === 'pick-script' ? btnPickScript
      : focusAction === 'pick-cwd' ? btnPickCwd
      : focusAction === 'edit-command' ? fCmd
        : app ? fName : (modalKind === 'task' || modalKind === 'program'
          ? btnPickScript : btnPickCwd);
  openLayer(appModalMask, focusTarget);
  if (!scheduledTaskField.hidden) loadScheduledTasks((app && app.scheduledTaskPath) || '');
  if (!dockerResourceField.hidden) loadDockerResources((app && app.dockerResource) || null);
  /* 监听进程的 argv 往往只是框架子进程（如 next-server），不一定适合作为
     下次启动命令。打开认领表单时同时读取项目配置，让用户选择可靠命令。 */
  if (draft.pendingAttach && fCwd.value.trim()) detectProject();
}
export function closeAppModal() {
  editorEpoch++;
  draft.appSaving = false;
  closeLayer(appModalMask);
  resetDetection();
  resetCommandParse();
  draft.editingAppId = null;
  draft.editingAppOriginal = null;
  clearPendingIcon();
  draft.selectedGlyph = null;
  draft.removeStoredIcon = false;
  draft.pendingAttach = null;
  fCmd.readOnly = false;
  cwdField.hidden = false;
  btnPickScript.hidden = false;
  btnDetectProject.hidden = false;
  setStructuredCommand(null, null);
  refreshEditSaveMode();
}

function applyDetectedCandidate(candidate, option) {
  const previousAutoPort = draft.detectedPortValue == null ? '' : String(draft.detectedPortValue);
  const currentPort = fPort.value.trim();
  fCmd.value = candidate.command || '';
  resetCommandParse();
  setStructuredCommand(
    candidate.commandSpec,
    candidate.platformCompatibility,
    candidate.commandSpec ? 'detect' : null,
  );
  clearFieldError(fCmd);
  setModalKind(candidate.kind || 'service');
  if (candidate.port != null) {
    if (!currentPort || currentPort === previousAutoPort) {
      fPort.value = String(candidate.port);
      draft.detectedPortValue = candidate.port;
    } else {
      draft.detectedPortValue = null;
    }
  } else {
    if (previousAutoPort && currentPort === previousAutoPort) fPort.value = '';
    draft.detectedPortValue = null;
  }
  detectList.querySelectorAll('.detect-option').forEach(node => {
    const active = node === option;
    node.classList.toggle('selected', active);
    node.setAttribute('aria-pressed', String(active));
  });
  const portText = candidate.port != null && fPort.value === String(candidate.port)
    ? '，端口 ' + candidate.port : '';
  refreshEditSaveMode();
  toast('已填入“' + candidate.label + '”' + portText);
}

function renderDetection(result) {
  const candidates = Array.isArray(result.candidates) ? result.candidates : [];
  detectPanel.hidden = false;
  detectList.replaceChildren();
  const files = Array.isArray(result.files) ? result.files : [];
  detectFiles.textContent = files.length ? '读取了 ' + files.join('、') : '';
  if (!candidates.length) {
    detectSummary.textContent = '没有识别到可直接启动的配置';
    const empty = el('p', 'detect-empty');
    empty.textContent = '仍可选择脚本，系统会按文件类型生成执行命令；也可以手动填写。';
    detectList.appendChild(empty);
    return;
  }
  detectSummary.textContent = '找到 ' + candidates.length + ' 个候选，选择一个填入';
  candidates.forEach((candidate, index) => {
    const option = el('button', 'detect-option');
    option.type = 'button';
    option.setAttribute('aria-pressed', 'false');
    const head = el('span', 'detect-option-head');
    const title = el('span', 'detect-option-title');
    title.textContent = candidate.label || '启动项目';
    head.appendChild(title);
    if (index === 0) {
      const recommended = el('span', 'detect-recommended');
      recommended.textContent = '推荐';
      head.appendChild(recommended);
    }
    if (candidate.kind === 'task') {
      const kind = el('span', 'detect-kind');
      kind.textContent = '任务';
      head.appendChild(kind);
    }
    if (candidate.port != null) {
      const port = el('span', 'detect-port mono');
      port.textContent = ':' + candidate.port;
      head.appendChild(port);
    }
    const command = el('span', 'detect-command mono');
    const mode = candidate.commandSpec && candidate.commandSpec.mode;
    command.textContent = (mode ? '[' + mode + '] ' : '') + (candidate.command || '');
    const source = el('span', 'detect-source');
    source.textContent = candidate.source || '';
    option.append(head, command, source);
    option.addEventListener('click', () => applyDetectedCandidate(candidate, option));
    detectList.appendChild(option);
  });
}

async function detectProject() {
  const cwd = fCwd.value.trim();
  if (!cwd) return fieldError(fCwd, '请先选择项目文件夹');
  const requestSeq = ++draft.detectRequestSeq;
  detectPanel.hidden = false;
  detectSummary.textContent = '正在读取项目配置…';
  detectFiles.textContent = '';
  detectList.replaceChildren();
  btnDetectProject.disabled = true;
  btnPickCwd.disabled = true;
  draft.detectingProject = true;
  refreshEditSaveMode();
  try {
    const result = await act(post('/api/project/detect', { cwd }));
    if (requestSeq !== draft.detectRequestSeq) return;
    if (!result || result.ok === false) {
      detectSummary.textContent = '识别失败，请检查文件夹后重试';
      return;
    }
    if (!fName.value.trim() && result.name) {
      fName.value = result.name;
      renderIconPreview();
    }
    renderDetection(result);
    if (draft.pendingAttach && !draft.editingAppId &&
        fCmd.value.trim() === draft.pendingAttach.command) {
      const candidates = Array.isArray(result.candidates) ? result.candidates : [];
      const index = candidates.findIndex(candidate =>
        candidate.kind !== 'task' && Number(candidate.port) === draft.pendingAttach.port);
      if (index >= 0) {
        const option = detectList.querySelectorAll('.detect-option')[index];
        applyDetectedCandidate(candidates[index], option);
      }
    }
  } finally {
    if (requestSeq === draft.detectRequestSeq) {
      draft.detectingProject = false;
      btnDetectProject.disabled = false;
      btnPickCwd.disabled = false;
      refreshEditSaveMode();
    }
  }
}

function fieldError(input, msg) {
  toast(msg);
  input.classList.add('invalid');
  input.setAttribute('aria-invalid', 'true');
  input.focus();
}
function clearFieldError(input) {
  input.classList.remove('invalid');
  input.removeAttribute('aria-invalid');
}

async function stopEditingApp() {
  if (!draft.editingAppId || !draft.editingAppOriginal || !draft.editingAppOriginal.lifecycle) return;
  const epoch = editorEpoch;
  const intent = draft.editingAppOriginal.lifecycle;
  if (!intent.canManage) {
    toast('运行身份无法验证，已禁止停止；请查看诊断');
    return;
  }
  if (!hasCapability('stop_managed')) {
    toast(platformPresentation().lifecycleNotice);
    return;
  }
  draft.appSaving = true;
  refreshEditSaveMode();
  const isTask = modalKind === 'task';
  toast((isTask ? '正在中止任务' : '正在停止服务') + '，编辑内容会保留…');
  try {
    const { result, stateIsFresh } = await runLifecycleMutation(
      () => act(post(
        '/api/apps/' + draft.editingAppId + '/stop',
        lifecyclePayload(intent, { force: false }),
      )),
      refreshLifecycleState,
    );
    if (epoch !== editorEpoch) return;
    const latest = findApp(draft.editingAppId);
    if (latest) {
      draft.editingAppOriginal.running = !!latest.running;
      draft.editingAppOriginal.lifecycle = lifecycleSnapshot(latest, currentPlatform());
    }
    if ((result && result.ok !== false) || (latest && !latest.running
        && draft.editingAppOriginal.lifecycle.status === 'stopped')) {
      toast((isTask ? '任务已中止' : '服务已停止') + '，可以继续编辑并保存');
    } else {
      offerForceStopAfterTimeout(
        result,
        intent,
        draft.editingAppId,
        latest && latest.name,
        stateIsFresh,
        stopped => {
          if (!stopped || epoch !== editorEpoch) return;
          draft.editingAppOriginal.running = !!stopped.running;
          draft.editingAppOriginal.lifecycle = lifecycleSnapshot(stopped, currentPlatform());
          refreshEditSaveMode();
        },
      );
    }
  } finally {
    if (epoch === editorEpoch) {
      draft.appSaving = false;
      refreshEditSaveMode();
    }
  }
}

function rememberSavedApp(app, id, body) {
  const savedSpec = app.commandSpec || body.commandSpec || null;
  draft.editingAppId = id;
  draft.editingAppOriginal = {
    command: body.command,
    cwd: body.cwd,
    port: body.port,
    kind: body.kind,
    commandSpec: savedSpec,
    scheduledTaskPath: body.scheduledTaskPath || null,
    dockerResource: body.dockerResource || null,
    elevated: body.elevated === true,
    running: !!app.running,
    lifecycle: lifecycleSnapshot(app, currentPlatform()),
  };
  resetCommandParse();
  setStructuredCommand(savedSpec, app.platformCompatibility, savedSpec ? 'stored' : null);
  setModalKind(body.kind);
}

function captureSaveDraftSnapshot() {
  return {
    editingAppId: draft.editingAppId,
    modalKind,
    name: fName.value.trim(),
    command: fCmd.value.trim(),
    cwd: fCwd.value.trim() || null,
    elevated: (modalKind === 'program' || modalKind === 'task')
      && fElevated.checked && !externalResourceMode(),
    portRaw: fPort.value,
    openUrlRaw: fOpenUrl.value,
    scheduledTaskPath: selectedScheduledTaskPath(),
    dockerKey: dockerResourceKey(selectedDockerResource()),
  };
}

function sameSaveDraftSnapshot(a, b) {
  return a.editingAppId === b.editingAppId
    && a.modalKind === b.modalKind
    && a.name === b.name
    && a.command === b.command
    && a.cwd === b.cwd
    && a.elevated === b.elevated
    && a.portRaw === b.portRaw
    && a.openUrlRaw === b.openUrlRaw
    && a.scheduledTaskPath === b.scheduledTaskPath
    && a.dockerKey === b.dockerKey;
}

function validateProgramCommandSpec() {
  if (!draft.selectedCommandSpec || draft.selectedCommandSpec.mode !== 'direct'
      || !String(draft.selectedCommandSpec.executable || '').toLowerCase().endsWith('.exe')) {
    fieldError(fCmd, '请选择一个 EXE 程序');
    return false;
  }
  draft.selectedCommandSpec = {
    ...draft.selectedCommandSpec,
    args: fProgramArgs.value.split(/\r?\n/).filter(value => value !== ''),
  };
  return true;
}

function validateElevatedTaskCommandSpec() {
  const mode = draft.selectedCommandSpec && draft.selectedCommandSpec.mode;
  if (!draft.selectedCommandSpec || commandSpecDirty || commandSpecSource === 'parsed'
      || !hasTrustedElevatedTaskSource()
      || draft.selectedCommandSpec.needsReview
      || !['direct', 'cmd', 'powershell'].includes(mode)
      || draft.selectedCommandSpec.text != null) {
    fieldError(fCmd, '管理员批处理必须使用“选择脚本”生成的结构化命令');
    return false;
  }
  return true;
}

function publishSavedApp(app) {
  if (typeof window.__commitMutation === 'function') window.__commitMutation({ type: 'app-upsert', app });
  else emitMutation({ type: 'app-upsert', app });
}

async function saveApp() {
  const epoch = editorEpoch;
  if (draft.appSaving) return;
  const initialName = fName.value.trim();
  const initialCommand = fCmd.value.trim();
  if (!initialName) return fieldError(fName, '请填写名称');
  if (!initialCommand) return fieldError(
    fCmd, modalKind === 'task' ? '请填写执行命令' : '请填写启动命令');
  if (modalKind === 'program' && !validateProgramCommandSpec()) return;
  const { editingAppOriginal } = draft;
  const isEditingRunningUnchanged = !!(
    editingAppOriginal && editingAppOriginal.running && !commandSpecDirty
  );
  const needsTextParse = shouldParseTextCommand() && (
    commandSpecDirty
    || (!draft.selectedCommandSpec && !isEditingRunningUnchanged)
    || (currentPlatform() === 'windows'
      && !(editingAppOriginal && editingAppOriginal.running)
      && draft.selectedCommandSpec && draft.selectedCommandSpec.mode === 'legacy-posix')
  );
  const needsContextValidation = !needsTextParse
    && !externalResourceMode()
    && modalKind !== 'program'
    && !!draft.selectedCommandSpec
    && (contextValidationDirty
      || (commandParseTimer !== null && draft.commandParseMode === 'context'));
  if (needsTextParse || needsContextValidation) {
    const draftBeforeParse = captureSaveDraftSnapshot();
    let parsed = null;
    draft.appSaving = true;
    setKindButtonsDisabled(true);
    refreshEditSaveMode();
    try {
      parsed = await parseCurrentCommand({
        silent: false,
        mode: needsTextParse ? 'text' : 'context',
      });
    } finally {
      if (epoch === editorEpoch) {
        draft.appSaving = false;
        setKindButtonsDisabled(false);
        refreshEditSaveMode();
      }
    }
    if (epoch !== editorEpoch || !parsed || editingAppOriginal !== draft.editingAppOriginal || !appModalMask.classList.contains('open')
        || !sameSaveDraftSnapshot(draftBeforeParse, captureSaveDraftSnapshot())) {
      return;
    }
  }
  const name = fName.value.trim();
  const command = fCmd.value.trim();
  if (!name) return fieldError(fName, '请填写名称');
  if (!command) return fieldError(
    fCmd, modalKind === 'task' ? '请填写执行命令' : '请填写启动命令');
  if (modalKind === 'program' && !validateProgramCommandSpec()) return;
  const { selectedCompatibility } = draft;
  if (compatibilityStatus(selectedCompatibility) === 'blocked') {
    return fieldError(fCmd, commandCompatibility.textContent || '当前命令或路径不可用，请先修正');
  }
  if (isElevatedTaskMode() && !validateElevatedTaskCommandSpec()) return;
  const port = modalKind !== 'service' || externalResourceMode() ? null : readPortValue();
  if (Number.isNaN(port)) return fieldError(fPort, '端口必须是 1–65535 之间的整数');
  const openUrl = normalizeOpenUrl(fOpenUrl.value);
  if (fOpenUrl.value.trim() && !openUrl) {
    return fieldError(fOpenUrl, '请填写完整的 http:// 或 https:// 地址，且不能包含账号密码');
  }
  const body = {
    name,
    command,
    openUrl: openUrl || null,
    cwd: fCwd.value.trim() || null,
    port,
    glyph: draft.selectedGlyph || null,
    kind: modalKind,
    scheduledTaskPath: selectedScheduledTaskPath(),
    dockerResource: selectedDockerResource(),
    elevated: (modalKind === 'program' || modalKind === 'task')
      && fElevated.checked && !externalResourceMode(),
  };
  const { selectedCommandSpec } = draft;
  if (selectedCommandSpec) body.commandSpec = selectedCommandSpec;
  if (externalResourceMode()) delete body.commandSpec;
  if (editingAppOriginal && editingAppOriginal.lifecycle) {
    body.expectedGeneration = editingAppOriginal.lifecycle.expectedGeneration;
  }
  const { pendingIcon, removeStoredIcon, editingAppId: editingId } = draft;
  const wasCreating = !editingId;
  const attachRequest = wasCreating && hasCapability('attach_external') && draft.pendingAttach
    && modalKind === 'service'
    && !externalResourceMode()
    && port === draft.pendingAttach.port ? { ...draft.pendingAttach } : null;
  if (attachRequest) body.attachPid = attachRequest.pid;
  draft.appSaving = true;
  refreshEditSaveMode();
  try {
    const app = editingId
      ? await act(put('/api/apps/' + editingId, body))
      : await act(post('/api/apps', body));
    if (!app || app.ok === false) {
      if (!wasCreating && isGenerationMismatch(app)) {
        await refreshLifecycleState(app);
      }
      if (epoch !== editorEpoch) return;
      if (!wasCreating) {
        const latest = findApp(editingId);
        if (latest) {
          draft.editingAppOriginal.running = !!latest.running;
          draft.editingAppOriginal.lifecycle = lifecycleSnapshot(latest, currentPlatform());
        }
      }
      if (app && app.requiresStop && draft.editingAppOriginal) {
        draft.editingAppOriginal.running = true;
      }
      refreshEditSaveMode();
      return;
    }
    const id = app.id || editingId;
    const attachSucceeded = !!(attachRequest && app.attached);
    if (epoch === editorEpoch) {
      if (attachSucceeded && app.cwd) {
        body.cwd = app.cwd;
        fCwd.value = app.cwd;
      }
      rememberSavedApp(attachSucceeded ? { ...app, running: true } : app, id, body);
    }
    if (pendingIcon && id) {
      try {
        const r = await fetch('/api/apps/' + id + '/icon', {
          method: 'POST',
          headers: { 'Content-Type': pendingIcon.type },
          body: pendingIcon.blob,
        });
        const j = await r.json();
        if (!r.ok || (j && j.ok === false)) {
          toast((j && j.error) || '图标上传失败，配置已保存，可直接重试');
          publishSavedApp(app);
          return;
        }
        if (j && j.icon) app.icon = j.icon;
        bumpIconVer(id);
        bumpMutationEpoch();   // 原生 fetch 不经过 req，手动作废在途旧快照
      } catch (e) {
        toast('图标上传失败：' + e.message + '。配置已保存，可直接重试');
        publishSavedApp(app);
        return;
      }
    } else if (removeStoredIcon && id) {
      const result = await act(del('/api/apps/' + id + '/icon'));
      if (!result || result.ok === false) {
        toast('配置已保存，但图标清除失败，可直接重试');
        publishSavedApp(app);
        return;
      }
      if (epoch === editorEpoch) draft.removeStoredIcon = false;
      app.icon = null;
      bumpIconVer(id);
    }
    publishSavedApp(app);
    if (epoch !== editorEpoch) return;
    closeAppModal();
    if (attachSucceeded) toast('已加入启动台并认领正在运行的进程');
    if (body.elevated) {
      const broker = (state.data && state.data.elevationBroker) || {};
      if (!broker.sessionAuthorized) openBrokerPassword();
    }
  } finally {
    if (epoch === editorEpoch) {
      draft.appSaving = false;
      refreshEditSaveMode();
    }
  }
}

export function initAppModal({ onAddService, onAddTask, onAddProgram }) {
  onAddService.addEventListener('click', () => openAppModal(null, 'service'));
  onAddTask.addEventListener('click', () => openAppModal(null, 'task'));
  onAddProgram.addEventListener('click', () => openAppModal(null, 'program'));
  appCancel.addEventListener('click', closeAppModal);
  appSave.addEventListener('click', saveApp);
  appStopEdit.addEventListener('click', stopEditingApp);
  fScheduledTaskPath.addEventListener('change', () => {
    if (selectedScheduledTaskPath()) fDockerResource.value = '';
    syncScheduledTaskMode({ inferKind: !draft.editingAppId });
    renderIconPreview();
  });
  btnRefreshScheduledTasks.addEventListener('click', () => {
    loadScheduledTasks(selectedScheduledTaskPath());
  });
  fDockerResource.addEventListener('change', () => {
    if (selectedDockerResource()) fScheduledTaskPath.value = '';
    syncScheduledTaskMode({ inferKind: !draft.editingAppId });
    renderIconPreview();
  });
  btnRefreshDockerResources.addEventListener('click', () => {
    loadDockerResources(selectedDockerResource());
  });
  appModalMask.addEventListener('mousedown', e => { if (e.target === appModalMask) closeAppModal(); });

  /* 选择批处理脚本：自动填命令 / 工作目录 / 名称 */
  btnPickScript.addEventListener('click', async () => {
    btnPickScript.disabled = true;
    try {
      const r = await act(post('/api/pick', {
        what: modalKind === 'program' ? 'exe' : 'script',
      }));
      if (!r || r.canceled || !r.path) return;  // 取消或失败均静默
      if (!r.command || !r.commandSpec) {
        toast('选择结果缺少结构化命令，请刷新总控台后重试');
        return;
      }
      if (modalKind === 'program' && !r.path.toLowerCase().endsWith('.exe')) {
        toast('程序只接受 EXE 文件');
        return;
      }
      fCmd.value = modalKind === 'program' ? r.path : r.command;
      resetCommandParse();
      setStructuredCommand(r.commandSpec, r.platformCompatibility, 'picker');
      if (r.dir && !fCwd.value.trim()) fCwd.value = r.dir;
      if (!fName.value.trim()) {
        if (r.stem) fName.value = r.stem;
      }
      fCmd.classList.remove('invalid');
      refreshEditSaveMode();
      detectList.querySelectorAll('.detect-option').forEach(node => {
        node.classList.remove('selected');
        node.setAttribute('aria-pressed', 'false');
      });
      toast(modalKind === 'program' ? '已选择 EXE' : '已按脚本类型生成执行命令');
    } finally {
      btnPickScript.disabled = false;
    }
  });

  /* 浏览工作目录（当前平台原生选择框） */
  btnPickCwd.addEventListener('click', async () => {
    btnPickCwd.disabled = true;
    try {
      const r = await act(post('/api/pick', { what: 'dir' }));
      if (r && !r.canceled && r.path) {
        fCwd.value = r.path;
        invalidateCommandCompatibility();
        scheduleCommandRevalidateForContextChange(220);
        if (!fName.value.trim() && r.stem) fName.value = r.stem;
        fCwd.classList.remove('invalid');
        refreshEditSaveMode();
        if (modalKind !== 'program') await detectProject();
      }
    } finally {
      btnPickCwd.disabled = false;
    }
  });
  btnDetectProject.addEventListener('click', detectProject);
  fCwd.addEventListener('input', () => {
    invalidateCommandCompatibility();
    scheduleCommandRevalidateForContextChange(220);
    resetDetection(true);
  });
  [fName, fCwd, fPort, fOpenUrl].forEach(input =>
    input.addEventListener('input', () => {
      clearFieldError(input);
      refreshEditSaveMode();
    }));
  fCmd.addEventListener('input', () => {
    clearFieldError(fCmd);
    commandSpecSource = null;
    commandSpecDirty = true;
    setStructuredCommand(null, null);
    refreshEditSaveMode();
    if (shouldParseTextCommand()) {
      scheduleCommandParse(220, 'text');
    } else {
      cancelPendingCommandParse();
    }
  });
  fProgramArgs.addEventListener('input', () => {
    if (draft.selectedCommandSpec && draft.selectedCommandSpec.mode === 'direct') {
      draft.selectedCommandSpec = {
        ...draft.selectedCommandSpec,
        args: fProgramArgs.value.split(/\r?\n/).filter(value => value !== ''),
      };
    }
    refreshEditSaveMode();
  });
  fElevated.addEventListener('change', () => {
    cancelPendingCommandParse();
    invalidateCommandCompatibility();
    setModalKind(modalKind);
    refreshEditSaveMode();
    if (modalKind !== 'task' || externalResourceMode()) return;
    if (canPreflightCommandSpec()) {
      if (isElevatedTaskMode() && commandSpecSource === 'parsed') {
        contextValidationDirty = false;
        toast('管理员批处理必须使用“选择脚本”重新选择脚本');
        return;
      }
      contextValidationDirty = true;
      scheduleCommandParse(0, 'context');
    } else if (commandSpecDirty && shouldParseTextCommand()) {
      contextValidationDirty = false;
      scheduleCommandParse(0, 'text');
    } else if (!draft.selectedCommandSpec && shouldParseTextCommand()) {
      commandSpecDirty = true;
      contextValidationDirty = false;
      scheduleCommandParse(0, 'text');
    } else if (isElevatedTaskMode() && fCmd.value.trim()) {
      contextValidationDirty = false;
      toast('管理员批处理必须使用“选择脚本”重新选择脚本');
    }
  });

  /* 图标：上传 / 粘贴 / 清除 */
  btnPickIcon.addEventListener('click', () => iconFile.click());
  iconFile.addEventListener('change', () => {
    const f = iconFile.files && iconFile.files[0];
    if (f) {
      if (!/^image\/(png|jpeg|webp)$/.test(f.type)) toast('仅支持 png / jpg / webp 图片');
      else if (f.size > 5 * 1024 * 1024) toast('图标不能超过 5MB');
      else setPendingIcon(f);
    }
    iconFile.value = '';
  });
  appModal.addEventListener('paste', e => {
    const items = e.clipboardData && e.clipboardData.items;
    if (!items) return;
    for (const it of items) {
      if (it.type && /^image\/(png|jpeg|webp)$/.test(it.type)) {
        const f = it.getAsFile();
        if (f) {
          if (f.size > 5 * 1024 * 1024) toast('图标不能超过 5MB');
          else {
            setPendingIcon(f);
            toast('已从剪贴板读取图片');
          }
          e.preventDefault();
          break;
        }
      }
    }
  });
  btnRemoveIcon.addEventListener('click', () => {
    clearPendingIcon();
    draft.selectedGlyph = null;
    syncGlyphGrid();
    if (draft.editingAppId) {
      const a = findApp(draft.editingAppId);
      draft.removeStoredIcon = !!(a && a.icon);
    }
    renderIconPreview();
  });
  fName.addEventListener('input', renderIconPreview);
  /* 非 textarea 字段回车直接保存 */
  [fName, fCwd, fPort, fOpenUrl].forEach(inp =>
    inp.addEventListener('keydown', e => { if (e.key === 'Enter') saveApp(); }));
}
