import { $, el, setText } from '../dom.js';
import { currentPlatform, closeLayer } from '../core.js';
import { requestPoll } from '../runtime-bus.js';

export function createImportWizard({ preview, commit, rollback, configureCheckbox, show }) {
  const importMask = $('#importMask');
  const importSourcePath = $('#importSourcePath');
  const importMappingList = $('#importMappingList');
  const importResult = $('#importResult');
  const importSummary = $('#importSummary');
  const importAppList = $('#importAppList');
  const importStatus = $('#importStatus');
  const importPreviewButton = $('#importPreview');
  const importCommitButton = $('#importCommit');
  const importRollbackButton = $('#importRollback');
  let importPreviewState = null;
  let importReceiptId = null;
  let importBusy = false;

  function setImportStatus(message) {
    setText(importStatus, message || '');
  }

  function invalidateImportPreview() {
    importPreviewState = null;
    importResult.hidden = true;
    importCommitButton.hidden = true;
    importSourcePath.removeAttribute('aria-invalid');
    for (const input of importMappingList.querySelectorAll('input')) {
      input.removeAttribute('aria-invalid');
    }
    setImportStatus('');
  }

  function createImportMappingRow(values = {}) {
    const row = el('div', 'import-mapping-row');
    const source = el('input', 'mono import-source-root');
    source.type = 'text';
    source.placeholder = 'macOS source root';
    source.setAttribute('aria-label', 'macOS 源目录');
    source.setAttribute('aria-describedby', 'importMappingHint importStatus');
    source.value = typeof values.sourceRoot === 'string' ? values.sourceRoot : '';
    const target = el('input', 'mono import-target-root');
    target.type = 'text';
    target.placeholder = 'Windows target root';
    target.setAttribute('aria-label', 'Windows 目标目录');
    target.setAttribute('aria-describedby', 'importMappingHint importStatus');
    target.value = typeof values.targetRoot === 'string' ? values.targetRoot : '';
    const remove = el('button', 'btn import-mapping-remove');
    remove.type = 'button';
    remove.textContent = '移除';
    remove.setAttribute('aria-label', '移除这条路径映射');
    const changed = () => invalidateImportPreview();
    source.addEventListener('input', changed);
    target.addEventListener('input', changed);
    remove.addEventListener('click', () => {
      if (importMappingList.children.length === 1) {
        source.value = '';
        target.value = '';
      } else {
        row.remove();
      }
      invalidateImportPreview();
    });
    row.append(source, target, remove);
    return row;
  }

  function readImportRequest() {
    const sourcePath = importSourcePath.value.trim();
    if (!sourcePath) {
      setImportStatus('请先填写源配置文件路径。');
      importSourcePath.setAttribute('aria-invalid', 'true');
      importSourcePath.focus();
      return null;
    }
    const pathMappings = [];
    for (const row of importMappingList.querySelectorAll('.import-mapping-row')) {
      const sourceRoot = row.querySelector('.import-source-root').value.trim();
      const targetRoot = row.querySelector('.import-target-root').value.trim();
      if (!sourceRoot && !targetRoot) continue;
      if (!sourceRoot || !targetRoot) {
        row.querySelector('.import-source-root').setAttribute(
          'aria-invalid', String(!sourceRoot));
        row.querySelector('.import-target-root').setAttribute(
          'aria-invalid', String(!targetRoot));
        setImportStatus('每条路径映射都必须同时填写源目录和目标目录。');
        return null;
      }
      pathMappings.push({ sourceRoot, targetRoot });
    }
    return { sourcePath, pathMappings };
  }

  function importAppStatus(app) {
    if (app && typeof app.status === 'string') return app.status;
    if (app && typeof app.importStatus === 'string') return app.importStatus;
    const compatibility = app && app.platformCompatibility;
    return compatibility && typeof compatibility.status === 'string'
      ? compatibility.status : 'blocked';
  }

  function importStatusLabel(status) {
    return ({
      ready: '可导入',
      needs_review: '需要复核',
      blocked: '已阻止',
      conflict: '与现有应用冲突',
    })[status] || '不可导入';
  }

  function importAppReasons(app) {
    const reasons = Array.isArray(app && app.reasons) ? app.reasons
      : Array.isArray(app && app.platformCompatibility && app.platformCompatibility.reasons)
        ? app.platformCompatibility.reasons : [];
    return reasons.map(reason => typeof reason === 'string' ? reason
      : reason && typeof reason.message === 'string' ? reason.message : '')
      .filter(Boolean).join('；');
  }

  function syncImportCommitState() {
    const checked = importAppList.querySelectorAll(
      'input[type="checkbox"][data-import-selectable="true"]:checked').length;
    importCommitButton.disabled = importBusy || checked === 0;
  }

  function renderImportPreview(result) {
    const summary = result && result.summary && typeof result.summary === 'object'
      ? result.summary : {};
    setText(importSummary,
      '可导入 ' + (Number(summary.ready) || 0) +
      ' · 需要复核 ' + (Number(summary.needs_review) || 0) +
      ' · 已阻止 ' + (Number(summary.blocked) || 0) +
      ' · 冲突 ' + (Number(summary.conflict) || 0));
    importAppList.replaceChildren();
    const apps = Array.isArray(result && result.apps) ? result.apps : [];
    for (const app of apps) {
      const status = importAppStatus(app);
      const checkbox = el('input');
      checkbox.type = 'checkbox';
      configureCheckbox(checkbox, app, status);
      const row = el('label', 'import-app-item' + (checkbox.disabled ? ' is-disabled' : ''));
      checkbox.addEventListener('change', syncImportCommitState);
      const copy = el('span', 'import-app-main');
      const title = el('strong', 'import-app-name');
      title.textContent = app && app.name ? app.name : '未命名应用';
      const meta = el('span', 'import-app-detail');
      meta.textContent = (app && (app.cwd || app.command)) || '没有可显示的路径或命令';
      const reason = importAppReasons(app);
      const detail = el('span', 'import-app-detail');
      detail.textContent = reason || importStatusLabel(status);
      copy.append(title, meta, detail);
      const badge = el('span', 'import-app-status');
      badge.dataset.status = status;
      badge.classList.add(status.replace('_', '-'));
      badge.textContent = importStatusLabel(status);
      row.append(checkbox, copy, badge);
      importAppList.appendChild(row);
    }
    if (!apps.length) {
      const empty = el('p', 'import-empty');
      empty.textContent = '源配置中没有可预览的应用。';
      importAppList.appendChild(empty);
    }
    importResult.hidden = false;
    importCommitButton.hidden = false;
    syncImportCommitState();
  }

  function setImportBusy(value) {
    importBusy = value;
    importMask.setAttribute('aria-busy', String(value));
    importPreviewButton.disabled = value;
    importRollbackButton.disabled = value;
    syncImportCommitState();
  }

  async function previewImport() {
    if (importBusy || currentPlatform() !== 'windows') return;
    const request = readImportRequest();
    if (!request) return;
    invalidateImportPreview();
    setImportBusy(true);
    setImportStatus('正在生成预览…');
    const result = await preview(request);
    setImportBusy(false);
    if (!result || result.ok === false) {
      setImportStatus(result && result.error ? result.error : '无法生成导入预览。');
      return;
    }
    if (!result.previewId) {
      setImportStatus('预览响应缺少 previewId，未允许提交。');
      return;
    }
    importPreviewState = { ...request, previewId: result.previewId };
    renderImportPreview(result);
    setImportStatus('预览已生成。请核对应用状态和路径后再提交。');
  }

  async function commitImport() {
    if (importBusy || currentPlatform() !== 'windows' || !importPreviewState) return;
    const selectedAppIds = [...importAppList.querySelectorAll(
      'input[type="checkbox"][data-import-selectable="true"]:checked')]
      .map(input => input.value).filter(Boolean);
    if (!selectedAppIds.length) {
      setImportStatus('请选择至少一个可导入的应用。');
      return;
    }
    const request = { ...importPreviewState, selectedAppIds };
    setImportBusy(true);
    setImportStatus('正在提交所选应用…');
    const result = await commit(request);
    setImportBusy(false);
    if (!result || result.ok === false) {
      setImportStatus(result && result.error ? result.error : '导入提交失败。');
      return;
    }
    importReceiptId = typeof result.importId === 'string' ? result.importId : null;
    importCommitButton.hidden = true;
    importRollbackButton.hidden = !importReceiptId;
    setImportStatus('导入已提交' + (importReceiptId ? '，可在此回滚本次导入。' : '。'));
    requestPoll();
  }

  async function rollbackImport() {
    if (importBusy || currentPlatform() !== 'windows' || !importReceiptId) return;
    setImportBusy(true);
    setImportStatus('正在回滚本次导入…');
    const result = await rollback(importReceiptId);
    setImportBusy(false);
    if (!result || result.ok === false) {
      setImportStatus(result && result.error ? result.error : '回滚失败。');
      return;
    }
    importReceiptId = null;
    importRollbackButton.hidden = true;
    invalidateImportPreview();
    setImportStatus('本次导入已回滚。');
    requestPoll();
  }

  function initImportWizard() {
    if (!importMappingList.children.length) {
      importMappingList.appendChild(createImportMappingRow());
    }
    $('#setImportOpen').addEventListener('click', openImportWizard);
    $('#importClose').addEventListener('click', closeImportWizard);
    importMask.addEventListener('mousedown', event => {
      if (event.target === importMask) closeImportWizard();
    });
    importSourcePath.addEventListener('input', invalidateImportPreview);
    $('#importAddMapping').addEventListener('click', () => {
      importMappingList.appendChild(createImportMappingRow());
      invalidateImportPreview();
    });
    importPreviewButton.addEventListener('click', previewImport);
    importCommitButton.addEventListener('click', commitImport);
    importRollbackButton.addEventListener('click', rollbackImport);
  }

  function openImportWizard() {
    if (currentPlatform() !== 'windows') return;
    importRollbackButton.hidden = !importReceiptId;
    show(importMask, importSourcePath);
  }

  function closeImportWizard() { closeLayer(importMask); }

  return { initImportWizard, openImportWizard, closeImportWizard };
}
