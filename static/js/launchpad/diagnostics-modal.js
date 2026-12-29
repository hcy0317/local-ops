import { $, el, setText } from '../dom.js';
import { openLayer, closeLayer, post, toast } from '../core.js';
import { openAppModal, openLogs } from '../overlays.js';

/* ---------------- 启动诊断模态 ---------------- */
const appDiagMask = $('#appDiagMask'), appDiagList = $('#appDiagList');
const appDiagTitle = $('#appDiagTitle');
const appDiagSummary = $('#appDiagSummary'), appDiagLogs = $('#appDiagLogs');
const appDiagClose = $('#appDiagClose');
let appDiagApp = null;
let appDiagRequestSeq = 0;

export async function openAppDiagnosis(app) {
  const requestSeq = ++appDiagRequestSeq;
  appDiagApp = app;
  const isTask = (app.kind || 'service') === 'task';
  setText(appDiagTitle, (isTask ? '配置与运行诊断 · ' : '配置与启动诊断 · ') +
    (app.name || '应用'));
  appDiagList.replaceChildren();
  appDiagList.setAttribute('aria-busy', 'true');
  setText(appDiagSummary, '正在分析日志与配置…');
  openLayer(appDiagMask, appDiagClose);
  let r = null;
  try {
    r = await post('/api/apps/' + app.id + '/diagnose', {});
  } catch (e) {
    if (requestSeq === appDiagRequestSeq && appDiagApp && appDiagApp.id === app.id) {
      toast('诊断请求失败：' + e.message);
    }
  }
  if (requestSeq !== appDiagRequestSeq || !appDiagApp || appDiagApp.id !== app.id) return;
  appDiagList.setAttribute('aria-busy', 'false');
  if (!r || r.ok === false) {
    setText(appDiagSummary, (r && r.error) || '诊断失败，请打开日志人工排查');
    return;
  }
  appDiagList.replaceChildren();
  for (const issue of r.issues || []) {
    const box = el('div', 'appdiag-issue');
    const h = el('h4');
    h.textContent = issue.title;
    const d = el('p', 'appdiag-detail');
    d.textContent = issue.detail;
    const f = el('p', 'appdiag-fix');
    f.textContent = '修复建议：' + issue.fix;
    box.append(h, d, f);
    if (issue.action) {
      const repair = el('button', 'btn appdiag-repair');
      repair.type = 'button';
      repair.textContent = issue.action === 'pick-script' ? '重新选择脚本'
        : issue.action === 'pick-cwd' ? '重新选择工作区' : '编辑执行命令';
      repair.addEventListener('click', () => {
        const target = appDiagApp;
        closeAppDiagnosis();
        if (target) openAppModal(target, null, issue.action);
      });
      box.appendChild(repair);
    }
    appDiagList.appendChild(box);
  }
  setText(appDiagSummary, r.summary || '');
}
function closeAppDiagnosis() {
  appDiagRequestSeq += 1;
  appDiagList.setAttribute('aria-busy', 'false');
  closeLayer(appDiagMask);
  appDiagApp = null;
}
export { closeAppDiagnosis };

appDiagClose.addEventListener('click', closeAppDiagnosis);
appDiagMask.addEventListener('mousedown', e => {
  if (e.target === appDiagMask) closeAppDiagnosis();
});
appDiagLogs.addEventListener('click', () => {
  const a = appDiagApp;
  closeAppDiagnosis();
  if (a) openLogs(a);
});
