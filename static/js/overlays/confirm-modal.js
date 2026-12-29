import { $ } from '../dom.js';
import { openLayer, closeLayer } from '../core.js';

const confirmMask = $('#confirmMask'), confirmTitle = $('#confirmTitle'), confirmBody = $('#confirmBody');
const forceRow = $('#forceRow'), forceCheck = $('#forceCheck');
const confirmCancel = $('#confirmCancel'), confirmOk = $('#confirmOk');

/* ============================================================
   确认模态
   ============================================================ */
let confirmCb = null;
export function openConfirm({ title, bodyHtml, okText = '确认', showForce = false,
                       tone = 'danger', onOk }) {
  confirmTitle.textContent = title;
  confirmBody.innerHTML = bodyHtml;
  forceRow.hidden = !showForce;
  forceCheck.checked = false;
  confirmOk.textContent = okText;
  confirmOk.classList.toggle('btn-stop', tone === 'danger');
  confirmOk.classList.toggle('btn-accent', tone === 'primary');
  confirmCb = onOk;
  openLayer(confirmMask, confirmCancel);
}
export function closeConfirm() {
  closeLayer(confirmMask);
  confirmCb = null;
}
confirmOk.addEventListener('click', () => {
  const cb = confirmCb;
  const force = forceCheck.checked;
  closeConfirm();
  if (cb) cb(force);
});
confirmCancel.addEventListener('click', closeConfirm);
confirmMask.addEventListener('mousedown', e => { if (e.target === confirmMask) closeConfirm(); });
