import { $, setText } from '../dom.js';
import { state, openLayer, closeLayer, toast, act, post } from '../core.js';

export function createBrokerModal({ install, unlock, installNote, fieldError, onUnlocked }) {
  const brokerPasswordMask = $('#brokerPasswordMask');
  const brokerPasswordTitle = $('#brokerPasswordTitle');
  const brokerPasswordNote = $('#brokerPasswordNote');
  const brokerPassword = $('#brokerPassword');
  const brokerPasswordConfirmField = $('#brokerPasswordConfirmField');
  const brokerPasswordConfirm = $('#brokerPasswordConfirm');
  const brokerPasswordCancel = $('#brokerPasswordCancel');
  const brokerPasswordSubmit = $('#brokerPasswordSubmit');

  /* ============================================================
     管理员启动代理：首次安装或当前会话解锁
     ============================================================ */
  let brokerPasswordMode = 'unlock';
  const BROKER_INTERACTIVE_TIMEOUT_MS = 180000;

  function openBrokerPassword(forceInstall) {
    const broker = (state.data && state.data.elevationBroker) || {};
    brokerPasswordMode = forceInstall
      ? 'install' : !broker.installed || !broker.verified ? 'install' : 'unlock';
    const installing = brokerPasswordMode === 'install';
    setText(brokerPasswordTitle, installing ? '安装管理员启动代理' : '解锁管理员启动');
    setText(brokerPasswordNote, installing
      ? installNote
      : '密码只解锁当前 Local Ops 进程；退出后需要重新输入。');
    brokerPasswordConfirmField.hidden = !installing;
    brokerPassword.value = '';
    brokerPasswordConfirm.value = '';
    setText(brokerPasswordSubmit, installing ? '安装并解锁' : '解锁');
    openLayer(brokerPasswordMask, brokerPassword);
  }

  function closeBrokerPassword() {
    brokerPassword.value = '';
    brokerPasswordConfirm.value = '';
    closeLayer(brokerPasswordMask);
  }

  async function submitBrokerPassword() {
    const password = brokerPassword.value;
    if (password.length < 8) return fieldError(brokerPassword, '密码至少需要 8 个字符');
    if (brokerPasswordMode === 'install' && password !== brokerPasswordConfirm.value) {
      return fieldError(brokerPasswordConfirm, '两次输入的密码不一致');
    }
    brokerPasswordSubmit.disabled = true;
    try {
      const endpoint = brokerPasswordMode === 'install' ? install : unlock;
      let result;
      try {
        result = await post(
          endpoint, { password },
          brokerPasswordMode === 'install' ? BROKER_INTERACTIVE_TIMEOUT_MS : undefined,
        );
      } catch (error) {
        await act(Promise.reject(error));
        return;
      }
      result = await act(result);
      if (!result || result.ok === false) return;
      if (brokerPasswordMode === 'install') {
        const unlocked = await act(post(
          unlock, { password },
        ));
        if (!unlocked || unlocked.ok === false) return;
      }
      closeBrokerPassword();
      onUnlocked();
      toast('当前 Local Ops 会话已解锁管理员启动');
    } finally {
      brokerPasswordSubmit.disabled = false;
    }
  }

  brokerPasswordCancel.addEventListener('click', closeBrokerPassword);
  brokerPasswordSubmit.addEventListener('click', submitBrokerPassword);
  brokerPasswordMask.addEventListener('mousedown', e => {
    if (e.target === brokerPasswordMask) closeBrokerPassword();
  });

  return { openBrokerPassword, closeBrokerPassword };
}
