'use strict';

/* 元素写入和按 key 对账，不读取会话或网络状态。 */
export const $ = (s, r = document) => r.querySelector(s);

export function el(tag, cls) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  return e;
}
/* 仅在文本变化时写 DOM，避免无谓重排 */
export function setText(node, txt) {
  if (node._t !== txt) { node._t = txt; node.textContent = txt; }
}
/* 直接比对 DOM，按钮在异步操作和快照之间也可能被修改。 */
export function setAttr(node, name, value) {
  if (value == null) {
    if (node.getAttribute(name) != null) node.removeAttribute(name);
    return;
  }
  const text = String(value);
  if (node.getAttribute(name) !== text) node.setAttribute(name, text);
}
/* CSSOM 可能将高精度百分比舍入，分别记住请求值与浏览器序列化值。 */
const styles = new WeakMap();
export function setStyleProp(node, name, value) {
  const text = String(value);
  const current = node.style[name];
  const previous = styles.get(node);
  if (current === text || (previous?.name === name && previous.text === text
    && previous.serialized === current)) return;
  node.style[name] = text;
  styles.set(node, { name, text, serialized: node.style[name] });
}

export function toggleClass(node, name, enabled) {
  if (node.classList.contains(name) !== !!enabled) node.classList.toggle(name, !!enabled);
}

export function setHidden(node, hidden) {
  if (node.hidden !== !!hidden) node.hidden = !!hidden;
}
export function setDisabled(node, disabled) {
  if (node.disabled !== !!disabled) node.disabled = !!disabled;
}
export function setChildren(node, ...nodes) {
  while (node.firstChild) node.removeChild(node.firstChild);
  nodes.forEach(n => node.appendChild(n));
}
/* KPI 数字变化闪烁：短暂褪为 text-3 再过渡回 text（无发光） */
export function setKpi(node, txt) {
  if (node._t === txt) return;
  node._t = txt;
  node.textContent = txt;
  node.classList.remove('flash');
  void node.offsetWidth;
  node.classList.add('flash');
}
/* 带缩小单位的 KPI 数字（%、秒）：主体与整数同号，单位以 .unit 缩小弱化 */
export function setKpiUnit(node, txt, unit) {
  const sig = txt + '|' + unit;
  if (node._t === sig) return;
  node._t = sig;
  const u = el('span', 'unit');
  u.textContent = unit;
  setChildren(node, document.createTextNode(txt), u);
  node.classList.remove('flash');
  void node.offsetWidth;
  node.classList.add('flash');
}

/* ---------------- 按 key 原地更新的 reconcile ---------------- */
function cancelPendingRemoval(node) {
  if (node._removeTimer) clearTimeout(node._removeTimer);
  if (node._removeEnd) node.removeEventListener('animationend', node._removeEnd);
  node._removeTimer = null;
  node._removeEnd = null;
  node.classList.remove('anim-out');
}

function removeWithMotion(node) {
  if (node.classList.contains('anim-out')) return;
  node.classList.remove('anim-in');
  node.classList.add('anim-out');
  const finish = () => {
    cancelPendingRemoval(node);
    node.remove();
  };
  node._removeEnd = e => {
    if (e.target === node && e.animationName === 'signal-exit') finish();
  };
  node.addEventListener('animationend', node._removeEnd);
  node._removeTimer = setTimeout(finish, 360);
}

/* 反向把消失的行移到尾部，保持离场顺序及无 key 的固定按钮。
   单行消失时仅移动它，避免逐个搬动其后仍存在的行并打断按钮焦点。 */
function indexRemaining(container, items, getKey, start) {
  const children = container.children;
  const remaining = new Map();
  if (children.length === start) return remaining;
  const wanted = new Set();
  for (let i = start; i < items.length; i++) wanted.add(String(getKey(items[i])));
  let tail = null;
  for (let i = children.length - 1; i >= start; i--) {
    const child = children[i];
    const key = child.dataset.key;
    if (key == null) {
      tail = child;
    } else if (wanted.has(key)) {
      remaining.set(key, child);
    } else {
      if (child.nextElementSibling !== tail) container.insertBefore(child, tail);
      tail = child;
    }
  }
  return remaining;
}

export function reconcile(container, items, getKey, createFn, updateFn, stagger) {
  const children = container.children;
  let remaining;
  items.forEach((item, i) => {
    const key = String(getKey(item));
    let current = children[i];
    let node = current;
    /* 顺序未变的帧直接更新。首次错位时，只为尚未处理的节点建索引。 */
    if (current?.dataset.key !== key) {
      if (!remaining) {
        remaining = indexRemaining(container, items, getKey, i);
        current = children[i];
      }
      node = remaining.get(key);
    }
    if (remaining) remaining.delete(key);
    if (!node) {
      node = createFn(item);
      node.dataset.key = key;
      node.classList.add('anim-in');
      if (stagger) node.style.setProperty('--d', Math.min(i * 30, 600) + 'ms');
    } else if (node._removeEnd) {
      cancelPendingRemoval(node);
    }
    updateFn(node, item);
    if (current !== node) container.insertBefore(node, current || null);
  });
  /* 当前列表已占满前缀，后面仅剩正在离场的行和无 key 的固定按钮。 */
  for (let i = items.length; i < children.length; i++) {
    if (children[i].dataset.key != null) removeWithMotion(children[i]);
  }
}

/* 无筛选时新建行默认可见。只有退出筛选时才需要逐行恢复。 */
export function filterRows(container, items, getKey, filter, matches) {
  const active = filter !== 'all';
  if (!active && !container._filtered) return;
  container._filtered = active;
  const hidden = new Set();
  if (active) {
    for (const item of items) {
      if (!matches(item, filter)) hidden.add(String(getKey(item)));
    }
  }
  for (const row of container.children) {
    const key = row.dataset.key;
    if (key != null) setHidden(row, hidden.has(key));
  }
}
