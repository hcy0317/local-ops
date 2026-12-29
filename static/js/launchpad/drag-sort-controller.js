import { $, el } from '../dom.js';
import { findApp, post, toast } from '../core.js';
import { insertBeforePinnedAddCard } from '../sortable.js';
import { requestPoll } from '../runtime-bus.js';

const reorderStatus = $('#reorderStatus');
export let drag = null;  // { card, ph, grid, dx, dy, originIndex, pointerId }
export let keyboardSort = null;  // { card, grid, originalIds }
const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

function gridAppCards(grid) {
  return [...grid.querySelectorAll('.app-card[data-key]')];
}

function persistGridOrder(ids) {
  return post('/api/apps/reorder', { ids })
    .then(() => requestPoll())
    .catch(e => toast('排序保存失败，请重试'));
}

function announceReorder(message) {
  if (!reorderStatus) return;
  reorderStatus.textContent = '';
  requestAnimationFrame(() => { reorderStatus.textContent = message; });
}

/* FLIP 让位动画：重排前记录视觉位置，重排后从旧位置滑到新位置。 */
function flip(grid, mutate) {
  if (reduceMotion) { mutate(); return; }
  const cards = [...grid.querySelectorAll('.app-card, .drop-placeholder')];
  const first = new Map(cards.map(c => [c, c.getBoundingClientRect()]));
  for (const c of cards) {
    clearTimeout(c._flipT);
    c.style.transition = 'none';
    c.style.transform = 'none';
  }
  mutate();
  const moved = [];
  for (const c of cards) {
    if (!c.isConnected) continue;
    const f = first.get(c), l = c.getBoundingClientRect();
    const dx = f.left - l.left, dy = f.top - l.top;
    if (dx || dy) {
      c.style.transform = 'translate(' + dx + 'px,' + dy + 'px)';
      moved.push(c);
    } else {
      c.style.transition = '';
      c.style.transform = '';
    }
  }
  if (!moved.length) return;
  requestAnimationFrame(() => {
    for (const c of moved) {
      c.style.transition = 'transform 0.2s ease-out';
      c.style.transform = '';
      c._flipT = setTimeout(() => { c.style.transition = ''; c.style.transform = ''; }, 220);
    }
  });
}

function beginDrag(card, e, pointerId) {
  const grid = card.parentNode;
  const rect = card.getBoundingClientRect();
  const originIndex = gridAppCards(grid).indexOf(card);
  const ph = el('div', 'drop-placeholder');
  ph.style.height = rect.height + 'px';
  grid.insertBefore(ph, card);
  document.body.appendChild(card);   // 卡片脱离 grid，fixed 跟随指针
  const s = card.style;
  s.width = rect.width + 'px';
  s.height = rect.height + 'px';
  s.position = 'fixed';
  s.left = '0';
  s.top = '0';
  s.margin = '0';
  s.zIndex = '200';
  s.pointerEvents = 'none';          // 穿透，便于 elementFromPoint 找目标
  card.classList.add('lifted');
  document.body.classList.add('dragging-on');
  drag = {
    card, ph, grid, originIndex,
    pointerId,
    dx: e.clientX - rect.left,
    dy: e.clientY - rect.top,
  };
  moveDrag(e);
}

function moveDrag(e) {
  const d = drag;
  if (!d || e.pointerId !== d.pointerId) return;
  d.card.style.transform =
    'translate(' + (e.clientX - d.dx) + 'px,' + (e.clientY - d.dy) + 'px)';
  const hit = document.elementFromPoint(e.clientX, e.clientY);
  const over = hit && hit.closest('.app-card');
  if (over && d.grid.contains(over) && !over.classList.contains('add-card')) {
    /* 用布局坐标（offsetLeft，不含 FLIP transform）判定插入侧，
       避免让位动画中的视觉位置抖动导致占位框来回振荡 */
    const baseX = over.offsetParent.getBoundingClientRect().left;
    const midX = over.offsetLeft + over.offsetWidth / 2;
    const before = (e.clientX - baseX) < midX;
    const ref = before ? over : over.nextSibling;
    if (d.ph.nextSibling !== ref) {   // 位置没变则跳过，避免 FLIP 动画被重启
      flip(d.grid, () => d.grid.insertBefore(d.ph, ref));
    }
  } else if (over && d.grid.contains(over)) {
    /* 添加卡是固定尾锚点；占位框只能停在它前面。 */
    if (d.ph.nextSibling !== over) {
      flip(d.grid, () => insertBeforePinnedAddCard(d.grid, d.ph));
    }
  }
}

function resetPointerDragCard(d) {
  const s = d.card.style;
  s.position = s.left = s.top = s.width = s.height = s.margin =
    s.zIndex = s.transform = s.transition = s.pointerEvents = '';
  d.card.classList.remove('lifted');
  document.body.classList.remove('dragging-on');
}

function cancelPointerDrag() {
  const d = drag;
  drag = null;
  const remaining = gridAppCards(d.grid);
  const anchor = remaining[d.originIndex] || null;
  if (anchor) d.grid.insertBefore(d.card, anchor);
  else insertBeforePinnedAddCard(d.grid, d.card);
  d.ph.remove();
  resetPointerDragCard(d);
  d.card.focus({ preventScroll: true });
  announceReorder('已取消排序，顺序未保存');
}

/* drop 瞬间的最终顺序：卡片脱离 grid 时占位框位置即目标位置。
   必须在 180ms 滑入动画开始前快照——动画窗口内轮询可能按服务端旧顺序
   重排 DOM，届时重读 DOM 会把被撤销的顺序 POST 回去，排序静默丢失。 */
function dragDropOrder(d) {
  const ids = gridAppCards(d.grid).map(card => card.dataset.key);
  const children = [...d.grid.children];
  const before = children.slice(0, children.indexOf(d.ph))
    .filter(child => child.matches('.app-card[data-key]')).length;
  ids.splice(before, 0, d.card.dataset.key);
  return ids;
}

function endDrag() {
  const d = drag;
  drag = null;
  const orderSnapshot = dragDropOrder(d);
  const finish = () => {
    d.grid.insertBefore(d.card, d.ph);
    d.ph.remove();
    resetPointerDragCard(d);
    persistGridOrder(orderSnapshot);
  };
  if (reduceMotion) { finish(); return; }
  const t = d.ph.getBoundingClientRect();   // 滑入占位框
  d.card.style.transition = 'transform 0.18s ease-out';
  d.card.style.transform = 'translate(' + t.left + 'px,' + t.top + 'px)';
  setTimeout(finish, 180);
}

function beginKeyboardSort(card) {
  const grid = card.parentNode;
  const cards = gridAppCards(grid);
  keyboardSort = {
    card,
    grid,
    originalIds: cards.map(item => item.dataset.key),
  };
  card.classList.add('keyboard-sorting');
  const position = cards.indexOf(card) + 1;
  announceReorder('已抓取 ' + (findApp(card.dataset.key)?.name || '应用') +
    '，当前位置 ' + position + '，共 ' + cards.length + ' 项');
}

function moveKeyboardSort(direction) {
  const { card, grid } = keyboardSort;
  const cards = gridAppCards(grid);
  const current = cards.indexOf(card);
  const targetIndex = Math.max(0, Math.min(cards.length - 1, current + direction));
  if (targetIndex === current) {
    announceReorder(direction < 0 ? '已经是第一项' : '已经是最后一项');
    return;
  }
  const target = cards[targetIndex];
  flip(grid, () => {
    if (direction < 0) grid.insertBefore(card, target);
    else grid.insertBefore(card, target.nextSibling);
  });
  card.focus({ preventScroll: true });
  announceReorder((findApp(card.dataset.key)?.name || '应用') +
    ' 已移动到第 ' + (targetIndex + 1) + ' 项，共 ' + cards.length + ' 项');
}

function finishKeyboardSort(commit) {
  const session = keyboardSort;
  keyboardSort = null;
  if (!commit) {
    const byId = new Map(gridAppCards(session.grid)
      .map(card => [card.dataset.key, card]));
    for (const id of session.originalIds) {
      const card = byId.get(id);
      if (card) insertBeforePinnedAddCard(session.grid, card);
    }
  }
  session.card.classList.remove('keyboard-sorting');
  session.card.focus({ preventScroll: true });
  if (commit) {
    persistGridOrder(gridAppCards(session.grid).map(card => card.dataset.key));
    announceReorder('排序已保存');
  } else {
    announceReorder('已取消排序，顺序未保存');
  }
}

export { beginDrag, moveDrag, cancelPointerDrag, endDrag,
  beginKeyboardSort, moveKeyboardSort, finishKeyboardSort };
