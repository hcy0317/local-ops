import test from 'node:test';
import assert from 'node:assert/strict';
import {
  filterRows, reconcile, setAttr, setDisabled, setHidden, setText,
} from '../../static/js/dom.js';

test('重复帧不写入相同值，按钮被其他操作修改后仍以快照为准', () => {
  const attrs = new Map();
  const writes = [];
  const node = new Proxy({
    getAttribute: key => attrs.get(key) ?? null,
    setAttribute(key, value) { attrs.set(key, value); writes.push(key); },
  }, {
    set(target, key, value) { target[key] = value; writes.push(key); return true; },
  });
  const update = () => {
    setText(node, '服务');
    setAttr(node, 'aria-label', '运行服务');
    setAttr(node, 'aria-hidden', false);
    setHidden(node, false);
    setDisabled(node, true);
  };
  update();
  assert.equal(attrs.get('aria-hidden'), 'false');
  writes.length = 0;
  update();
  assert.deepEqual(writes, []);
  node.disabled = false;
  node.hidden = true;
  node.setAttribute('aria-label', '其他操作');
  writes.length = 0;
  update();
  assert.deepEqual(writes, ['aria-label', 'hidden', 'disabled']);
  assert.equal(attrs.get('aria-label'), '运行服务');
  assert.equal(node.hidden, false);
  assert.equal(node.disabled, true);
});

function gridFixture() {
  const add = { dataset: {}, hidden: false };
  const children = [add];
  const grid = {
    children, moves: 0,
    insertBefore(node, anchor) {
      assert.notEqual(node, add, '添加按钮不能被移走，否则会丢失焦点');
      this.moves++;
      if (children.includes(node)) node.remove();
      children.splice(anchor ? children.indexOf(anchor) : children.length, 0, node);
    },
  };
  const create = () => {
    const classes = new Set();
    return {
      dataset: {}, hidden: false,
      get nextElementSibling() { return children[children.indexOf(this) + 1] || null; },
      classList: {
        add: name => classes.add(name), remove: name => classes.delete(name),
        contains: name => classes.has(name),
      },
      addEventListener(type, listener) { this[type] = listener; },
      removeEventListener(type, listener) { if (this[type] === listener) delete this[type]; },
      remove() { children.splice(children.indexOf(this), 1); },
    };
  };
  const render = keys => reconcile(grid, keys, key => key, create,
    node => { node.updates = (node.updates || 0) + 1; }, false);
  return { grid, children, add, render };
}

test('稳定顺序仍更新行，插入和排序保留行身份与尾部添加按钮', () => {
  const { render, grid, children, add } = gridFixture();
  render([1, 2, 3]);
  const [a, b, c] = children;
  assert.deepEqual(children, [a, b, c, add]);
  const moves = grid.moves;
  render([1, 2, 3]);
  assert.equal(grid.moves, moves);
  assert.equal(b.updates, 2);
  render([1, 3, 4, 2]);
  assert.equal(children[2].dataset.key, '4');
  assert.deepEqual(children, [a, c, children[2], b, add]);
});

test('离场动画仅移除消失的行，重现时复用原节点并取消旧的清理', () => {
  const { render, children, add } = gridFixture();
  render(['a', 'b', 'c']);
  const [a, b, c] = children;
  render(['a', 'c']);
  assert.deepEqual(children, [a, c, b, add]);
  assert.ok(b.classList.contains('anim-out'));
  render(['a', 'b', 'c']);
  assert.deepEqual(children, [a, b, c, add]);
  assert.equal(b.classList.contains('anim-out'), false);
  assert.equal(b.animationend, undefined);
  assert.equal(b._removeTimer, null);
  render(['b', 'a']);
  c.animationend({ target: c, animationName: 'signal-exit' });
  assert.deepEqual(children, [b, a, add]);
});

test('首行消失只搬动离场行，保留其余行的焦点和位置关系', () => {
  const { grid, children, render, add } = gridFixture();
  const keys = Array.from({ length: 100 }, (_, i) => i);
  render(keys);
  const [first, ...rest] = children.slice(0, -1);
  const moves = grid.moves;
  render(keys.slice(1));
  assert.equal(grid.moves - moves, 1);
  assert.deepEqual(children, [...rest, first, add]);
  assert.ok(first.classList.contains('anim-out'));
  render(keys);
  assert.equal(children[0], first);
  assert.equal(grid.moves - moves, 2);
});

test('筛选按当前 key 生效，切回全部后恢复可见性且不影响添加按钮', () => {
  const { grid, children, render } = gridFixture();
  const apply = (ids, selected) => filterRows(grid, ids, id => id, selected,
    (id, filter) => id === filter);
  render([1, 2]);
  apply([1, 2], 1);
  assert.deepEqual(children.map(n => n.hidden), [false, true, false]);
  render([3, 2, 1]);
  apply([3, 2, 1], 1);
  assert.deepEqual(children.map(n => n.hidden), [true, true, false, false]);
  apply([3, 2, 1], 'all');
  assert.ok(children.every(n => !n.hidden));
});
