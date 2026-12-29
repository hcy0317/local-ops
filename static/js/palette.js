import { $, el } from './dom.js';
import { activeLayer, openLayer, closeLayer, toast, icon } from './core.js';

export function createPalette(paletteActions, createRow) {
  const cmdkTrigger = $('#cmdkTrigger');
  const paletteMask = $('#paletteMask'), paletteInput = $('#paletteInput');
  const paletteList = $('#paletteList');
  let paletteSel = 0;
  let paletteItems = [];

  function paletteFiltered() {
    const q = paletteInput.value.trim().toLowerCase();
    if (!q) return paletteItems;
    return paletteItems.filter(it => (it.title + ' ' + (it.hint || '')).toLowerCase().includes(q));
  }

  function renderPalette() {
    const items = paletteFiltered();
    paletteSel = Math.max(0, Math.min(paletteSel, items.length - 1));
    paletteList.replaceChildren();
    if (!items.length) {
      const empty = el('div', 'palette-empty');
      empty.textContent = '没有匹配的结果';
      paletteList.appendChild(empty);
      paletteInput.removeAttribute('aria-activedescendant');
      return;
    }
    items.forEach((it, i) => {
      const row = createRow(i === paletteSel);
      row.setAttribute('role', 'option');
      row.id = 'palette-option-' + i;
      row.setAttribute('aria-selected', String(i === paletteSel));
      row.appendChild(el('span', 'pi-dot' + (it.on ? ' on' : '')));
      row.appendChild(icon(it.icon, 15));
      const t = el('span', 'pi-title');
      t.textContent = it.title;
      row.appendChild(t);
      if (it.hint) {
        const h = el('span', 'pi-hint');
        h.textContent = it.hint;
        row.appendChild(h);
      }
      row.addEventListener('click', () => execPalette(it));
      row.addEventListener('mousemove', () => {
        if (paletteSel !== i) { paletteSel = i; syncPaletteSel(); }
      });
      it._row = row;
      paletteList.appendChild(row);
    });
    const selRow = items[paletteSel] && items[paletteSel]._row;
    if (selRow) {
      paletteInput.setAttribute('aria-activedescendant', selRow.id);
      selRow.scrollIntoView({ block: 'nearest' });
    }
  }

  function syncPaletteSel() {
    const items = paletteFiltered();
    items.forEach((it, i) => {
      if (!it._row) return;
      const selected = i === paletteSel;
      it._row.classList.toggle('sel', selected);
      it._row.setAttribute('aria-selected', String(selected));
    });
    const selected = items[paletteSel] && items[paletteSel]._row;
    if (selected) paletteInput.setAttribute('aria-activedescendant', selected.id);
    else paletteInput.removeAttribute('aria-activedescendant');
  }

  function openPalette() {
    paletteItems = paletteActions();
    paletteSel = 0;
    paletteInput.value = '';
    renderPalette();
    paletteInput.setAttribute('aria-expanded', 'true');
    openLayer(paletteMask, paletteInput);
  }
  function closePalette() {
    paletteInput.setAttribute('aria-expanded', 'false');
    paletteInput.removeAttribute('aria-activedescendant');
    closeLayer(paletteMask);
  }
  function execPalette(it) {
    closePalette();
    Promise.resolve(it.run()).catch(e => toast('操作失败：' + e.message));
  }

  cmdkTrigger.addEventListener('click', openPalette);
  paletteInput.addEventListener('input', () => { paletteSel = 0; renderPalette(); });
  paletteInput.addEventListener('keydown', e => {
    const items = paletteFiltered();
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!items.length) return;
      paletteSel = (paletteSel + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length;
      syncPaletteSel();
      const row = items[paletteSel] && items[paletteSel]._row;
      if (row) row.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const it = items[paletteSel];
      if (it) execPalette(it);
    }
  });
  paletteMask.addEventListener('mousedown', e => { if (e.target === paletteMask) closePalette(); });

  /* 使用平台对应的修饰键呼出命令面板。 */
  document.addEventListener('keydown', e => {
    if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (paletteMask.classList.contains('open')) closePalette();
      else if (!activeLayer()) openPalette();
    }
  });

  return { openPalette, closePalette };
}
