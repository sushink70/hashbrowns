(() => {
  'use strict';
  const G = PasswordGen;
  const A = PasswordAnalyzer;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const MODES = ['random', 'pass', 'easy', 'pin'];
  const MODE_LABEL = { random: 'Random', pass: 'Passphrase', easy: 'Easy to say', pin: 'PIN' };

  let S = G.mergeSettings(null);
  let current = [];
  let currentBits = 0;
  let canFill = true;
  let site = '';
  let H = [];
  let histQuery = '';
  let activeTab = 'generate';
  let animToken = 0;

  // ---------- helpers ----------
  const clamp = (n, lo, hi) => Math.min(hi, Math.max(lo, n));
  const getPath = (o, p) => p.split('.').reduce((a, k) => (a == null ? a : a[k]), o);
  const setPath = (o, p, v) => { const ks = p.split('.'); const last = ks.pop(); ks.reduce((a, k) => a[k], o)[last] = v; };
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === false || v == null) continue;
      if (k === 'class') el.className = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const NS = 'http://www.w3.org/2000/svg';
  function icon(name, cls = 'ic') {
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('class', cls);
    const use = document.createElementNS(NS, 'use');
    use.setAttribute('href', '#i-' + name);
    svg.appendChild(use);
    return svg;
  }
  async function sha256(text) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  const save = () => chrome.storage.local.set({ settings: S });
  const charClass = (ch) => (/[A-Za-z]/.test(ch) ? 'l' : /[0-9]/.test(ch) ? 'n' : 's');
  const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
  function ago(t) {
    const s = Math.round((Date.now() - t) / 1000);
    if (s < 45) return 'Just now';
    const m = Math.round(s / 60);
    if (m < 60) return rtf.format(-m, 'minute');
    const hr = Math.round(m / 60);
    if (hr < 24) return rtf.format(-hr, 'hour');
    return rtf.format(-Math.round(hr / 24), 'day');
  }

  let toastTimer;
  function toast(msg, type) {
    const t = $('#toast');
    $('#toastText').textContent = msg;
    $('#toastIcon').setAttribute('href', type === 'err' ? '#i-alert' : '#i-check');
    t.classList.toggle('err', type === 'err');
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 1900);
  }

  // ---------- look & feel ----------
  function applyLook() {
    const r = document.documentElement;
    if (S.theme === 'light' || S.theme === 'dark') r.dataset.theme = S.theme; else delete r.dataset.theme;
    r.dataset.accent = S.accent;
    try { localStorage.setItem('pf-look', JSON.stringify({ theme: S.theme, accent: S.accent })); } catch (e) { /* ignore */ }
  }
  function applyMask() {
    const out = $('#output');
    out.classList.toggle('masked', !!S.mask);
    out.classList.remove('reveal');
    $('#btnMask').setAttribute('aria-pressed', String(!!S.mask));
    $('#btnMask').setAttribute('aria-label', S.mask ? 'Show password' : 'Hide password');
    $('#maskUse').setAttribute('href', S.mask ? '#i-eye-off' : '#i-eye');
    $('#histList').classList.toggle('masked', !!S.mask);
  }
  const applyColorize = () => $('#output').classList.toggle('colorize', !!S.colorize);

  // ---------- tabs, sheets ----------
  function showTab(name) {
    activeTab = name;
    $$('.view').forEach((v) => { v.hidden = v.dataset.view !== name; });
    $$('.rail [data-tab]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
    if (name === 'history') renderHistory();
    if (name === 'settings') renderPresetList();
  }
  const showMode = () => $$('.panel').forEach((p) => { p.hidden = p.dataset.panel !== S.mode; });

  let openSheetEl = null, sheetToken = 0;
  function openSheet(el) {
    closeSheet(true);
    const bd = $('#sheetBackdrop');
    bd.hidden = false; el.hidden = false;
    void el.offsetHeight; // commit the starting position so the slide-up animates
    el.classList.add('show'); bd.classList.add('show');
    openSheetEl = el; sheetToken++;
    const first = el.id === 'sheetAdv' ? $('[data-close]', el) : $('input[type=text], button.btn', el);
    if (first) setTimeout(() => first.focus({ preventScroll: true }), 120);
  }
  function closeSheet(instant) {
    const el = openSheetEl; if (!el) return;
    openSheetEl = null;
    const bd = $('#sheetBackdrop'), token = ++sheetToken;
    el.classList.remove('show'); bd.classList.remove('show');
    const done = () => { if (token !== sheetToken) return; el.hidden = true; bd.hidden = true; };
    if (instant || reduceMotion) { el.hidden = true; bd.hidden = true; } else setTimeout(done, 400);
  }

  // ---------- generate + render ----------
  function scramble(spans, chars) {
    const token = ++animToken;
    if (reduceMotion || chars.length > 72) return;
    const pools = { l: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ', n: '0123456789', s: '!@#$%^&*-_=+?~' };
    const dur = Math.min(460, 170 + chars.length * 11), t0 = performance.now();
    let last = 0;
    const frame = (now) => {
      if (token !== animToken) return;
      const p = clamp((now - t0) / dur, 0, 1); // rAF timestamps can precede t0
      const revealed = Math.floor(p * chars.length);
      if (p >= 1) { spans.forEach((s, i) => { s.textContent = chars[i]; }); return; }
      if (now - last > 34) {
        last = now;
        for (let i = revealed; i < chars.length; i++) {
          const ch = chars[i];
          if (ch === ' ') continue;
          const pool = pools[charClass(ch)];
          spans[i].textContent = pool[Math.floor(Math.random() * pool.length)];
        }
        for (let i = 0; i < revealed; i++) spans[i].textContent = chars[i];
      }
      requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  }

  function renderOutput(list, animate) {
    const out = $('#output');
    out.textContent = '';
    const single = list.length === 1;
    const len = Array.from(list[0]).length;
    out.classList.toggle('multi', !single);
    out.classList.toggle('long', single && len > 20 && len <= 64);
    out.classList.toggle('xlong', single && len > 64);
    out.classList.toggle('phrase', single && S.mode === 'pass');
    const spans = [], chars = [];
    for (const pw of list) {
      const row = h('div', { class: 'pw', title: single ? null : 'Click to copy' });
      for (const ch of Array.from(pw)) {
        const s = h('span', { class: charClass(ch) }, ch);
        row.append(s);
        if (single) { spans.push(s); chars.push(ch); }
      }
      if (!single) row.addEventListener('click', () => copyText(pw).then((ok) => ok && toast('Copied')));
      out.append(row);
    }
    out.classList.remove('reveal');
    if (animate && single) scramble(spans, chars); else animToken++;
  }

  function renderHero(bits, len, count) {
    const st = G.strength(bits);
    $('#hero').dataset.level = st.level;
    $('#strengthText').textContent = st.label;
    $('#meterBar').style.width = clamp((bits / 128) * 100, 4, 100) + '%';
    $('#lenLabel').textContent = count > 1 ? count + ' passwords' : S.mode === 'pass' ? S.pass.words + ' words · ' + len + ' characters' : len + ' characters';
    $('#bitsText').textContent = Math.round(bits) + ' bits of entropy';
    const t = G.crackTime(bits);
    const crack = $('#crackText');
    crack.textContent = t === 'instantly' ? 'Cracked instantly' : t === 'practically forever' ? 'Practically uncrackable' : '~' + t + ' to crack';
    crack.title = 'Average time for an attacker guessing 10 billion passwords per second';
  }

  function generate(opts) {
    const animate = !opts || opts.animate !== false;
    try {
      const n = clamp(Math.floor(Number(S.bulk) || 1), 1, 20);
      const list = [];
      let bits = Infinity;
      for (let i = 0; i < n; i++) {
        const r = G.generate(S.mode, S[S.mode]);
        list.push(r.password);
        bits = Math.min(bits, r.entropy);
      }
      current = list; currentBits = bits;
      renderOutput(list, animate);
      renderHero(bits, Array.from(list[0]).length, n);
      $('#bulkActions').hidden = n < 2;
      $('#copyLabel').textContent = n > 1 ? 'Copy all' : 'Copy';
      setEnabled(true);
    } catch (e) {
      current = []; animToken++;
      const out = $('#output');
      out.classList.remove('multi', 'long', 'xlong', 'reveal');
      out.textContent = '';
      out.append(h('div', { class: 'err' }, e.message));
      $('#meterBar').style.width = '0';
      $('#bitsText').textContent = ''; $('#crackText').textContent = '';
      $('#strengthText').textContent = '—'; $('#lenLabel').textContent = 'Check your settings';
      $('#hero').dataset.level = 0;
      setEnabled(false);
    }
    updatePresetChips();
  }
  function setEnabled(ok) {
    $('#btnCopy').disabled = !ok;
    $('#btnSpell').disabled = !ok;
    $('#btnFill').disabled = !ok || !canFill;
  }

  // ---------- presets ----------
  const allPresets = () => G.PRESETS.concat(S.presets || []);
  function matchingPreset() {
    for (const p of allPresets()) {
      if (p.mode !== S.mode) continue;
      const want = Object.assign({}, G.DEFAULTS[p.mode], p.opts);
      if (Object.keys(want).every((k) => S[p.mode][k] === want[k])) return p.id;
    }
    return null;
  }
  const SHOWN_PRESETS = ['strong', 'max', 'bank', 'nosym']; // the four built-ins shown as chips
  function buildPresets() {
    const wrap = $('#presets');
    wrap.textContent = '';
    const list = G.PRESETS.filter((p) => SHOWN_PRESETS.includes(p.id)).concat(S.presets || []);
    for (const p of list) {
      wrap.append(h('button', { class: 'chip', type: 'button', 'data-id': p.id, 'aria-pressed': 'false', title: p.name, onclick: () => choosePreset(p) }, p.name));
    }
    updatePresetChips();
  }
  function updatePresetChips() {
    S.activePreset = matchingPreset();
    $$('#presets .chip[data-id]').forEach((c) => c.setAttribute('aria-pressed', String(c.dataset.id === S.activePreset)));
  }
  function choosePreset(p) {
    G.applyPreset(S, p);
    save(); showMode(); syncAll(); generate();
  }
  function summarize() {
    const o = S[S.mode];
    return MODE_LABEL[S.mode] + ' · ' + (S.mode === 'pass' ? o.words + ' words' : S.mode === 'pin' ? o.length + ' digits' : o.length + ' characters');
  }
  function openPresetSheet() {
    $('#presetSummary').textContent = 'Saves your current settings: ' + summarize() + '.';
    $('#presetName').value = '';
    openSheet($('#sheetPreset'));
  }
  function savePreset() {
    const name = $('#presetName').value.trim();
    if (!name) { $('#presetName').focus(); return; }
    if ((S.presets || []).length >= 12) { toast('You can keep up to 12 presets', 'err'); return; }
    const preset = { id: 'u' + Date.now().toString(36), name, mode: S.mode, opts: JSON.parse(JSON.stringify(S[S.mode])) };
    S.presets.push(preset);
    save(); buildPresets(); closeSheet();
    toast('Saved “' + name + '”');
  }
  function renderPresetList() {
    const box = $('#presetList');
    box.textContent = '';
    if (!S.presets.length) {
      box.append(h('div', { class: 'row' }, h('span', { class: 'lbl' }, 'No custom presets', h('small', null, 'Use “Save settings as preset” on the Generate tab to keep your favorite settings.'))));
      return;
    }
    for (const p of S.presets) {
      box.append(h('div', { class: 'row' },
        h('span', { class: 'lbl preset-name' }, p.name, h('small', null, MODE_LABEL[p.mode])),
        h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Delete ' + p.name, onclick: () => {
          S.presets = S.presets.filter((x) => x.id !== p.id);
          save(); buildPresets(); renderPresetList();
        } }, icon('trash'))));
    }
  }

  // ---------- copy / fill / export ----------
  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); } catch (e) { toast('Couldn’t copy', 'err'); return false; }
    if (S.clipClear > 0) {
      try {
        if (await chrome.permissions.contains({ permissions: ['clipboardRead'] })) {
          chrome.runtime.sendMessage({ type: 'scheduleClear', hash: await sha256(text), seconds: S.clipClear });
        }
      } catch (e) { /* ignore */ }
    }
    return true;
  }
  let copyTimer;
  function morphCopied() {
    const b = $('#btnCopy');
    b.classList.add('done');
    $('#copyUse').setAttribute('href', '#i-check');
    $('#copyLabel').textContent = 'Copied';
    clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      b.classList.remove('done');
      $('#copyUse').setAttribute('href', '#i-copy');
      $('#copyLabel').textContent = current.length > 1 ? 'Copy all' : 'Copy';
    }, 1500);
  }
  async function remember(pw) {
    if (!S.history) return;
    const entry = { id: crypto.randomUUID(), pw, t: Date.now(), site, mode: S.mode, bits: currentBits };
    H = [entry].concat(H.filter((x) => x.pw !== pw)).slice(0, 50);
    try { await chrome.storage.session.set({ history: H }); } catch (e) { /* ignore */ }
    if (activeTab === 'history') renderHistory();
  }
  async function fillPage(text) {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const res = await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, func: G.fillFocusedField, args: [text] });
      if (res.some((r) => r.result === true)) { toast('Filled'); return true; }
      toast('Click into a text field on the page first', 'err');
    } catch (e) {
      toast('Can’t fill on this page', 'err');
    }
    return false;
  }
  function download(name, text, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = h('a', { href: url, download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
    toast('Saved. Delete the file when you’re done.');
  }
  const stamp = () => new Date().toISOString().slice(0, 10);

  // ---------- spell sheet ----------
  function openSpell() {
    if (!current.length) return;
    const parts = G.spell(current[0]);
    const grid = $('#spellGrid');
    grid.textContent = '';
    parts.forEach((p, i) => grid.append(h('div', { class: 'cell ' + p.cls, style: 'animation-delay:' + Math.min(i * 14, 420) + 'ms' }, h('b', null, p.ch === ' ' ? '␣' : p.ch), h('span', null, p.word))));
    $('#btnCopySpell').onclick = async () => {
      const words = parts.map((p) => (p.cls === 'upper' ? 'capital ' : '') + p.word.toLowerCase()).join(', ');
      if (await copyText(words)) toast('Copied spelling');
    };
    openSheet($('#sheetSpell'));
  }

  // ---------- bindings ----------
  function setPct(el) {
    const min = Number(el.min), max = Number(el.max);
    el.style.setProperty('--pct', clamp((Number(el.value) - min) / (max - min), 0, 1) * 100 + '%');
  }
  function syncChoice(el) {
    const v = String(getPath(S, el.dataset.k));
    let idx = -1;
    const btns = $$('[data-v]', el);
    btns.forEach((b, i) => {
      const on = b.dataset.v === v;
      if (on) idx = i;
      b.setAttribute(b.getAttribute('role') === 'tab' ? 'aria-selected' : 'aria-checked', String(on));
    });
    btns.forEach((b, i) => { b.tabIndex = i === Math.max(idx, 0) ? 0 : -1; });
    el.style.setProperty('--i', Math.max(idx, 0));
    if (el.classList.contains('seg')) el.toggleAttribute('data-none', idx < 0);
  }
  function syncAll() {
    $$('[data-k]').forEach((el) => {
      if (el.hasAttribute('data-choice')) { syncChoice(el); return; }
      const v = getPath(S, el.dataset.k);
      if (el.type === 'checkbox') el.checked = !!v;
      else if (el !== document.activeElement || el.type === 'range') el.value = v;
      if (el.type === 'range') setPct(el);
    });
    $$('[data-step]').forEach((st) => {
      const v = getPath(S, st.dataset.step), min = Number(st.dataset.min), max = Number(st.dataset.max);
      $('.sv', st).textContent = v;
      $$('button', st).forEach((b) => { b.disabled = (Number(b.dataset.d) < 0 && v <= min) || (Number(b.dataset.d) > 0 && v >= max); });
    });
    const note = $('#phraseNote');
    if (note) {
      const n = G.wordList(S.pass.wordlist === 'compact' ? 'compact' : 'long').length;
      note.textContent = 'Each word adds ' + Math.log2(n).toFixed(1) + ' bits. Pick 5 or more words for a strong passphrase.';
    }
    applyMask(); applyColorize();
  }
  function commit(path, value) {
    setPath(S, path, value);
    save();
    syncAll();
    if (path === 'mode') { showMode(); generate(); }
    else if (path === 'theme' || path === 'accent') applyLook();
    else if (path === 'history' || path === 'clipClear' || path === 'autoCopy' || path === 'mask' || path === 'colorize') { /* UI already synced */ }
    else generate();
  }

  function bind() {
    $$('[data-k]').forEach((el) => {
      if (el.hasAttribute('data-choice')) {
        el.addEventListener('click', (e) => {
          const b = e.target.closest('[data-v]');
          if (b && el.contains(b)) commit(el.dataset.k, b.dataset.v);
        });
        el.addEventListener('keydown', (e) => {
          if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
          const btns = $$('[data-v]', el);
          const i = btns.findIndex((b) => b.dataset.v === String(getPath(S, el.dataset.k)));
          const next = btns[clamp(i + (e.key === 'ArrowRight' ? 1 : -1), 0, btns.length - 1)];
          commit(el.dataset.k, next.dataset.v); next.focus(); e.preventDefault();
        });
        return;
      }
      const path = el.dataset.k;
      el.addEventListener('input', () => {
        let v;
        if (el.type === 'checkbox') v = el.checked;
        else if (el.type === 'range' || el.type === 'number' || el.dataset.num) {
          if (el.value === '') return;
          v = Number(el.value);
          if (!Number.isFinite(v)) return;
          if (el.min !== '' && el.max !== '') v = clamp(Math.round(v), Number(el.min), Number(el.max));
          if (el.type === 'range') setPct(el);
        } else v = el.value;

        if (path === 'clipClear' && v > 0) {
          // clipboardRead is optional; it is only requested when this feature is switched on.
          chrome.permissions.request({ permissions: ['clipboardRead'] }).then((ok) => {
            if (!ok) { v = 0; toast('Permission needed to clear the clipboard', 'err'); }
            commit(path, v);
          });
          return;
        }
        commit(path, v);
      });
      el.addEventListener('change', () => syncAll());
    });

    $$('[data-step]').forEach((st) => st.addEventListener('click', (e) => {
      const b = e.target.closest('button[data-d]');
      if (!b) return;
      const v = clamp(getPath(S, st.dataset.step) + Number(b.dataset.d), Number(st.dataset.min), Number(st.dataset.max));
      commit(st.dataset.step, v);
    }));

    $$('.rail [data-tab]').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.tab)));
    $('#btnAdv').addEventListener('click', () => openSheet($('#sheetAdv')));
    $('#btnSaveAs').addEventListener('click', openPresetSheet);
    $('#btnMask').addEventListener('click', () => commit('mask', !S.mask));
    $('#output').addEventListener('click', () => { if (S.mask && !$('#output').classList.contains('multi')) $('#output').classList.toggle('reveal'); });
    $('#output').addEventListener('keydown', (e) => { if (S.mask && (e.key === 'Enter' || e.key === ' ')) { $('#output').classList.toggle('reveal'); e.preventDefault(); } });

    $('#btnCopy').addEventListener('click', async () => {
      if (!current.length) return;
      if (await copyText(current.join('\n'))) { morphCopied(); if (current.length === 1) remember(current[0]); }
    });
    $('#btnRegen').addEventListener('click', async () => {
      const b = $('#btnRegen');
      b.classList.remove('spin'); void b.offsetWidth; b.classList.add('spin');
      generate();
      if (S.autoCopy && current.length && await copyText(current.join('\n'))) { morphCopied(); if (current.length === 1) remember(current[0]); }
    });
    $('#btnFill').addEventListener('click', async () => { if (current.length && await fillPage(current[0]) && current.length === 1) remember(current[0]); });
    $('#btnSpell').addEventListener('click', openSpell);
    $('#btnTxt').addEventListener('click', () => current.length && download('hashbrowns-' + stamp() + '.txt', current.join('\n') + '\n', 'text/plain'));
    $('#btnCsv').addEventListener('click', () => current.length && download('hashbrowns-' + stamp() + '.csv', 'password\n' + current.map((p) => '"' + p.replace(/"/g, '""') + '"').join('\n') + '\n', 'text/csv'));

    $('#sheetBackdrop').addEventListener('click', () => closeSheet());
    $$('[data-close]').forEach((b) => b.addEventListener('click', () => closeSheet()));
    $('#btnSavePreset').addEventListener('click', savePreset);
    $('#presetName').addEventListener('keydown', (e) => { if (e.key === 'Enter') savePreset(); });

    // Check tab
    let chkTimer;
    $('#chkInput').addEventListener('input', () => { clearTimeout(chkTimer); chkTimer = setTimeout(runCheck, 60); });
    $('#chkEye').addEventListener('click', () => {
      const inp = $('#chkInput'), show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      $('#chkEye').setAttribute('aria-pressed', String(show));
      $('#chkEye').setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      $('#chkEyeUse').setAttribute('href', show ? '#i-eye-off' : '#i-eye');
    });
    $('#chkUseGen').addEventListener('click', () => { $('#chkInput').value = current[0] || ''; runCheck(); });
    $('#btnBreach').addEventListener('click', runBreach);

    // History tab
    $('#histSearch').addEventListener('input', (e) => { histQuery = e.target.value.trim().toLowerCase(); renderHistory(); });
    $('#btnHistClear').addEventListener('click', async () => {
      H = [];
      try { await chrome.storage.session.remove('history'); } catch (e) { /* ignore */ }
      renderHistory(); toast('History cleared');
    });

    // Settings tab
    let resetTimer;
    $('#btnReset').addEventListener('click', () => {
      const b = $('#btnReset'), lbl = $('.lbl', b);
      if (!b.dataset.armed) {
        b.dataset.armed = '1'; lbl.textContent = 'Tap again to confirm';
        resetTimer = setTimeout(() => { delete b.dataset.armed; lbl.textContent = 'Reset all settings'; }, 3000);
        return;
      }
      clearTimeout(resetTimer); delete b.dataset.armed; lbl.textContent = 'Reset all settings';
      S = G.mergeSettings(null);
      save(); applyLook(); buildPresets(); renderPresetList(); showMode(); syncAll(); generate();
      toast('Settings reset');
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && openSheetEl) { closeSheet(); return; }
      if (openSheetEl || e.metaKey || e.ctrlKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
      if (activeTab !== 'generate') return;
      const k = e.key.toLowerCase();
      if (k === 'r') $('#btnRegen').click();
      else if (k === 'c' && !String(getSelection())) $('#btnCopy').click();
      else if (k >= '1' && k <= '4') commit('mode', MODES[Number(k) - 1]);
    });
  }

  // ---------- Check tab ----------
  let breachToken = 0;
  function resetBreach() {
    breachToken++;
    $('#breachResult').hidden = true;
    const b = $('#btnBreach'); b.disabled = false; b.classList.remove('busy');
    $('span', b).textContent = 'Check if it has been exposed';
  }
  function runCheck() {
    const pw = $('#chkInput').value;
    resetBreach();
    $('#chkEmpty').hidden = !!pw;
    $('#chkResultL').hidden = !pw;
    $('#chkResultR').hidden = !pw;
    if (!pw) return;
    const r = A.analyze(pw);
    $('#chkHero').dataset.level = r.strength.level;
    $('#chkStrength').textContent = r.strength.label;
    $('#chkLen').textContent = r.length + (r.length === 1 ? ' character' : ' characters');
    $('#chkBits').textContent = Math.round(r.bits);
    $('#chkBar').style.width = clamp((r.bits / 128) * 100, 3, 100) + '%';

    const scen = $('#chkScen'); scen.textContent = '';
    scen.classList.add('scen');
    for (const s of r.scenarios) {
      const cls = s.sec < 3600 ? 'bad' : s.sec < 86400 * 365 ? 'warn' : s.sec < 86400 * 365 * 1000 ? 'fair' : 'good';
      scen.append(h('div', { class: 'row' }, h('span', { class: 'lbl' }, s.label, h('small', null, s.caption)), h('span', { class: 't ' + cls }, s.time)));
    }
    const list = $('#chkList'); list.textContent = '';
    for (const c of r.checks) {
      list.append(h('div', { class: 'row item' }, h('span', { class: 'ck ' + (c.ok ? 'ok' : 'bad') }, icon(c.ok ? 'check' : 'x')), h('span', { class: 'lbl' }, c.label)));
    }
    const notes = $('#chkNotes');
    notes.hidden = !r.notes.length;
    notes.textContent = r.notes.join(' ');
    notes.classList.toggle('warn', r.isCommon);
  }
  async function runBreach() {
    const pw = $('#chkInput').value;
    if (!pw) return;
    const token = ++breachToken, b = $('#btnBreach'), res = $('#breachResult');
    b.disabled = true; b.classList.add('busy');
    $('span', b).textContent = 'Checking…';
    res.hidden = true;
    let node;
    try {
      const n = await A.breachCount(pw);
      if (token !== breachToken) return;
      node = n > 0
        ? h('div', { class: 'breach bad' }, icon('alert'), h('span', null, 'Found ' + n.toLocaleString('en-US') + (n === 1 ? ' time' : ' times') + ' in known data breaches. Don’t use it anywhere.'))
        : h('div', { class: 'breach good' }, icon('check'), h('span', null, 'Not found in known data breaches. That doesn’t prove it’s safe, so keep it unique to each site.'));
    } catch (e) {
      if (token !== breachToken) return;
      node = h('div', { class: 'breach info' }, icon('alert'), h('span', null, 'Couldn’t reach the service. Try again.'));
    }
    res.textContent = ''; res.append(node); res.hidden = false;
    b.disabled = false; b.classList.remove('busy');
    $('span', b).textContent = 'Check again';
  }

  // ---------- History tab ----------
  async function loadHistory() {
    try { const r = await chrome.storage.session.get('history'); H = r.history || []; } catch (e) { H = []; }
    renderHistory();
  }
  function renderHistory() {
    const list = $('#histList');
    const items = histQuery ? H.filter((x) => (x.pw + ' ' + x.site + ' ' + MODE_LABEL[x.mode]).toLowerCase().includes(histQuery)) : H;
    list.textContent = '';
    list.hidden = !items.length;
    $('#histEmpty').hidden = !!items.length;
    $('#btnHistClear').hidden = !H.length;
    $('#histSearch').parentElement.hidden = !H.length;
    $('#histEmptyTitle').textContent = H.length ? 'No results' : 'Nothing here yet';
    $('#histEmptyText').textContent = H.length ? 'Try a different search.' : 'Passwords you copy or fill show up here, labeled with the site you used them on.';
    for (const e of items) {
      const meta = [e.site || null, ago(e.t), MODE_LABEL[e.mode]].filter(Boolean).join(' · ');
      const row = h('div', { class: 'row hist', tabindex: '0', role: 'button', 'aria-label': 'Copy password from ' + (e.site || 'history') },
        h('div', { class: 'hmain' }, h('div', { class: 'hpw' }, e.pw), h('div', { class: 'hmeta' }, meta)),
        h('div', { class: 'acts' },
          h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Fill into the page', title: 'Fill', disabled: !canFill, onclick: (ev) => { ev.stopPropagation(); fillPage(e.pw); } }, icon('fill')),
          h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Delete', title: 'Delete', onclick: async (ev) => {
            ev.stopPropagation();
            H = H.filter((x) => x.id !== e.id);
            try { await chrome.storage.session.set({ history: H }); } catch (err) { /* ignore */ }
            renderHistory();
          } }, icon('trash'))));
      const doCopy = async () => { if (await copyText(e.pw)) toast('Copied'); };
      row.addEventListener('click', doCopy);
      row.addEventListener('keydown', (ev) => { if (ev.target === row && (ev.key === 'Enter' || ev.key === ' ')) { ev.preventDefault(); doCopy(); } });
      list.append(row);
    }
  }

  // ---------- init ----------
  async function detectSite() {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const u = new URL(tab.url);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        site = u.hostname.replace(/^www\./, '');
        $('#siteName').textContent = site;
        $('#siteChip').hidden = false; $('#brand').hidden = true;
        return;
      }
    } catch (e) { /* no tab url */ }
    canFill = false;
    $('#btnFill').title = 'Filling isn’t available on this page';
    setEnabled(current.length > 0);
  }

  (async function init() {
    try { const r = await chrome.storage.local.get('settings'); S = G.mergeSettings(r.settings); } catch (e) { /* defaults */ }
    applyLook();
    $('#wlLong').textContent = G.wordList('long').length.toLocaleString('en-US');
    $('#wlCompact').textContent = G.wordList('compact').length.toLocaleString('en-US');
    buildPresets();
    bind();
    showMode();
    syncAll();
    generate({ animate: false });
    loadHistory();
    detectSite();
    if (S.autoCopy && current.length && await copyText(current.join('\n'))) { morphCopied(); if (current.length === 1) remember(current[0]); }
  })();
})();
