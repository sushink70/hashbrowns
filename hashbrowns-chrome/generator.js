/* Hashbrowns – password generation engine.
 * Shared by the popup (<script>) and the background worker (importScripts / background.scripts).
 * All randomness comes from crypto.getRandomValues with rejection sampling (no modulo bias).
 * Requires wordlists.js (HashbrownsWords) to be loaded first. */
(function (root) {
  'use strict';

  const SETS = {
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{};:,.<>?/~'
  };
  const SIMILAR = 'il1Lo0O|';
  const AMBIGUOUS = '{}[]()/\\\'"`~,;:.<>';
  const RANDOM_SEPARATORS = '-._~+=:#'; // used when the separator is set to "random"
  const RANDOM_SEP_KEY = '__random';

  const DEFAULTS = {
    mode: 'random',
    random: {
      length: 20, upper: true, lower: true, numbers: true, symbols: true,
      customSymbols: '', customExclude: '',
      excludeSimilar: false, excludeAmbiguous: false,
      noDuplicates: false, startWithLetter: false,
      minNumbers: 1, minSymbols: 1
    },
    easy: { length: 14, upper: true, lower: true, numbers: false, symbols: false },
    pass: { words: 5, separator: '-', capitalize: true, number: false, wordlist: 'long' },
    pin: { length: 6 },
    bulk: 1,
    clipClear: 0,
    history: true,
    theme: 'auto',
    accent: 'blue',
    mask: false,
    colorize: true,
    autoCopy: false,
    activePreset: 'strong',
    presets: []
  };

  // Built-in presets. `opts` is merged over DEFAULTS[mode].
  const PRESETS = [
    { id: 'strong', name: 'Strong', mode: 'random', opts: { length: 20 } },
    { id: 'max', name: 'Maximum', mode: 'random', opts: { length: 64, minNumbers: 4, minSymbols: 4 } },
    { id: 'bank', name: 'Banking', mode: 'random', opts: { length: 24, excludeSimilar: true, excludeAmbiguous: true, minNumbers: 3, minSymbols: 3 } },
    { id: 'nosym', name: 'No symbols', mode: 'random', opts: { length: 18, symbols: false } },
    { id: 'phrase', name: 'Memorable', mode: 'pass', opts: { words: 5, separator: '-', capitalize: true } },
    { id: 'wifi', name: 'Wi-Fi', mode: 'easy', opts: { length: 16, numbers: true } },
    { id: 'pin', name: 'PIN', mode: 'pin', opts: { length: 6 } }
  ];

  // ---------- word lists ----------
  const listCache = {};
  function wordList(kind) {
    if (listCache[kind]) return listCache[kind];
    const base = root.HashbrownsWords && root.HashbrownsWords.long;
    if (!base || !base.length) throw new Error('Word list failed to load.');
    // "compact" = the short words (5 letters or fewer) of the EFF list: easier to type, fewer bits per word.
    listCache[kind] = kind === 'compact' ? base.filter((w) => w.length <= 5) : base;
    return listCache[kind];
  }

  // ---------- secure randomness ----------
  function randInt(max) {
    if (!(max > 0) || max > 0x100000000) throw new RangeError('randInt: bad range');
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    let x;
    do { crypto.getRandomValues(buf); x = buf[0]; } while (x >= limit);
    return x % max;
  }
  function shuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = randInt(i + 1);
      const t = arr[i]; arr[i] = arr[j]; arr[j] = t;
    }
    return arr;
  }
  const clamp = (n, lo, hi) => Math.min(hi, Math.max(lo, n));
  const log2 = Math.log2;
  function logChoose(n, k) {
    let s = 0;
    for (let i = 1; i <= k; i++) s += log2((n - k + i) / i);
    return s;
  }
  const toInt = (v, d) => (Number.isFinite(Number(v)) ? Math.floor(Number(v)) : d);

  // ---------- random mode ----------
  function buildPools(o) {
    const ex = new Set(Array.from(o.customExclude || ''));
    if (o.excludeSimilar) for (const c of SIMILAR) ex.add(c);
    if (o.excludeAmbiguous) for (const c of AMBIGUOUS) ex.add(c);
    const f = (s) => Array.from(new Set(Array.from(s))).filter((c) => !ex.has(c));
    const pools = [];
    const add = (name, chars) => { if (chars.length) pools.push({ name, chars }); };
    if (o.upper) add('upper', f(SETS.upper));
    if (o.lower) add('lower', f(SETS.lower));
    if (o.numbers) add('numbers', f(SETS.numbers));
    if (o.symbols) {
      const custom = (o.customSymbols || '').replace(/\s/g, '');
      add('symbols', f(custom || SETS.symbols));
    }
    return pools;
  }

  function generateRandom(o) {
    const length = clamp(toInt(o.length, 16), 1, 512);
    const pools = buildPools(o);
    if (!pools.length) throw new Error('Turn on at least one character type, or relax the exclusions.');

    const all = Array.from(new Set(pools.flatMap((p) => p.chars)));
    const noDup = !!o.noDuplicates;
    if (noDup && length > all.length) {
      throw new Error('Only ' + all.length + ' unique characters are available. Lower the length or turn off "No duplicates".');
    }

    const avail = new Map(pools.map((p) => [p, p.chars.slice()]));
    const allAvail = all.slice();
    const removeEverywhere = (ch) => {
      for (const arr of avail.values()) { const j = arr.indexOf(ch); if (j > -1) arr.splice(j, 1); }
      const j = allAvail.indexOf(ch); if (j > -1) allAvail.splice(j, 1);
    };
    const pickFrom = (arr) => {
      if (!arr.length) throw new Error('Not enough unique characters for these settings.');
      const ch = arr[randInt(arr.length)];
      if (noDup) removeEverywhere(ch);
      return ch;
    };

    // Required characters: at least one of each enabled type, plus minimums.
    const req = [];
    for (const p of pools) {
      let n = 1;
      if (p.name === 'numbers') n = Math.max(1, toInt(o.minNumbers, 1));
      if (p.name === 'symbols') n = Math.max(1, toInt(o.minSymbols, 1));
      for (let i = 0; i < n; i++) req.push(p);
    }

    const out = [];
    let entropy = 0;
    let remaining = length;

    // Optional: first character must be a letter.
    const letterPools = pools.filter((p) => p.name === 'upper' || p.name === 'lower');
    if (o.startWithLetter && letterPools.length) {
      const letters = letterPools.flatMap((p) => avail.get(p));
      const first = pickFrom(letters);
      entropy += log2(letters.length);
      out.push(first);
      remaining--;
      const owner = letterPools.find((p) => p.chars.includes(first));
      const idx = req.indexOf(owner);
      if (idx > -1) req.splice(idx, 1);
    }

    shuffle(req);
    if (req.length > remaining) req.length = remaining;

    const rest = [];
    for (const p of req) {
      const src = avail.get(p).length ? avail.get(p) : allAvail;
      rest.push(pickFrom(src));
    }
    while (rest.length < remaining) rest.push(pickFrom(allAvail));
    shuffle(rest);

    // Entropy estimate (an upper bound; ignores the tiny cost of the "at least one of each" rule).
    if (noDup) {
      for (let i = 0; i < remaining; i++) entropy += log2(Math.max(1, all.length - i - out.length));
    } else {
      entropy += remaining * log2(all.length);
    }
    return { password: out.concat(rest).join(''), entropy };
  }

  // ---------- easy to say ----------
  function generateEasy(o) {
    const CONS = 'bcdfghjklmnprstvwz';
    const VOW = 'aeiou';
    const length = clamp(toInt(o.length, 12), 4, 128);
    const useUpper = !!o.upper, useLower = o.lower !== false;
    const chars = [];
    let entropy = 0;
    for (let i = 0; i < length; i++) {
      const isCons = i % 2 === 0;
      const set = isCons ? CONS : VOW;
      let ch = set[randInt(set.length)];
      entropy += log2(set.length);
      if (useUpper && !useLower) ch = ch.toUpperCase();
      else if (useUpper && useLower && isCons) { if (randInt(2)) ch = ch.toUpperCase(); entropy += 1; }
      chars.push(ch);
    }
    const idx = shuffle(Array.from({ length }, (_, i) => i));
    let cursor = 0;
    const sub = (set) => {
      const k = Math.min(Math.max(1, Math.round(length / 8)), length - cursor - 1);
      if (k < 1) return;
      for (let i = 0; i < k; i++) chars[idx[cursor++]] = set[randInt(set.length)];
      entropy = entropy * (length - k) / length + k * log2(set.length) + logChoose(length, k);
    };
    if (o.numbers) sub(SETS.numbers);
    if (o.symbols) sub(SETS.symbols);
    return { password: chars.join(''), entropy };
  }

  // ---------- passphrase ----------
  function generatePassphrase(o) {
    const list = wordList(o.wordlist === 'compact' ? 'compact' : 'long');
    const count = clamp(toInt(o.words, 5), 2, 20);
    let words = [];
    for (let i = 0; i < count; i++) words.push(list[randInt(list.length)]);
    let entropy = count * log2(list.length);
    if (o.capitalize) words = words.map((w) => w[0].toUpperCase() + w.slice(1));
    if (o.number) {
      const i = randInt(count);
      words[i] += String(randInt(10));
      entropy += log2(count) + log2(10);
    }
    let password;
    if (o.separator === RANDOM_SEP_KEY) {
      password = words[0];
      for (let i = 1; i < count; i++) password += RANDOM_SEPARATORS[randInt(RANDOM_SEPARATORS.length)] + words[i];
      entropy += (count - 1) * log2(RANDOM_SEPARATORS.length);
    } else {
      const sep = typeof o.separator === 'string' ? o.separator.slice(0, 3) : '-';
      password = words.join(sep);
    }
    return { password, entropy };
  }

  // ---------- PIN ----------
  function generatePin(o) {
    const length = clamp(toInt(o.length, 6), 3, 32);
    let s = '';
    for (let i = 0; i < length; i++) s += String(randInt(10));
    return { password: s, entropy: length * log2(10) };
  }

  function generate(mode, opts) {
    switch (mode) {
      case 'easy': return generateEasy(opts);
      case 'pass': return generatePassphrase(opts);
      case 'pin': return generatePin(opts);
      default: return generateRandom(opts);
    }
  }

  // ---------- strength ----------
  function strength(bits) {
    if (bits < 28) return { label: 'Very weak', level: 0 };
    if (bits < 40) return { label: 'Weak', level: 1 };
    if (bits < 64) return { label: 'Fair', level: 2 };
    if (bits < 100) return { label: 'Strong', level: 3 };
    return { label: 'Excellent', level: 4 };
  }
  function formatDuration(sec) {
    if (!isFinite(sec)) return 'practically forever';
    const n = (v) => (v >= 100 ? Math.round(v) : Math.round(v * 10) / 10).toLocaleString('en-US');
    if (sec < 1) return 'instantly';
    if (sec < 60) return n(sec) + ' seconds';
    if (sec < 3600) return n(sec / 60) + ' minutes';
    if (sec < 86400) return n(sec / 3600) + ' hours';
    if (sec < 86400 * 365) return n(sec / 86400) + ' days';
    const y = sec / (86400 * 365);
    if (y < 1e3) return n(y) + ' years';
    if (y < 1e6) return n(y / 1e3) + ' thousand years';
    if (y < 1e9) return n(y / 1e6) + ' million years';
    if (y < 1e12) return n(y / 1e9) + ' billion years';
    if (y < 1e15) return n(y / 1e12) + ' trillion years';
    return 'practically forever';
  }
  // Average time to brute-force (half the search space) at `rate` guesses per second.
  function crackTime(bits, rate) {
    return formatDuration(Math.pow(2, bits - 1) / (rate || 1e10));
  }

  // ---------- spelling (phonetic alphabet) ----------
  const NATO = { a: 'Alfa', b: 'Bravo', c: 'Charlie', d: 'Delta', e: 'Echo', f: 'Foxtrot', g: 'Golf', h: 'Hotel', i: 'India', j: 'Juliett', k: 'Kilo', l: 'Lima', m: 'Mike', n: 'November', o: 'Oscar', p: 'Papa', q: 'Quebec', r: 'Romeo', s: 'Sierra', t: 'Tango', u: 'Uniform', v: 'Victor', w: 'Whiskey', x: 'X-ray', y: 'Yankee', z: 'Zulu' };
  const DIGITS = ['Zero', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine'];
  const SYMBOL_NAMES = { '!': 'Exclamation', '@': 'At sign', '#': 'Hash', '$': 'Dollar', '%': 'Percent', '^': 'Caret', '&': 'Ampersand', '*': 'Asterisk', '(': 'Open paren', ')': 'Close paren', '-': 'Dash', '_': 'Underscore', '=': 'Equals', '+': 'Plus', '[': 'Open bracket', ']': 'Close bracket', '{': 'Open brace', '}': 'Close brace', ';': 'Semicolon', ':': 'Colon', ',': 'Comma', '.': 'Period', '<': 'Less than', '>': 'Greater than', '?': 'Question mark', '/': 'Slash', '\\': 'Backslash', '~': 'Tilde', "'": 'Apostrophe', '"': 'Quote', '`': 'Backtick', '|': 'Pipe', ' ': 'Space' };
  function spell(pw) {
    return Array.from(pw).map((ch) => {
      const lower = ch.toLowerCase();
      if (NATO[lower]) return { ch, word: NATO[lower], cls: ch === lower ? 'lower' : 'upper' };
      if (/[0-9]/.test(ch)) return { ch, word: DIGITS[Number(ch)], cls: 'digit' };
      return { ch, word: SYMBOL_NAMES[ch] || 'Symbol', cls: 'symbol' };
    });
  }

  // ---------- settings ----------
  function mergeSettings(saved) {
    const out = JSON.parse(JSON.stringify(DEFAULTS));
    if (!saved || typeof saved !== 'object') return out;
    for (const k of Object.keys(out)) {
      if (!(k in saved)) continue;
      const base = out[k];
      if (base && typeof base === 'object' && !Array.isArray(base)) {
        if (saved[k] && typeof saved[k] === 'object') Object.assign(base, saved[k]);
      } else if (Array.isArray(base)) {
        if (Array.isArray(saved[k])) out[k] = saved[k];
      } else out[k] = saved[k];
    }
    return out;
  }

  function findPreset(settings, id) {
    return PRESETS.concat(settings.presets || []).find((p) => p.id === id) || null;
  }
  function applyPreset(settings, preset) {
    settings.mode = preset.mode;
    settings[preset.mode] = Object.assign({}, DEFAULTS[preset.mode], preset.opts);
    settings.activePreset = preset.id;
    return settings;
  }

  // Injected into pages with chrome.scripting.executeScript – must stay self-contained.
  function fillFocusedField(pw) {
    const el = document.activeElement;
    if (!el || !/^(INPUT|TEXTAREA)$/.test(el.tagName) || el.readOnly || el.disabled) return false;
    const targets = [el];
    if (el.type === 'password' && el.form) {
      el.form.querySelectorAll('input[type=password]').forEach((i) => {
        if (i !== el && !i.readOnly && !i.disabled) targets.push(i);
      });
    }
    for (const t of targets) {
      const proto = t.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
      setter.call(t, pw);
      t.dispatchEvent(new Event('input', { bubbles: true }));
      t.dispatchEvent(new Event('change', { bubbles: true }));
    }
    return true;
  }

  const api = {
    SETS, DEFAULTS, PRESETS, RANDOM_SEP_KEY, RANDOM_SEPARATORS,
    wordList, generate, generateRandom, generateEasy, generatePassphrase, generatePin,
    strength, crackTime, formatDuration, spell,
    mergeSettings, findPreset, applyPreset, fillFocusedField, randInt, log2
  };
  root.PasswordGen = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : globalThis);
