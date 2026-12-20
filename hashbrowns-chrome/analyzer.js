/* Hashbrowns – local password analyzer. Nothing here touches the network.
 * Estimates how hard a password is to GUESS (not just brute-force): it understands repeats,
 * sequences, keyboard walks, dictionary words (with common letter swaps) and common passwords.
 * Needs: PasswordGen, HashbrownsWords, HashbrownsCommon. */
(function (root) {
  'use strict';
  const log2 = Math.log2;

  const ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890'];
  const LEET = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i', '|': 'l' };

  // Attack scenarios: [label, caption, guesses per second]
  const SCENARIOS = [
    ['Online, rate-limited', '100 guesses/s', 1e2],
    ['Offline, slow hash', '100 thousand/s', 1e5],
    ['Offline, fast hash', '10 billion/s', 1e10],
    ['Cracking cluster', '1 trillion/s', 1e12]
  ];

  let wordSet = null;
  function words() {
    if (!wordSet) wordSet = new Set((root.HashbrownsWords && root.HashbrownsWords.long) || []);
    return wordSet;
  }
  const common = () => root.HashbrownsCommon || new Set();
  let commonWordSet = null; // plain words that appear in common-password lists (beyond the EFF list)
  function commonWords() {
    if (!commonWordSet) {
      commonWordSet = new Set();
      for (const w of common()) if (/^[a-z]{4,9}$/.test(w) && !words().has(w)) commonWordSet.add(w);
    }
    return commonWordSet;
  }

  function poolSize(chars) {
    let p = 0;
    if (chars.some((c) => /[a-z]/.test(c))) p += 26;
    if (chars.some((c) => /[A-Z]/.test(c))) p += 26;
    if (chars.some((c) => /[0-9]/.test(c))) p += 10;
    if (chars.some((c) => /[ -\/:-@\[-`{-~]/.test(c))) p += 33;
    if (chars.some((c) => c.charCodeAt(0) > 126)) p += 100;
    return p || 1;
  }

  // Marks characters that continue a repeat, a sequence (abc, 321) or a keyboard walk.
  function patternMask(chars, lower) {
    const n = chars.length;
    const mask = new Array(n).fill(null); // null | 'repeat' | 'seq' | 'walk'
    for (let i = 1; i < n; i++) if (chars[i] === chars[i - 1]) mask[i] = 'repeat';

    let i = 0;
    while (i < n - 1) { // ascending or descending runs of length >= 3
      const step = lower[i + 1].charCodeAt(0) - lower[i].charCodeAt(0);
      if (Math.abs(step) !== 1) { i++; continue; }
      let j = i + 1;
      while (j < n - 1 && lower[j + 1].charCodeAt(0) - lower[j].charCodeAt(0) === step) j++;
      if (j - i + 1 >= 3) for (let k = i + 1; k <= j; k++) mask[k] = mask[k] || 'seq';
      i = j;
    }
    const str = lower.join('');
    for (const row of ROWS) {
      for (const r of [row, row.split('').reverse().join('')]) {
        for (let s = 0; s + 4 <= r.length; s++) {
          for (let len = 4; s + len <= r.length; len++) {
            const frag = r.slice(s, s + len);
            let at = str.indexOf(frag);
            while (at > -1) { for (let k = at + 1; k < at + len; k++) mask[k] = mask[k] || 'walk'; at = str.indexOf(frag, at + 1); }
          }
        }
      }
    }
    return mask;
  }

  function analyze(pw) {
    const chars = Array.from(pw);
    const n = chars.length;
    const empty = { length: 0, bits: 0, checks: [], notes: [], strength: root.PasswordGen.strength(0), scenarios: [] };
    if (!n) return empty;

    const lower = chars.map((c) => c.toLowerCase());
    const norm = lower.map((c) => LEET[c] || c);
    const pool = poolSize(chars);
    const perChar = log2(pool);
    const mask = patternMask(chars, lower);
    const cost = mask.map((m) => (m === 'repeat' ? 0.6 : m ? 1.7 : perChar));

    // Dictionary segmentation (minimum-cost path through the password).
    const dict = words();
    const cdict = commonWords();
    const dictBits = log2(Math.max(2, dict.size));
    const cdictBits = log2(Math.max(2, dict.size + cdict.size));
    const best = new Array(n + 1).fill(Infinity);
    const via = new Array(n + 1).fill(null);
    best[0] = 0;
    for (let i = 1; i <= n; i++) {
      best[i] = best[i - 1] + cost[i - 1]; via[i] = { len: 1 };
      for (let L = 3; L <= 9 && L <= i; L++) {
        if (L === 3) { // 3-letter words only count when they stand alone between separators
          const before = i - 3 === 0 || /[^A-Za-z0-9]/.test(chars[i - 4]);
          const after = i === n || /[^A-Za-z0-9]/.test(chars[i]);
          if (!(before && after)) continue;
        }
        const seg = norm.slice(i - L, i).join('');
        if (!/^[a-z]+$/.test(seg)) continue;
        const base = dict.has(seg) ? dictBits : cdict.has(seg) ? cdictBits : 0;
        if (!base) continue;
        let swaps = 0;
        for (let k = i - L; k < i; k++) if (norm[k] !== lower[k]) swaps++;
        const c = best[i - L] + base + swaps; // capitalization is priced after segmentation
        if (c < best[i]) { best[i] = c; via[i] = { len: L, word: seg }; }
      }
      if (i >= 4 && /^(19|20)\d\d$/.test(chars.slice(i - 4, i).join(''))) { // a year such as 1994 or 2024
        const c = best[i - 4] + 7;
        if (c < best[i]) { best[i] = c; via[i] = { len: 4 }; }
      }
    }
    let bits = best[n];
    const foundWords = [];
    const segs = []; // segments in order: { at, len, word? }
    for (let i = n; i > 0;) { const v = via[i]; segs.push({ at: i - v.len, len: v.len, word: v.word }); if (v.word) foundWords.push(v.word); i -= v.len; }
    segs.reverse(); foundWords.reverse();

    // Casing: Title Case on every word is a predictable pattern (free); odd casing costs bits.
    const wordSegs = segs.filter((g) => g.word);
    let titleCount = 0;
    for (const g of wordSegs) {
      const text = chars.slice(g.at, g.at + g.len).join('');
      if (text === text.toLowerCase()) continue;
      if (text === text[0].toUpperCase() + text.slice(1).toLowerCase()) { titleCount++; continue; }
      bits += 2; // e.g. hORSE, ALL CAPS
    }
    if (titleCount && titleCount < wordSegs.length) bits += titleCount; // mixed lower / Title: 1 bit each

    // A single symbol between two words is a separator: one repeated separator is nearly free.
    const seps = [];
    for (let k = 1; k < segs.length - 1; k++) {
      const g = segs[k];
      if (!g.word && g.len === 1 && segs[k - 1].word && segs[k + 1].word && /[^A-Za-z0-9]/.test(chars[g.at])) seps.push(chars[g.at]);
    }
    if (seps.length) {
      const sepCost = (c) => (/[^A-Za-z0-9]/.test(c) ? Math.max(0, cost[chars.indexOf(c)]) : 0);
      const paid = seps.reduce((a, c) => a + sepCost(c), 0);
      const uniform = new Set(seps).size === 1;
      bits += (uniform ? 2 : seps.length * 3) - paid;
    }

    // Common-password lookup: exact, with letter swaps, or with a few trailing digits/symbols.
    const cm = common();
    const lowStr = lower.join(''), normStr = norm.join('');
    const stripped = lowStr.replace(/[^a-z]+$/, '');
    const trailing = n - stripped.length;
    let isCommon = false;
    if (cm.has(lowStr) || cm.has(normStr)) { isCommon = true; bits = Math.min(bits, log2(Math.max(2, cm.size))); }
    else if (stripped.length >= 3 && trailing > 0 && trailing <= 4 && (cm.has(stripped) || cm.has(normStr.replace(/[^a-z]+$/, '')))) {
      isCommon = true; bits = Math.min(bits, log2(Math.max(2, cm.size)) + trailing * log2(10));
    }
    bits = Math.max(0, bits);

    const has = (re) => chars.some((c) => re.test(c));
    const runOf3 = /(.)\1\1/.test(pw);
    const usedPatterns = mask.some((m) => m === 'seq' || m === 'walk');
    const checks = [
      { id: 'length', ok: n >= 12, label: n >= 12 ? '12 or more characters' : 'Shorter than 12 characters' },
      { id: 'case', ok: has(/[a-z]/) && has(/[A-Z]/), label: 'Upper and lowercase letters' },
      { id: 'digit', ok: has(/[0-9]/), label: 'Contains a number' },
      { id: 'symbol', ok: has(/[^A-Za-z0-9]/), label: 'Contains a symbol' },
      { id: 'repeat', ok: !runOf3, label: runOf3 ? 'Repeats a character 3 times in a row' : 'No long repeats' },
      { id: 'pattern', ok: !usedPatterns, label: usedPatterns ? 'Contains a sequence or keyboard pattern' : 'No sequences or keyboard patterns' },
      { id: 'common', ok: !isCommon, label: isCommon ? 'Appears in lists of common passwords' : 'Not a common password' }
    ];

    const notes = [];
    if (isCommon) notes.push('This is one of the first passwords attackers try.');
    else if (foundWords.length >= 2) notes.push('Looks like ' + foundWords.length + ' dictionary words. That is fine for a passphrase if the words are random.');
    else if (foundWords.length === 1 && foundWords[0].length >= n * 0.6) notes.push('Mostly a single dictionary word.');

    return {
      length: n,
      bits,
      pool,
      words: foundWords,
      isCommon,
      checks,
      notes,
      strength: root.PasswordGen.strength(bits),
      scenarios: SCENARIOS.map(([label, caption, rate]) => ({ label, caption, time: root.PasswordGen.crackTime(bits, rate), sec: Math.pow(2, bits - 1) / rate }))
    };
  }

  // Have I Been Pwned "Pwned Passwords" range API (k-anonymity): only the first 5 hex characters of
  // the SHA-1 hash leave the device. Resolves to the number of times the password appears in breaches.
  async function breachCount(pw) {
    const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(pw));
    const hex = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    const prefix = hex.slice(0, 5), suffix = hex.slice(5);
    const res = await fetch('https://api.pwnedpasswords.com/range/' + prefix, { headers: { 'Add-Padding': 'true' }, referrerPolicy: 'no-referrer', credentials: 'omit' });
    if (!res.ok) throw new Error('Service unavailable');
    const text = await res.text();
    for (const line of text.split('\n')) {
      const [h, c] = line.trim().split(':');
      if (h === suffix) return Number(c) || 0;
    }
    return 0;
  }

  const api = { analyze, breachCount, SCENARIOS };
  root.PasswordAnalyzer = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : globalThis);
