async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || msg?.target !== 'offscreen' || msg.type !== 'clearIfMatches') return;
  (async () => {
    const t = document.getElementById('t');
    let cleared = false;
    try {
      t.value = '';
      t.focus();
      const pasted = document.execCommand('paste'); // needs the optional clipboardRead permission
      if (pasted && t.value && (await sha256(t.value)) === msg.hash) {
        t.value = ' ';
        t.select();
        cleared = document.execCommand('copy');
      }
    } catch (e) { /* ignore */ }
    sendResponse({ cleared });
  })();
  return true;
});
