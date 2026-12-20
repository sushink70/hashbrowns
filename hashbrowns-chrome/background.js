// Chrome runs this as a service worker (importScripts exists); Firefox runs it as an event page
// and loads the same scripts first through "background.scripts" in its manifest.
if (typeof importScripts === 'function') importScripts('wordlists.js', 'generator.js', 'chrome-clipboard.js');

const MENU_ROOT = 'pf-root';
const MENU_PRESETS = ['strong', 'bank', 'phrase', 'pin'];

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: MENU_ROOT, title: 'Hashbrowns', contexts: ['editable'] });
    chrome.contextMenus.create({ id: 'pf-current', parentId: MENU_ROOT, title: 'Fill with my current settings', contexts: ['editable'] });
    chrome.contextMenus.create({ id: 'pf-sep', parentId: MENU_ROOT, type: 'separator', contexts: ['editable'] });
    for (const id of MENU_PRESETS) {
      const p = PasswordGen.PRESETS.find((x) => x.id === id);
      if (p) chrome.contextMenus.create({ id: 'pf-' + id, parentId: MENU_ROOT, title: 'Fill: ' + p.name, contexts: ['editable'] });
    }
  });
});

async function newPassword(presetId) {
  const { settings } = await chrome.storage.local.get('settings');
  const S = PasswordGen.mergeSettings(settings);
  const preset = presetId && PasswordGen.findPreset(S, presetId);
  if (preset) PasswordGen.applyPreset(S, preset);
  return PasswordGen.generate(S.mode, S[S.mode]).password;
}

function flash(text, color) {
  chrome.action.setBadgeBackgroundColor({ color });
  chrome.action.setBadgeText({ text });
  setTimeout(() => chrome.action.setBadgeText({ text: '' }), 2000);
}

async function fillIn(target, presetId) {
  try {
    const pw = await newPassword(presetId);
    const res = await chrome.scripting.executeScript({
      target,
      func: PasswordGen.fillFocusedField,
      args: [pw]
    });
    const ok = res.some((r) => r.result === true);
    flash(ok ? '✓' : '!', ok ? '#34c759' : '#ff3b30');
  } catch (e) {
    flash('!', '#ff3b30');
  }
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  const id = String(info.menuItemId);
  if (!tab || !id.startsWith('pf-') || id === MENU_ROOT || id === 'pf-sep') return;
  fillIn({ tabId: tab.id, frameIds: [info.frameId || 0] }, id === 'pf-current' ? null : id.slice(3));
});

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== 'fill-password') return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab) fillIn({ tabId: tab.id, allFrames: true });
});

// ---- Clipboard auto-clear ----
// The popup closes as soon as it loses focus, so the timer lives here (alarms survive the worker
// sleeping). Only a SHA-256 hash of the copied text is kept (in memory-only session storage); the
// clipboard is cleared only if it still holds that exact text.
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (sender.id !== chrome.runtime.id || msg?.type !== 'scheduleClear') return;
  chrome.storage.session
    .set({ pendingClear: { hash: String(msg.hash) } })
    .then(() => chrome.alarms.create('clearClipboard', {
      delayInMinutes: Math.max(0.5, Number(msg.seconds) / 60)
    }));
});

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Firefox: the background page has a DOM, so the clipboard can be handled right here.
async function clearClipboardHere(hash) {
  const t = document.createElement('textarea');
  document.body.appendChild(t);
  try {
    t.focus();
    if (document.execCommand('paste') && t.value && (await sha256(t.value)) === hash) {
      t.value = ' ';
      t.select();
      document.execCommand('copy');
    }
  } catch (e) { /* ignore */ } finally {
    t.remove();
  }
}

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== 'clearClipboard') return;
  const { pendingClear } = await chrome.storage.session.get('pendingClear');
  if (!pendingClear) return;
  await chrome.storage.session.remove('pendingClear');
  if (typeof clearViaOffscreen === 'function') await clearViaOffscreen(pendingClear.hash); // Chrome
  else await clearClipboardHere(pendingClear.hash); // Firefox
});
