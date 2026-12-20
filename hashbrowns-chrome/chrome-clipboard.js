// Chrome-only: clears the clipboard through an offscreen document (service workers have no DOM).
// Not included in the Firefox build, where the background page can do this itself.
async function clearViaOffscreen(hash) {
  const existing = await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'] });
  if (!existing.length) {
    await chrome.offscreen.createDocument({
      url: 'offscreen.html',
      reasons: ['CLIPBOARD'],
      justification: 'Clear a copied password from the clipboard after a delay.'
    });
  }
  try {
    await chrome.runtime.sendMessage({ target: 'offscreen', type: 'clearIfMatches', hash });
  } finally {
    chrome.offscreen.closeDocument().catch(() => {});
  }
}
