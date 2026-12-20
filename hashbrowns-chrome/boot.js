// Applies the saved theme before first paint so the popup never flashes the wrong look.
(function () {
  try {
    var look = JSON.parse(localStorage.getItem('pf-look') || '{}');
    var r = document.documentElement;
    if (look.theme === 'light' || look.theme === 'dark') r.setAttribute('data-theme', look.theme);
    if (look.accent) r.setAttribute('data-accent', look.accent);
  } catch (e) { /* ignore */ }
})();
