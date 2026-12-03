// Applies the saved theme choice before the first paint (blocking, same-origin script, allowed by script-src 'self').
// Same rules as src/theme.tsx: key `mandatary-theme`, values system | light | dark, anything else or unreadable
// storage means system; system follows prefers-color-scheme. Reads only; the application writes the choice.
(function () {
  var choice = 'system';
  try {
    var saved = globalThis.localStorage.getItem('mandatary-theme');
    if (saved === 'light' || saved === 'dark' || saved === 'system') choice = saved;
  } catch {
    choice = 'system';
  }
  var dark = typeof globalThis.matchMedia === 'function' && globalThis.matchMedia('(prefers-color-scheme: dark)').matches;
  globalThis.document.documentElement.dataset.theme = choice === 'system' ? (dark ? 'dark' : 'light') : choice;
})();
