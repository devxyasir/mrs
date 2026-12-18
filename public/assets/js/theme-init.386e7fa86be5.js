// Runs blocking in <head> before the stylesheet paints, so a
// saved dark theme never flashes light first. Only the theme
// preference is read; nothing sensitive is stored.
(function () {
  var theme = null;
  try { theme = localStorage.getItem('mrs-theme'); } catch (e) { /* private mode */ }
  if (theme !== 'dark' && theme !== 'light') {
    theme = window.matchMedia
      && window.matchMedia('(prefers-color-scheme: dark)').matches
      ? 'dark' : 'light';
  }
  document.documentElement.dataset.theme = theme;
})();
