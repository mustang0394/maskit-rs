/* 首帧前主题初始化（外部脚本以符合 CSP script-src 'self'） */
(function () {
  var saved = null;
  try { saved = localStorage.getItem('maskit_theme'); } catch (e) {}
  var dark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.setAttribute('data-theme', saved || (dark ? 'dark' : 'light'));
})();
