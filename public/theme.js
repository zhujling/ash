'use strict';

/* Minimal black/white theme. Preference is memory-only and never persisted. */
(function () {
  const root = document.documentElement;
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  let theme = prefersDark ? 'dark' : 'light';

  function render() {
    root.dataset.theme = theme;
    root.style.colorScheme = theme;

    document.querySelectorAll('[data-theme-toggle]').forEach((button) => {
      const dark = theme === 'dark';
      button.textContent = dark ? '☀' : '☾';
      button.setAttribute('aria-label', dark ? '切换到浅色模式' : '切换到深色模式');
      button.setAttribute('title', dark ? '切换到浅色模式' : '切换到深色模式');
      button.setAttribute('aria-pressed', String(dark));
    });

    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.content = theme === 'dark' ? '#000000' : '#ffffff';
  }

  function toggle() {
    theme = theme === 'dark' ? 'light' : 'dark';
    render();
  }

  document.querySelectorAll('[data-theme-toggle]').forEach((button) => {
    button.addEventListener('click', toggle);
  });

  render();
})();
