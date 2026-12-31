// The color theme.  This is separate from app.js, and loaded without `defer`, so that the theme is
// set before the page is first drawn.
'use strict';

const theme = {
  KEY: 'noiseirc.theme',
  CHOICES: { auto: 'Auto', dark: 'Dark', light: 'Light' },
  choice: 'auto',
  hostDark: window.matchMedia ? matchMedia('(prefers-color-scheme: dark)') : null,

  /** Reads the saved choice, which is kept on this device only. */
  load() {
    let v = null;
    try { v = JSON.parse(localStorage.getItem(this.KEY)); } catch { /* unavailable or invalid */ }
    this.choice = Object.hasOwn(this.CHOICES, v) ? v : 'auto';
    this.apply();
  },

  set(choice) {
    this.choice = choice;
    try { localStorage.setItem(this.KEY, JSON.stringify(choice)); } catch { /* full or unavailable */ }
    this.apply();
  },

  /** Auto is dark only if the host says that it prefers dark. */
  apply() {
    const dark = this.choice === 'dark' || (this.choice === 'auto' && !!this.hostDark?.matches);
    const root = document.documentElement;
    root.dataset.theme = dark ? 'dark' : 'light';
    // The browser's or phone's own bar matches the app's top row.
    document.querySelector('meta[name="theme-color"]').content = getComputedStyle(root).getPropertyValue('--top').trim() || '#1f6f8b';
  },
};

theme.load();
theme.hostDark?.addEventListener?.('change', () => theme.apply());
// Another tab or window of the app changed it.
addEventListener('storage', e => { if (e.key === theme.KEY || e.key === null) theme.load(); });
