'use strict';

(function (LQ) {
  async function bootstrap() {
    const savedTheme = localStorage.getItem('lquid8_theme');
    if (savedTheme) LQ.applyTheme(savedTheme);

    const hashRoute = window.location.hash.replace(/^#/, '');
    if (hashRoute && LQ.views[hashRoute]) {
      LQ.state.route = hashRoute;
    }

    try {
      const auth = await LQ.api('GET', '/api/auth/status');
      LQ.state.auth = auth;
      LQ.applyTheme(savedTheme || auth.theme || 'dark');
      if (auth.authenticated) {
        await LQ.refreshSummary();
        LQ.refreshNotifications();
        LQ.connectNotificationStream();
      }
    } catch (err) {
      document.getElementById('root').innerHTML = `<div class="auth-screen"><div class="auth-card"><div class="form-error">Unable to connect to LQUID8 backend: ${LQ.esc(err.message)}</div></div></div>`;
      return;
    }

    await LQ.renderApp();

    // Background topbar status ticker (keeps pause countdown & online counts fresh)
    setInterval(() => {
      if (LQ.state.auth.authenticated) {
        LQ.refreshSummary();
      }
    }, 10000);
  }

  window.addEventListener('hashchange', () => {
    const r = window.location.hash.replace(/^#/, '');
    if (r && LQ.views[r] && r !== LQ.state.route) {
      LQ.state.route = r;
      LQ.renderApp();
    }
  });

  window.addEventListener('click', () => {
    if (LQ.state.pauseDropdownOpen) {
      LQ.state.pauseDropdownOpen = false;
      const dd = document.getElementById('blk-dropdown');
      if (dd) dd.classList.add('hidden');
    }
    if (LQ.state.settingsDropdownOpen) {
      LQ.state.settingsDropdownOpen = false;
      const sd = document.getElementById('settings-dropdown');
      if (sd) sd.classList.add('hidden');
    }
    if (LQ.state.notifDropdownOpen) {
      LQ.state.notifDropdownOpen = false;
      const nd = document.getElementById('notif-dropdown');
      if (nd) nd.classList.add('hidden');
    }
  });

  document.addEventListener('DOMContentLoaded', bootstrap);
})(window.LQ);
