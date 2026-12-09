'use strict';

window.LQ = window.LQ || {};

(function (LQ) {
  LQ.state = {
    auth: { setupRequired: false, authenticated: false, user: null, theme: 'dark' },
    route: 'dashboard',
    summary: null,
    wizardStep: 1,
    wizardData: {
      username: 'admin',
      password: '',
      confirmPassword: '',
      theme: 'dark',
      upstreams: ['1.1.1.1', '1.0.0.1'],
      customUpstreams: '',
      selectedCatalogUrls: [],
      customBlocklistUrls: '',
      lanNetworks: [],
      customNetworks: '',
      continuousScan: true,
      intervalSeconds: 300,
      serviceDetection: false,
      blockingMode: 'NULL',
      privacyLevel: 0,
      localDomain: 'lan'
    },
    wizardDefaults: null,
    mobileMenuOpen: false,
    pauseDropdownOpen: false,
    themeDropdownOpen: false,
    notifDropdownOpen: false,
    notifications: { items: [], unreadCount: 0, lastReadId: 0, prefs: {}, catalog: [] },
    navFilter: '',
    inspectorDeviceId: null,
    inspectorTab: 'details'
  };

  LQ.views = {};

  LQ.esc = function (str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  };

  LQ.fmtNum = function (n) {
    return Number(n || 0).toLocaleString();
  };

  LQ.fmtTime = function (ms) {
    if (!ms) return '-';
    const d = new Date(Number(ms));
    return d.toLocaleString();
  };

  LQ.fmtRelTime = function (ms) {
    if (!ms) return 'Never';
    const diff = Math.max(0, Math.floor((Date.now() - Number(ms)) / 1000));
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  };

  LQ.fmtCountdown = function (sec) {
    const s = Math.max(0, Number(sec || 0));
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return m > 0 ? `${m}m ${rem}s` : `${rem}s`;
  };

  LQ.api = async function (method, url, body = null) {
    const opts = { method, headers: {} };
    if (body !== null && body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(url, opts);
    const text = await resp.text();
    let data;
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
    if (!resp.ok) {
      if (resp.status === 401 && !url.startsWith('/api/auth/')) {
        LQ.state.auth.authenticated = false;
        LQ.renderApp();
      }
      throw new Error(data?.error || `Request failed (${resp.status})`);
    }
    return data;
  };

  LQ.toast = function (msg, kind = 'info') {
    const root = document.getElementById('toast-root');
    if (!root) return;
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    root.appendChild(el);
    setTimeout(() => { el.remove(); }, 4200);
  };

  LQ.openModal = function (title, bodyHtml, onMount) {
    const root = document.getElementById('modal-root');
    root.innerHTML = `
      <div class="modal-backdrop" id="modal-bg">
        <div class="modal-card" role="dialog" aria-modal="true">
          <div class="modal-header">
            <strong>${LQ.esc(title)}</strong>
            <button class="btn btn-sm btn-ghost" id="modal-close-btn" type="button">Close</button>
          </div>
          <div class="modal-body" id="modal-body">${bodyHtml}</div>
        </div>
      </div>`;
    document.getElementById('modal-close-btn').onclick = LQ.closeModal;
    document.getElementById('modal-bg').onclick = (e) => {
      if (e.target.id === 'modal-bg') LQ.closeModal();
    };
    if (typeof onMount === 'function') onMount(document.getElementById('modal-body'));
  };

  LQ.closeModal = function () {
    const root = document.getElementById('modal-root');
    if (root) root.innerHTML = '';
  };

  LQ.THEMES = [
    { id: 'dark', label: 'LQUID8 Dark', swatch: '#0ea5e9', isLight: false },
    { id: 'light', label: 'LQUID8 Light', swatch: '#0284c7', isLight: true },
    { id: 'pihole-classic', label: 'Pi-hole Classic', swatch: '#d9534f', isLight: true },
    { id: 'pihole-midnight', label: 'Pi-hole Midnight', swatch: '#e03e36', isLight: false },
    { id: 'pihole-deep', label: 'Pi-hole Deep Blue', swatch: '#3b82f6', isLight: false },
    { id: 'pihole-lcars', label: 'Pi-hole LCARS', swatch: '#ff9900', isLight: false },
    { id: 'pihole-picard', label: 'Star Trek: Picard (LCARS)', swatch: '#f37052', isLight: false }
  ];

  LQ.getThemeMeta = function (themeId) {
    return LQ.THEMES.find((t) => t.id === themeId) || LQ.THEMES[0];
  };

  LQ.applyTheme = function (theme) {
    const t = LQ.getThemeMeta(theme).id;
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem('lquid8_theme', t);
    LQ.state.auth.theme = t;
  };

  LQ.setTheme = async function (theme) {
    const t = LQ.getThemeMeta(theme).id;
    LQ.applyTheme(t);
    LQ.state.themeDropdownOpen = false;
    if (LQ.state.auth.authenticated) {
      try { await LQ.api('PATCH', '/api/settings', { ui: { theme: t } }); } catch { /* ignore */ }
    }
    LQ.renderApp();
  };

  LQ.toggleTheme = async function () {
    const idx = LQ.THEMES.findIndex((t) => t.id === LQ.state.auth.theme);
    const next = LQ.THEMES[(idx + 1) % LQ.THEMES.length].id;
    await LQ.setTheme(next);
  };

  // Inline SVG icons (100% offline)
  LQ.icon = function (name) {
    const svgs = {
      dashboard: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>',
      queries: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h8"/></svg>',
      tail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
      lan: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="2" width="6" height="5" rx="1"/><rect x="2" y="17" width="6" height="5" rx="1"/><rect x="9" y="17" width="6" height="5" rx="1"/><rect x="16" y="17" width="6" height="5" rx="1"/><path d="M12 7v5m-7 5v-3a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v3m-7-5v5"/></svg>',
      snapshot: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="13" r="3"/><path d="M5 7h2l2-3h6l2 3h2a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2z"/></svg>',
      network: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg>',
      groups: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
      clients: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="20" height="12" rx="2"/><path d="M2 20h20"/></svg>',
      domains: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><circle cx="4" cy="6" r="1"/><circle cx="4" cy="12" r="1"/><circle cx="4" cy="18" r="1"/></svg>',
      lists: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
      localdns: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 19h16M4 5h16M7 5v14M17 5v14"/></svg>',
      dhcp: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><circle cx="6" cy="6.5" r="1"/><circle cx="6" cy="17.5" r="1"/></svg>',
      gravity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
      search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>',
      diag: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
      bell: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
      settings: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
      backup: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>'
    };
    return svgs[name] || svgs.dashboard;
  };

  LQ.deviceBadgeIcon = function (type) {
    const map = {
      'Phone': 'PHN',
      'Computer': 'PC',
      'Printer': 'PRT',
      'TV': 'TV',
      'Media Player': 'MED',
      'Router': 'RTR',
      'Server': 'SRV',
      'IoT': 'IOT',
      'Game Console': 'GAM'
    };
    return map[type] || 'DEV';
  };

  // Pure Canvas Charts (Zero CDN)
  LQ.drawOvertimeChart = function (canvas, buckets) {
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(300, rect.width || 600);
    const h = 220;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const cs = getComputedStyle(document.documentElement);
    const gridCol = cs.getPropertyValue('--border').trim() || '#26354d';
    const textCol = cs.getPropertyValue('--muted').trim() || '#8ea0b8';

    ctx.clearRect(0, 0, w, h);
    if (!buckets || buckets.length === 0) {
      ctx.fillStyle = textCol;
      ctx.font = '13px sans-serif';
      ctx.fillText('No DNS queries recorded yet.', 16, 40);
      return;
    }

    const padL = 42, padR = 12, padT = 14, padB = 26;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const maxVal = Math.max(4, ...buckets.map((b) => b.total || 0));

    ctx.strokeStyle = gridCol;
    ctx.lineWidth = 1;
    ctx.fillStyle = textCol;
    ctx.font = '11px sans-serif';
    for (let i = 0; i <= 4; i++) {
      const y = padT + (plotH * i) / 4;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(w - padR, y);
      ctx.stroke();
      const label = Math.round(maxVal * (1 - i / 4));
      ctx.fillText(String(label), 6, y + 4);
    }

    const barW = Math.max(2, (plotW / buckets.length) - 1.5);
    buckets.forEach((b, idx) => {
      const x = padL + idx * (plotW / buckets.length);
      const totalH = (b.total / maxVal) * plotH;
      const blockedH = (b.blocked / maxVal) * plotH;
      const cachedH = (b.cached / maxVal) * plotH;
      const permittedH = Math.max(0, totalH - blockedH - cachedH);

      let curY = padT + plotH;
      // Permitted (blue)
      if (permittedH > 0) {
        ctx.fillStyle = '#0ea5e9';
        ctx.fillRect(x, curY - permittedH, barW, permittedH);
        curY -= permittedH;
      }
      // Cached (green)
      if (cachedH > 0) {
        ctx.fillStyle = '#22c55e';
        ctx.fillRect(x, curY - cachedH, barW, cachedH);
        curY -= cachedH;
      }
      // Blocked (red)
      if (blockedH > 0) {
        ctx.fillStyle = '#ef4444';
        ctx.fillRect(x, curY - blockedH, barW, blockedH);
      }
    });

    // Time labels
    const steps = Math.min(6, buckets.length);
    ctx.fillStyle = textCol;
    for (let i = 0; i < steps; i++) {
      const idx = Math.floor((i * (buckets.length - 1)) / Math.max(1, steps - 1));
      const b = buckets[idx];
      const d = new Date(b.timestamp);
      const lbl = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
      const x = padL + idx * (plotW / buckets.length);
      ctx.fillText(lbl, Math.min(w - 40, x), h - 6);
    }
  };

  LQ.drawHBarList = function (container, rows, labelKey, valueKey, color = '#0ea5e9') {
    if (!container) return;
    if (!rows || rows.length === 0) {
      container.innerHTML = '<div class="muted small-text">No data yet.</div>';
      return;
    }
    const max = Math.max(1, ...rows.map((r) => Number(r[valueKey] || 0)));
    container.innerHTML = rows.map((r) => {
      const val = Number(r[valueKey] || 0);
      const pct = Math.round((val / max) * 100);
      return `
        <div style="margin-bottom:9px;">
          <div style="display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:3px;">
            <span class="mono">${LQ.esc(r[labelKey] || '-')}</span>
            <strong>${LQ.fmtNum(val)}</strong>
          </div>
          <div class="progress-bar-bg">
            <div style="height:100%;width:${pct}%;background:${color};border-radius:999px;"></div>
          </div>
        </div>
      `;
    }).join('');
  };

  // ==================== Setup Wizard & Login ====================

  LQ.renderSetupWizard = async function () {
    const root = document.getElementById('root');
    if (!LQ.state.wizardDefaults) {
      root.innerHTML = `<div class="auth-screen"><div class="auth-card"><p>Loading setup wizard...</p></div></div>`;
      const defaults = await LQ.api('GET', '/api/setup/defaults');
      LQ.state.wizardDefaults = defaults;
      LQ.state.wizardData.selectedCatalogUrls = defaults.catalog.filter((c) => c.default).map((c) => c.url);
      LQ.state.wizardData.lanNetworks = defaults.detectedNetworks.map((n) => n.cidr);
    }

    const step = LQ.state.wizardStep;
    const wd = LQ.state.wizardData;
    const def = LQ.state.wizardDefaults;

    const stepNames = ['Admin Account', 'Upstream DNS', 'GitHub Blocklists', 'LAN Discovery', 'Privacy & Start'];
    const stepsBar = stepNames.map((name, idx) => {
      const n = idx + 1;
      const cls = n === step ? 'active' : (n < step ? 'done' : '');
      return `<div class="wizard-step-pill ${cls}">${n}. ${LQ.esc(name)}</div>`;
    }).join('');

    let body = '';
    if (step === 1) {
      body = `
        <div class="stack-md">
          <div class="info-banner">Welcome to <strong>LQUID8 Network Manager</strong> — unified Pi-hole DNS blocking, GitHub blocklists, and intelligent LAN device discovery.</div>
          <div class="form-grid">
            <label class="field">Administrator Username
              <input type="text" id="wiz-user" value="${LQ.esc(wd.username)}" autocomplete="username">
            </label>
            <label class="field">Theme Preference
              <select id="wiz-theme">
                ${LQ.THEMES.map((t) => `<option value="${t.id}" ${wd.theme === t.id ? 'selected' : ''}>${LQ.esc(t.label)}</option>`).join('')}
              </select>
            </label>
          </div>
          <div class="form-grid">
            <label class="field">Password (min 6 chars)
              <input type="password" id="wiz-pass" value="${LQ.esc(wd.password)}" autocomplete="new-password">
            </label>
            <label class="field">Confirm Password
              <input type="password" id="wiz-pass2" value="${LQ.esc(wd.confirmPassword)}" autocomplete="new-password">
            </label>
          </div>
        </div>`;
    } else if (step === 2) {
      const providerRows = def.providers.map((p) => {
        const v4Checked = p.v4.some((ip) => wd.upstreams.includes(ip));
        const dohUrl = p.doh?.[0] || '';
        const dohChecked = dohUrl && wd.upstreams.includes(dohUrl);
        return `
          <tr>
            <td><strong>${LQ.esc(p.name)}</strong></td>
            <td><label class="inline-check"><input type="checkbox" class="wiz-prov-v4" data-ips="${LQ.esc(p.v4.join(','))}" ${v4Checked ? 'checked' : ''}> <span class="mono small-text">${LQ.esc(p.v4.join(', '))}</span></label></td>
            <td>${dohUrl ? `<label class="inline-check"><input type="checkbox" class="wiz-prov-doh" data-url="${LQ.esc(dohUrl)}" ${dohChecked ? 'checked' : ''}> <span class="small-text">DoH</span></label>` : '<span class="muted">-</span>'}</td>
          </tr>`;
      }).join('');
      body = `
        <div class="stack-md">
          <p class="muted" style="margin:0;">Select upstream DNS resolvers (just like Pi-hole setup), or supply custom DNS / DoH servers below.</p>
          <div class="table-wrap"><table><thead><tr><th>Provider</th><th>IPv4</th><th>DNS-over-HTTPS</th></tr></thead><tbody>${providerRows}</tbody></table></div>
          <label class="field">Custom Upstream DNS Servers (comma or newline separated, optional port via # e.g. <code>127.0.0.1#5335</code>)
            <textarea id="wiz-custom-upstreams" rows="2" placeholder="1.1.1.1, https://dns.quad9.net/dns-query">${LQ.esc(wd.customUpstreams)}</textarea>
          </label>
        </div>`;
    } else if (step === 3) {
      const catRows = def.catalog.map((c) => {
        const checked = wd.selectedCatalogUrls.includes(c.url);
        return `
          <label class="inline-check" style="padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--surface-2);align-items:flex-start;">
            <input type="checkbox" class="wiz-cat" value="${LQ.esc(c.url)}" ${checked ? 'checked' : ''} style="margin-top:3px;">
            <div>
              <div><strong>${LQ.esc(c.name)}</strong> <span class="pill ${c.type === 1 ? 'pill-green' : 'pill-blue'}">${LQ.esc(c.category)}</span></div>
              <div class="small-text muted">${LQ.esc(c.description)}</div>
            </div>
          </label>`;
      }).join('');
      body = `
        <div class="stack-md">
          <p class="muted" style="margin:0;">Choose starter GitHub &amp; community blocklists. StevenBlack Unified Hosts (Pi-hole default) is pre-selected.</p>
          <div class="stack-sm" style="max-height:260px;overflow-y:auto;padding-right:4px;">${catRows}</div>
          <label class="field">Additional GitHub or Raw Blocklist URLs (one per line — <code>github.com/.../blob/...</code> URLs auto-convert to raw)
            <textarea id="wiz-custom-lists" rows="3" placeholder="https://github.com/StevenBlack/hosts/blob/master/hosts">${LQ.esc(wd.customBlocklistUrls)}</textarea>
          </label>
        </div>`;
    } else if (step === 4) {
      const netCheckboxes = def.detectedNetworks.length
        ? def.detectedNetworks.map((n) => `
          <label class="inline-check" style="padding:7px 10px;border:1px solid var(--border);border-radius:8px;background:var(--surface-2);">
            <input type="checkbox" class="wiz-net" value="${LQ.esc(n.cidr)}" ${wd.lanNetworks.includes(n.cidr) ? 'checked' : ''}>
            <span><strong>${LQ.esc(n.cidr)}</strong> <span class="muted small-text">(Interface ${LQ.esc(n.interface)} — ${LQ.esc(n.ip)})</span></span>
          </label>`).join('')
        : '<div class="muted small-text">No non-virtual IPv4 subnets auto-detected. Enter CIDRs below.</div>';
      body = `
        <div class="stack-md">
          <p class="muted" style="margin:0;">Configure automatic LAN network discovery and device tracking.</p>
          <div class="stack-sm">${netCheckboxes}</div>
          <div class="form-grid">
            <label class="field">Additional Subnets (comma-separated CIDRs)
              <input type="text" id="wiz-custom-nets" value="${LQ.esc(wd.customNetworks)}" placeholder="192.168.1.0/24">
            </label>
            <label class="field">Background Scan Interval (seconds)
              <input type="number" id="wiz-scan-int" min="30" value="${Number(wd.intervalSeconds || 300)}">
            </label>
          </div>
          <label class="inline-check"><input type="checkbox" id="wiz-cont-scan" ${wd.continuousScan ? 'checked' : ''}> Enable continuous background LAN scanning</label>
          <label class="inline-check"><input type="checkbox" id="wiz-svc-probe" ${wd.serviceDetection ? 'checked' : ''}> Enable port &amp; security risk probing (detects Web UIs, Telnet/FTP exposure)</label>
        </div>`;
    } else if (step === 5) {
      body = `
        <div class="stack-md">
          <div class="form-grid">
            <label class="field">Pi-hole Blocking Mode
              <select id="wiz-blk-mode">
                <option value="NULL" ${wd.blockingMode === 'NULL' ? 'selected' : ''}>NULL (0.0.0.0 / ::) — Pi-hole Recommended</option>
                <option value="NXDOMAIN" ${wd.blockingMode === 'NXDOMAIN' ? 'selected' : ''}>NXDOMAIN (Non-existent domain)</option>
                <option value="NODATA" ${wd.blockingMode === 'NODATA' ? 'selected' : ''}>NODATA (Empty NOERROR)</option>
                <option value="IP" ${wd.blockingMode === 'IP' ? 'selected' : ''}>IP (Resolve to host IP)</option>
              </select>
            </label>
            <label class="field">Query Logging Privacy Level
              <select id="wiz-priv">
                <option value="0" ${wd.privacyLevel === 0 ? 'selected' : ''}>0 — Show everything (required for per-device tracking)</option>
                <option value="1" ${wd.privacyLevel === 1 ? 'selected' : ''}>1 — Hide domains</option>
                <option value="2" ${wd.privacyLevel === 2 ? 'selected' : ''}>2 — Hide domains and clients</option>
                <option value="3" ${wd.privacyLevel === 3 ? 'selected' : ''}>3 — Anonymous aggregate stats only</option>
              </select>
            </label>
            <label class="field">Local Network Domain Suffix
              <input type="text" id="wiz-local-dom" value="${LQ.esc(wd.localDomain)}">
            </label>
          </div>
          <div class="info-banner">
            <strong>Ready to Launch!</strong> Clicking Finish will create your admin account, subscribe <strong>${wd.selectedCatalogUrls.length + wd.customBlocklistUrls.split(/\r?\n/).filter((s) => s.trim()).length}</strong> blocklists, download Gravity domains, and start your first LAN scan.
          </div>
        </div>`;
    }

    root.innerHTML = `
      <div class="auth-screen">
        <div class="wizard-card">
          <div class="auth-logo">
            <div class="logo-badge">LQUID8</div>
            <div>
              <h1>Network Manager — Initial Setup</h1>
              <p>Pi-hole DNS Sinkhole + LQUID8 LAN Network Monitor</p>
            </div>
          </div>
          <div class="wizard-steps">${stepsBar}</div>
          <div id="wiz-err" class="form-error hidden" style="margin-bottom:14px;"></div>
          ${body}
          <div class="row-gap" style="justify-content:space-between;margin-top:22px;">
            <button class="btn" id="wiz-prev" ${step === 1 ? 'disabled' : ''}>Back</button>
            <button class="btn btn-primary" id="wiz-next">${step === 5 ? 'Finish Setup & Launch' : 'Continue'}</button>
          </div>
        </div>
      </div>`;

    const showErr = (msg) => {
      const box = document.getElementById('wiz-err');
      box.textContent = msg;
      box.classList.remove('hidden');
    };

    const saveCurrentStep = () => {
      if (step === 1) {
        wd.username = document.getElementById('wiz-user').value.trim();
        wd.password = document.getElementById('wiz-pass').value;
        wd.confirmPassword = document.getElementById('wiz-pass2').value;
        wd.theme = document.getElementById('wiz-theme').value;
        LQ.applyTheme(wd.theme);
        if (wd.username.length < 3) { showErr('Username must be at least 3 characters.'); return false; }
        if (wd.password.length < 6) { showErr('Password must be at least 6 characters.'); return false; }
        if (wd.password !== wd.confirmPassword) { showErr('Passwords do not match.'); return false; }
      } else if (step === 2) {
        const picked = new Set();
        document.querySelectorAll('.wiz-prov-v4:checked').forEach((el) => {
          el.dataset.ips.split(',').filter(Boolean).forEach((ip) => picked.add(ip));
        });
        document.querySelectorAll('.wiz-prov-doh:checked').forEach((el) => {
          if (el.dataset.url) picked.add(el.dataset.url);
        });
        wd.customUpstreams = document.getElementById('wiz-custom-upstreams').value;
        wd.customUpstreams.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean).forEach((s) => picked.add(s));
        if (picked.size === 0) { showErr('Select at least one upstream DNS server.'); return false; }
        wd.upstreams = [...picked];
      } else if (step === 3) {
        wd.selectedCatalogUrls = [...document.querySelectorAll('.wiz-cat:checked')].map((el) => el.value);
        wd.customBlocklistUrls = document.getElementById('wiz-custom-lists').value;
      } else if (step === 4) {
        const nets = new Set([...document.querySelectorAll('.wiz-net:checked')].map((el) => el.value));
        wd.customNetworks = document.getElementById('wiz-custom-nets').value;
        wd.customNetworks.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean).forEach((s) => nets.add(s));
        wd.lanNetworks = [...nets];
        wd.intervalSeconds = Number(document.getElementById('wiz-scan-int').value) || 300;
        wd.continuousScan = document.getElementById('wiz-cont-scan').checked;
        wd.serviceDetection = document.getElementById('wiz-svc-probe').checked;
      } else if (step === 5) {
        wd.blockingMode = document.getElementById('wiz-blk-mode').value;
        wd.privacyLevel = Number(document.getElementById('wiz-priv').value);
        wd.localDomain = document.getElementById('wiz-local-dom').value.trim() || 'lan';
      }
      return true;
    };

    document.getElementById('wiz-prev').onclick = () => {
      if (step > 1) { LQ.state.wizardStep--; LQ.renderSetupWizard(); }
    };

    document.getElementById('wiz-next').onclick = async () => {
      if (!saveCurrentStep()) return;
      if (step < 5) {
        LQ.state.wizardStep++;
        LQ.renderSetupWizard();
        return;
      }
      const btn = document.getElementById('wiz-next');
      btn.disabled = true;
      btn.textContent = 'Setting up...';
      try {
        const allLists = [
          ...wd.selectedCatalogUrls,
          ...wd.customBlocklistUrls.split(/[\r\n]+/).map((s) => s.trim()).filter(Boolean)
        ];
        const res = await LQ.api('POST', '/api/auth/setup', {
          username: wd.username,
          password: wd.password,
          theme: wd.theme,
          upstreams: wd.upstreams,
          blocklists: allLists,
          lan: {
            networks: wd.lanNetworks,
            continuousScan: wd.continuousScan,
            intervalSeconds: wd.intervalSeconds,
            serviceDetection: wd.serviceDetection
          },
          dns: {
            blockingMode: wd.blockingMode,
            privacyLevel: wd.privacyLevel,
            localDomain: wd.localDomain
          }
        });
        LQ.state.auth = { setupRequired: false, authenticated: true, user: res.user, theme: wd.theme };
        LQ.toast('Setup complete! Syncing Gravity & scanning LAN...', 'success');
        LQ.navigate('dashboard');
      } catch (err) {
        btn.disabled = false;
        btn.textContent = 'Finish Setup & Launch';
        showErr(err.message);
      }
    };
  };

  LQ.renderLogin = function () {
    const root = document.getElementById('root');
    root.innerHTML = `
      <div class="auth-screen">
        <form class="auth-card stack-md" id="login-form">
          <div class="auth-logo">
            <div class="logo-badge">LQUID8</div>
            <div>
              <h1>Network Manager</h1>
              <p>DNS Sinkhole &amp; LAN Device Monitor</p>
            </div>
          </div>
          <div id="login-err" class="form-error hidden"></div>
          <label class="field">Username
            <input type="text" id="login-user" required autocomplete="username" autofocus>
          </label>
          <label class="field">Password
            <input type="password" id="login-pass" required autocomplete="current-password">
          </label>
          <label class="field hidden" id="login-totp-wrap">6-Digit Authenticator Code (2FA)
            <input type="text" id="login-totp" inputmode="numeric" maxlength="6" placeholder="123456">
          </label>
          <button class="btn btn-primary" type="submit" id="login-submit">Sign In</button>
        </form>
      </div>`;

    document.getElementById('login-form').onsubmit = async (e) => {
      e.preventDefault();
      const errEl = document.getElementById('login-err');
      errEl.classList.add('hidden');
      try {
        const res = await LQ.api('POST', '/api/auth/login', {
          username: document.getElementById('login-user').value.trim(),
          password: document.getElementById('login-pass').value,
          totpCode: document.getElementById('login-totp').value.trim() || undefined
        });
        if (res.totpRequired) {
          document.getElementById('login-totp-wrap').classList.remove('hidden');
          document.getElementById('login-totp').focus();
          return;
        }
        LQ.state.auth.authenticated = true;
        LQ.state.auth.user = res.user;
        await LQ.refreshSummary();
        LQ.refreshNotifications();
        LQ.connectNotificationStream();
        LQ.renderApp();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove('hidden');
      }
    };
  };

  let notifStream = null;

  LQ.refreshNotifications = async function () {
    if (!LQ.state.auth.authenticated) return;
    try {
      const res = await LQ.api('GET', '/api/notifications?limit=40');
      LQ.state.notifications = {
        items: res.notifications || [],
        unreadCount: Number(res.unreadCount || 0),
        lastReadId: Number(res.lastReadId || 0),
        prefs: res.prefs || {},
        catalog: res.catalog || []
      };
      LQ.updateNotifBell();
    } catch { /* ignore */ }
  };

  LQ.stopNotificationStream = function () {
    if (notifStream) { try { notifStream.close(); } catch { /* ignore */ } notifStream = null; }
  };

  LQ.connectNotificationStream = function () {
    LQ.stopNotificationStream();
    if (!LQ.state.auth.authenticated) return;
    try {
      notifStream = new EventSource('/api/notifications/stream?channel=web');
      notifStream.addEventListener('notification', (evt) => {
        try {
          const item = JSON.parse(evt.data);
          const ns = LQ.state.notifications;
          if (!ns.items.some((x) => x.id === item.id)) {
            ns.items.unshift(item);
            if (ns.items.length > 50) ns.items.length = 50;
            ns.unreadCount = (ns.unreadCount || 0) + 1;
          }
          LQ.updateNotifBell();
          if (ns.prefs?.web_toast !== false) {
            const kind = item.severity === 'error' ? 'error' : (item.severity === 'warning' ? 'info' : 'success');
            LQ.toast(`${item.title}: ${item.message}`, kind);
          }
        } catch { /* ignore */ }
      });
    } catch { /* ignore */ }
  };

  LQ.updateNotifBell = function () {
    const ns = LQ.state.notifications;
    const badge = document.getElementById('top-notif-badge');
    if (badge) {
      const cnt = Number(ns.unreadCount || 0);
      badge.textContent = cnt > 99 ? '99+' : String(cnt);
      badge.classList.toggle('hidden', cnt <= 0);
    }
    const list = document.getElementById('notif-list-body');
    if (list) {
      if (!ns.items.length) {
        list.innerHTML = '<div style="padding:16px;" class="muted small-text">No notifications yet. Live device connections and alerts will appear here.</div>';
      } else {
        list.innerHTML = ns.items.slice(0, 25).map((n) => {
          const dotCls = n.severity === 'error' ? 'dot-red' : (n.severity === 'warning' ? 'dot-amber' : 'dot-green');
          const unread = n.id > (ns.lastReadId || 0);
          return `
            <div class="notif-item ${unread ? 'unread' : ''}">
              <span class="dot ${dotCls}" style="margin-top:5px;"></span>
              <div style="flex:1;min-width:0;">
                <div style="font-weight:600;font-size:13px;">${LQ.esc(n.title)}</div>
                <div class="small-text muted" style="word-break:break-word;">${LQ.esc(n.message)}</div>
                <div class="small-text muted" style="font-size:11px;margin-top:2px;">${LQ.fmtRelTime(n.created_at)}</div>
              </div>
            </div>`;
        }).join('');
      }
    }
  };

  LQ.openNotificationPrefsModal = async function () {
    LQ.state.notifDropdownOpen = false;
    const nd = document.getElementById('notif-dropdown');
    if (nd) nd.classList.add('hidden');
    await LQ.refreshNotifications();
    const ns = LQ.state.notifications;
    const rowsHtml = (ns.catalog || []).map((c) => `
      <div class="widget-picker-row">
        <label class="inline-check" style="flex:1;">
          <input type="checkbox" data-notif-pref="${LQ.esc(c.key)}" ${ns.prefs?.[c.key] !== false ? 'checked' : ''}>
          <span>
            <strong>${LQ.esc(c.label)}</strong>
            <div class="small-text muted">${LQ.esc(c.desc)}</div>
          </span>
        </label>
      </div>`).join('');

    LQ.openModal('Notification Preferences (Web & Android App)', `
      <div class="stack-md">
        <div class="small-text muted">Control exactly which real-time alerts are sent to <strong>${LQ.esc(LQ.state.auth.user?.username || 'your account')}</strong> across the Web UI and Android App.</div>
        <div>${rowsHtml}</div>
        <div class="row-gap" style="justify-content:space-between;">
          <button class="btn btn-sm" id="np-test-btn" type="button">Send Test Notification</button>
          <button class="btn btn-sm btn-primary" id="np-save-btn" type="button">Save Preferences</button>
        </div>
      </div>`, (body) => {
      body.querySelector('#np-test-btn').onclick = async () => {
        await LQ.api('POST', '/api/notifications/test', {});
        LQ.toast('Test notification sent', 'info');
      };
      body.querySelector('#np-save-btn').onclick = async () => {
        const patch = {};
        body.querySelectorAll('[data-notif-pref]').forEach((cb) => {
          patch[cb.dataset.notifPref] = cb.checked;
        });
        const res = await LQ.api('PUT', '/api/notifications/prefs', patch);
        LQ.state.notifications.prefs = res.prefs || patch;
        await LQ.refreshNotifications();
        LQ.toast('Notification preferences saved', 'success');
        LQ.closeModal();
      };
    });
  };

  LQ.refreshSummary = async function () {
    if (!LQ.state.auth.authenticated) return;
    try {
      LQ.state.summary = await LQ.api('GET', '/api/stats/summary?hours=24');
      LQ.updateTopbarStatus();
    LQ.updateNotifBell();
    } catch { /* ignore */ }
  };

  LQ.updateTopbarStatus = function () {
    const s = LQ.state.summary;
    const btnBlk = document.getElementById('btn-blk-menu');
    const pillInner = document.getElementById('top-blk-pill-inner');
    const lanPill = document.getElementById('top-lan-pill');
    const hostPill = document.getElementById('top-host-pill');
    const navLanBadge = document.getElementById('nav-lan-badge');
    const navAlertBadge = document.getElementById('nav-alert-badge');
    const navGravBadge = document.getElementById('nav-grav-badge');
    if (!s) return;

    if (btnBlk && pillInner) {
      if (s.blocking?.enabled) {
        btnBlk.className = 'pill pill-green';
        pillInner.innerHTML = '<span class="dot dot-green"></span> DNS Blocking Active';
      } else {
        const rem = s.blocking?.remainingSeconds ? ` (${LQ.fmtCountdown(s.blocking.remainingSeconds)})` : ' (Indefinite)';
        btnBlk.className = 'pill pill-amber';
        pillInner.innerHTML = `<span class="dot dot-amber"></span> Paused${LQ.esc(rem)}`;
      }
    }
    if (lanPill) {
      lanPill.innerHTML = `<span class="dot dot-green"></span> ${LQ.fmtNum(s.lan?.online_devices || 0)}/${LQ.fmtNum(s.lan?.total_devices || 0)} Online`;
    }
    if (hostPill && s.host) {
      const h = s.host;
      const warn = h.diskPct >= 85 || h.cpuPct >= 90 || h.ramPct >= 90 || (h.tempC !== null && h.tempC >= 85);
      const crit = h.diskPct >= 95;
      hostPill.className = crit ? 'pill pill-red' : (warn ? 'pill pill-amber' : 'pill');
      const tempPart = h.tempC !== null && h.tempC !== undefined ? ` &bull; ${h.tempC}&deg;C` : '';
      hostPill.innerHTML = `CPU ${h.cpuPct}% &bull; RAM ${h.ramPct}% &bull; Disk ${h.diskPct}%${tempPart} &bull; &darr;${h.rxMbps} &uarr;${h.txMbps}M`;
    }
    if (navLanBadge) navLanBadge.textContent = String(s.lan?.online_devices || 0);
    const alerts = (s.lan?.unexpected_online || 0) + (s.lan?.missing_expected || 0);
    if (navAlertBadge) {
      navAlertBadge.textContent = String(alerts);
      navAlertBadge.classList.toggle('hidden', alerts === 0);
    }
    if (navGravBadge) navGravBadge.textContent = LQ.fmtNum(s.domains_being_blocked || 0);
  };

  LQ.isAdmin = function () {
    return LQ.state.auth?.user?.role === 'admin';
  };

  LQ.navigate = function (route) {
    LQ.state.route = route;
    LQ.state.mobileMenuOpen = false;
    LQ.state.pauseDropdownOpen = false;
    LQ.state.themeDropdownOpen = false;
    LQ.state.notifDropdownOpen = false;
    LQ.state.settingsDropdownOpen = false;
    LQ.closeModal();
    window.location.hash = '#' + route;
    LQ.renderApp();
  };

  LQ.NAV_GROUPS = [
    {
      id: 'monitoring',
      label: 'Network & Monitoring',
      items: [
        { id: 'topology', label: 'Network Topology', icon: 'network' },
        { id: 'uptime', label: 'Service & Network Health', icon: 'dashboard' },
        { id: 'speedtest', label: 'Speedtest.net', icon: 'gravity' },
        { id: 'taillog', label: 'Live Tail Log', icon: 'tail' }
      ]
    },
    {
      id: 'dns',
      label: 'Ad Blocking & DNS',
      items: [
        { id: 'lists', label: 'GitHub & Blocklists', icon: 'lists', badgeHtml: '<span class="nav-badge" id="nav-grav-badge">0</span>' },
        { id: 'domains', label: 'Domains (Allow/Deny)', icon: 'domains' },
        { id: 'local-dns', label: 'Local DNS & CNAMEs', icon: 'localdns' },
        { id: 'dhcp', label: 'DHCP Server & Leases', icon: 'dhcp' },
        { id: 'gravity', label: 'Update Gravity', icon: 'gravity' },
        { id: 'search', label: 'Search Lists', icon: 'search' }
      ]
    },
    {
      id: 'security',
      label: 'Security & Access',
      items: [
        { id: 'app-blockers', label: 'Apps & SafeSearch', icon: 'lists' },
        { id: 'dns-security', label: 'Unbound & Bypass Guard', icon: 'diag' },
        { id: 'threat-audit', label: 'Threat & Audit Log', icon: 'diag' },
        { id: 'groups', label: 'Groups', icon: 'groups' },
        { id: 'clients', label: 'Clients', icon: 'clients' }
      ]
    },
    {
      id: 'tools',
      label: 'Tools & Infrastructure',
      items: [
        { id: 'toolkit', label: 'Network Toolkit', icon: 'search' },
        { id: 'ssl-monitor', label: 'HTTP / SSL Monitor', icon: 'lists' },
        { id: 'snmp-ddns', label: 'SNMP & DDNS', icon: 'network' },
        { id: 'diagnostics', label: 'Diagnostics', icon: 'diag' },
        { id: 'interfaces', label: 'Host Interfaces', icon: 'network' }
      ]
    }
  ];

  LQ.getExpandedNavGroups = function (activeRoute) {
    let saved = null;
    try { saved = JSON.parse(localStorage.getItem('lquid8_nav_groups') || 'null'); } catch { saved = null; }
    const expanded = new Set(Array.isArray(saved) ? saved : ['dns']);
    for (const g of LQ.NAV_GROUPS) {
      if (g.items.some((it) => it.id === activeRoute)) expanded.add(g.id);
    }
    return expanded;
  };

  LQ.saveExpandedNavGroups = function (expandedSet) {
    try { localStorage.setItem('lquid8_nav_groups', JSON.stringify(Array.from(expandedSet))); } catch { /* ignore */ }
  };

  LQ.renderShell = function () {
    const route = LQ.state.route;
    const s = LQ.state.summary;
    const blkActive = s ? s.blocking?.enabled : true;
    const curTheme = LQ.getThemeMeta(LQ.state.auth.theme);
    const expandedGroups = LQ.getExpandedNavGroups(route);
    const filterQ = (LQ.state.navFilter || '').trim().toLowerCase();

    const navItem = (id, label, iconName, badgeHtml = '') => `
      <button class="nav-item ${route === id ? 'active' : ''}" data-nav="${id}" type="button">
        ${LQ.icon(iconName)}
        <span>${LQ.esc(label)}</span>
        ${badgeHtml}
      </button>`;

    const pinnedItems = [
      { id: 'dashboard', label: 'Dashboard', icon: 'dashboard', badgeHtml: '' },
      { id: 'queries', label: 'Query Log', icon: 'queries', badgeHtml: '' },
      { id: 'lan-devices', label: 'LAN Devices', icon: 'lan', badgeHtml: '<span class="nav-badge green" id="nav-lan-badge">0</span><span class="nav-badge amber hidden" id="nav-alert-badge" title="Unexpected or missing devices">0</span>' }
    ].filter((it) => !filterQ || it.label.toLowerCase().includes(filterQ));

    const groupsHtml = LQ.NAV_GROUPS.map((g) => {
      const items = g.items.filter((it) => !filterQ || it.label.toLowerCase().includes(filterQ) || g.label.toLowerCase().includes(filterQ));
      if (items.length === 0) return '';
      const isOpen = filterQ ? true : expandedGroups.has(g.id);
      return `
        <div class="nav-group ${isOpen ? '' : 'collapsed'}" data-group="${g.id}">
          <button class="nav-group-btn" type="button" data-group-toggle="${g.id}">
            <span>${LQ.esc(g.label)}</span>
            <span class="nav-group-chevron">&#9662;</span>
          </button>
          <div class="nav-group-items">
            ${items.map((it) => navItem(it.id, it.label, it.icon, it.badgeHtml || '')).join('')}
          </div>
        </div>`;
    }).join('');

    const isAdmin = LQ.isAdmin();
    document.body.classList.toggle('role-readonly', !isAdmin);

    const root = document.getElementById('root');
    root.innerHTML = `
      <div class="app-shell">
        <header class="topbar">
          <button class="btn btn-sm btn-ghost mobile-menu-btn" id="mobile-menu-toggle" type="button">Menu</button>
          <div class="topbar-brand" id="brand-home">
            <div class="logo-badge sm">LQUID8</div>
            <div>
              <div>Network Manager</div>
            </div>
          </div>
          <div class="topbar-actions">
            <span class="pill ${isAdmin ? 'pill-purple' : 'pill-amber'}" title="${isAdmin ? 'Administrator (Full Access)' : 'Standard User (Read-Only View)'}">${isAdmin ? 'Admin' : 'Standard (Read-Only)'}</span>
            <div class="dropdown-wrap">
              <button id="btn-blk-menu" class="pill ${blkActive ? 'pill-green' : 'pill-amber'}" type="button" style="${isAdmin ? 'cursor:pointer;' : 'cursor:default;'}" ${isAdmin ? '' : 'disabled'}>
                <span id="top-blk-pill-inner"><span class="dot ${blkActive ? 'dot-green' : 'dot-amber'}"></span> ${blkActive ? 'DNS Blocking Active' : 'Paused'}</span>
                ${isAdmin ? '<span style="opacity:0.75;font-size:10px;">&#9662;</span>' : ''}
              </button>
              <div class="dropdown-menu ${LQ.state.pauseDropdownOpen ? '' : 'hidden'}" id="blk-dropdown">
                ${blkActive ? `
                  <button class="dropdown-item" data-pause="10">Pause for 10 seconds</button>
                  <button class="dropdown-item" data-pause="30">Pause for 30 seconds</button>
                  <button class="dropdown-item" data-pause="300">Pause for 5 minutes</button>
                  <button class="dropdown-item" data-pause="0">Pause Indefinitely</button>
                ` : `
                  <button class="dropdown-item" data-resume="1"><strong>Enable Blocking Now</strong></button>
                `}
              </div>
            </div>
            <button class="pill pill-blue" id="top-lan-pill" type="button" style="cursor:pointer;">LAN Devices</button>
            <button class="pill" id="top-host-pill" type="button" style="cursor:pointer;" title="Server CPU, RAM, Disk, Temp & Throughput">Server: --</button>
            <div class="dropdown-wrap">
              <button class="btn btn-sm notif-btn" id="btn-notif-menu" type="button" title="Live Notifications">
                ${LQ.icon('bell')}
                <span class="notif-badge ${LQ.state.notifications.unreadCount > 0 ? '' : 'hidden'}" id="top-notif-badge">${LQ.state.notifications.unreadCount > 99 ? '99+' : (LQ.state.notifications.unreadCount || 0)}</span>
              </button>
              <div class="dropdown-menu notif-dropdown ${LQ.state.notifDropdownOpen ? '' : 'hidden'}" id="notif-dropdown">
                <div class="notif-head">
                  <strong>Live Notifications</strong>
                  <div class="row-gap">
                    <button class="btn btn-xs" id="notif-mark-read" type="button">Mark Read</button>
                    <button class="btn btn-xs btn-primary" id="notif-prefs-btn" type="button">Settings</button>
                  </div>
                </div>
                <div class="notif-list" id="notif-list-body"></div>
                <div class="notif-foot">
                  <span class="small-text muted">Synced with Android App</span>
                  <button class="btn btn-xs" id="notif-test-btn" type="button">Send Test</button>
                </div>
              </div>
            </div>
            <div class="dropdown-wrap">
              <button class="btn btn-sm notif-btn" id="btn-settings-menu" type="button" title="Settings, Backup & Themes">
                ${LQ.icon('settings')}
              </button>
              <div class="dropdown-menu ${LQ.state.settingsDropdownOpen ? '' : 'hidden'}" id="settings-dropdown" style="min-width:240px;">
                <div class="small-text muted" style="padding:4px 10px;font-weight:700;text-transform:uppercase;font-size:10.5px;">Settings &amp; Backup</div>
                <button class="dropdown-item" data-nav="settings-dns" type="button">DNS Settings</button>
                <button class="dropdown-item" data-nav="settings-lan" type="button">LAN &amp; Webhooks</button>
                <button class="dropdown-item" data-nav="settings-privacy" type="button">Privacy, Theme &amp; System</button>
                <button class="dropdown-item" data-nav="settings-api" type="button">Remote Access &amp; Users</button>
                <button class="dropdown-item" data-nav="teleporter" type="button">Teleporter Backup</button>
                <hr style="border-color:var(--border);margin:6px 0;">
                <div class="small-text muted" style="padding:4px 10px;font-weight:700;text-transform:uppercase;font-size:10.5px;">Theme (${LQ.esc(curTheme.label)})</div>
                ${LQ.THEMES.map((t) => `
                  <button class="dropdown-item" data-theme-pick="${t.id}" type="button">
                    <span class="theme-option-left">
                      <span class="theme-swatch" style="background:${t.swatch};"></span>
                      <span>${LQ.esc(t.label)}</span>
                    </span>
                    <span>${t.id === curTheme.id ? '&#10003;' : ''}</span>
                  </button>`).join('')}
              </div>
            </div>
            <button class="btn btn-sm btn-ghost" id="top-logout-btn" type="button">Logout</button>
          </div>
        </header>

        <div class="app-body">
          <aside class="sidebar ${LQ.state.mobileMenuOpen ? 'open' : ''}" id="app-sidebar">
            <div class="sidebar-search-wrap">
              <input class="sidebar-search" id="sidebar-nav-search" type="search" placeholder="Quick find page..." value="${LQ.esc(LQ.state.navFilter || '')}">
            </div>
            ${pinnedItems.map((it) => navItem(it.id, it.label, it.icon, it.badgeHtml)).join('')}
            ${groupsHtml}
          </aside>

          <main class="main-content" id="view-container">
            <div class="muted">Loading...</div>
          </main>
        </div>

        <nav class="mobile-nav">
          <button data-nav="dashboard" class="${route === 'dashboard' ? 'active' : ''}">${LQ.icon('dashboard')}<span>Dashboard</span></button>
          <button data-nav="lan-devices" class="${route === 'lan-devices' ? 'active' : ''}">${LQ.icon('lan')}<span>Devices</span></button>
          <button data-nav="queries" class="${route === 'queries' ? 'active' : ''}">${LQ.icon('queries')}<span>Queries</span></button>
          <button data-nav="lists" class="${route === 'lists' ? 'active' : ''}">${LQ.icon('lists')}<span>Lists</span></button>
          <button data-nav="settings-dns" class="${route.startsWith('settings') ? 'active' : ''}">${LQ.icon('settings')}<span>Settings</span></button>
        </nav>
      </div>`;

    LQ.updateTopbarStatus();
    LQ.updateNotifBell();

    const bindNavClicks = () => {
      document.querySelectorAll('[data-nav]').forEach((btn) => {
        btn.onclick = () => LQ.navigate(btn.dataset.nav);
      });
    };
    bindNavClicks();

    document.querySelectorAll('[data-group-toggle]').forEach((btn) => {
      btn.onclick = () => {
        const gid = btn.dataset.groupToggle;
        const wrap = btn.closest('.nav-group');
        const set = LQ.getExpandedNavGroups(LQ.state.route);
        if (wrap.classList.contains('collapsed')) {
          wrap.classList.remove('collapsed');
          set.add(gid);
        } else {
          wrap.classList.add('collapsed');
          set.delete(gid);
        }
        LQ.saveExpandedNavGroups(set);
      };
    });

    const navSearchEl = document.getElementById('sidebar-nav-search');
    if (navSearchEl) {
      navSearchEl.oninput = (e) => {
        LQ.state.navFilter = e.target.value;
        const pos = e.target.selectionStart;
        LQ.renderShell();
        const el2 = document.getElementById('sidebar-nav-search');
        if (el2) {
          el2.focus();
          try { el2.setSelectionRange(pos, pos); } catch { /* ignore */ }
        }
      };
    }

    document.getElementById('brand-home').onclick = () => LQ.navigate('dashboard');
    document.getElementById('top-lan-pill').onclick = () => LQ.navigate('lan-devices');
    const topHostBtn = document.getElementById('top-host-pill');
    if (topHostBtn) {
      topHostBtn.onclick = () => {
        LQ.state.uptimeTab = 'host';
        LQ.navigate('uptime');
      };
    }

    document.getElementById('btn-settings-menu').onclick = (e) => {
      e.stopPropagation();
      LQ.state.pauseDropdownOpen = false;
      LQ.state.notifDropdownOpen = false;
      const blkDd = document.getElementById('blk-dropdown');
      const ntDd = document.getElementById('notif-dropdown');
      if (blkDd) blkDd.classList.add('hidden');
      if (ntDd) ntDd.classList.add('hidden');
      LQ.state.settingsDropdownOpen = !LQ.state.settingsDropdownOpen;
      document.getElementById('settings-dropdown').classList.toggle('hidden', !LQ.state.settingsDropdownOpen);
    };
    document.querySelectorAll('[data-theme-pick]').forEach((btn) => {
      btn.onclick = () => {
        LQ.state.settingsDropdownOpen = false;
        LQ.setTheme(btn.dataset.themePick);
      };
    });

    const mmBtn = document.getElementById('mobile-menu-toggle');
    if (mmBtn) {
      mmBtn.onclick = () => {
        LQ.state.mobileMenuOpen = !LQ.state.mobileMenuOpen;
        document.getElementById('app-sidebar').classList.toggle('open', LQ.state.mobileMenuOpen);
      };
    }

    document.getElementById('btn-blk-menu').onclick = (e) => {
      e.stopPropagation();
      LQ.state.settingsDropdownOpen = false;
      LQ.state.notifDropdownOpen = false;
      const stDd = document.getElementById('settings-dropdown');
      const ntDd = document.getElementById('notif-dropdown');
      if (stDd) stDd.classList.add('hidden');
      if (ntDd) ntDd.classList.add('hidden');
      LQ.state.pauseDropdownOpen = !LQ.state.pauseDropdownOpen;
      document.getElementById('blk-dropdown').classList.toggle('hidden', !LQ.state.pauseDropdownOpen);
    };

    document.querySelectorAll('[data-pause]').forEach((btn) => {
      btn.onclick = async () => {
        const sec = Number(btn.dataset.pause);
        LQ.state.pauseDropdownOpen = false;
        await LQ.api('POST', '/api/blocking', { enabled: false, timerSeconds: sec || null });
        await LQ.refreshSummary();
        LQ.toast(sec ? `DNS blocking paused for ${sec}s` : 'DNS blocking paused indefinitely', 'info');
        LQ.renderShell();
      };
    });
    document.querySelectorAll('[data-resume]').forEach((btn) => {
      btn.onclick = async () => {
        LQ.state.pauseDropdownOpen = false;
        await LQ.api('POST', '/api/blocking', { enabled: true });
        await LQ.refreshSummary();
        LQ.toast('DNS blocking enabled', 'success');
        LQ.renderShell();
      };
    });

    document.getElementById('btn-notif-menu').onclick = (e) => {
      e.stopPropagation();
      LQ.state.pauseDropdownOpen = false;
      LQ.state.settingsDropdownOpen = false;
      const blkDd = document.getElementById('blk-dropdown');
      const stDd = document.getElementById('settings-dropdown');
      if (blkDd) blkDd.classList.add('hidden');
      if (stDd) stDd.classList.add('hidden');
      LQ.state.notifDropdownOpen = !LQ.state.notifDropdownOpen;
      document.getElementById('notif-dropdown').classList.toggle('hidden', !LQ.state.notifDropdownOpen);
      if (LQ.state.notifDropdownOpen) LQ.refreshNotifications();
    };
    document.getElementById('notif-dropdown').onclick = (e) => e.stopPropagation();
    document.getElementById('notif-mark-read').onclick = async () => {
      await LQ.api('POST', '/api/notifications/read', {});
      await LQ.refreshNotifications();
    };
    document.getElementById('notif-prefs-btn').onclick = () => LQ.openNotificationPrefsModal();
    document.getElementById('notif-test-btn').onclick = async () => {
      await LQ.api('POST', '/api/notifications/test', {});
    };

    document.getElementById('top-logout-btn').onclick = async () => {
      LQ.stopNotificationStream();
      await LQ.api('POST', '/api/auth/logout', {});
      LQ.state.auth.authenticated = false;
      LQ.renderApp();
    };
  };

  LQ.renderApp = async function () {
    if (LQ.state.auth.setupRequired) {
      await LQ.renderSetupWizard();
      return;
    }
    if (!LQ.state.auth.authenticated) {
      LQ.renderLogin();
      return;
    }
    LQ.renderShell();
    const container = document.getElementById('view-container');
    const handler = LQ.views[LQ.state.route] || LQ.views.dashboard;
    if (typeof handler === 'function') {
      try {
        await handler(container);
        if (!LQ.isAdmin() && container) {
          const banner = document.createElement('div');
          banner.className = 'info-banner';
          banner.style.marginBottom = '14px';
          banner.innerHTML = '<strong>Standard User (Read-Only View):</strong> You can monitor live dashboards, queries, devices, and status, but configuration changes require an Admin account.';
          container.prepend(banner);
        }
      } catch (err) {
        container.innerHTML = `<div class="form-error">Error rendering view: ${LQ.esc(err.message)}</div>`;
      }
    }
  };
})(window.LQ);
