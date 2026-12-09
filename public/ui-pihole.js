'use strict';

(function (LQ) {
  const v = LQ.views;

  function statusPillHtml(status, blocked) {
    if (blocked) return `<span class="pill pill-red">${LQ.esc(status)}</span>`;
    if (status === 'CACHED') return `<span class="pill pill-green">${LQ.esc(status)}</span>`;
    if (status === 'LOCAL_DNS') return `<span class="pill pill-purple">${LQ.esc(status)}</span>`;
    return `<span class="pill pill-blue">${LQ.esc(status)}</span>`;
  }

  let dashPollTimer = null;
  let dashStream = null;
  let dashBurstTimer = null;

  const DASH_WIDGET_CATALOG = [
    { id: 'kpi_summary', title: 'KPI Summary Cards', desc: 'Queries, Blocked, % Blocked, Blocklists, LAN Devices & Alerts', defaultOn: true },
    { id: 'overtime_chart', title: 'DNS Queries Over Time (24h)', desc: '10-minute interval bar chart of permitted, cached & blocked queries', defaultOn: true },
    { id: 'types_upstreams', title: 'Query Types & Upstreams', desc: 'Breakdown of DNS record types and upstream resolvers', defaultOn: true },
    { id: 'top_lists', title: 'Top Permitted, Blocked & Clients', desc: 'Top queried domains with 1-click Block/Allow and top LAN clients', defaultOn: true },
    { id: 'live_dns_feed', title: 'Live DNS Query Feed', desc: 'Real-time SSE stream of incoming DNS queries', defaultOn: true },
    { id: 'uptime_monitor', title: 'Service & Network Health (Uptime & TCP)', desc: 'Live ping/TCP RTT, 24h uptime %, packet loss & sparklines', defaultOn: true },
    { id: 'host_live_graphs', title: 'Linux Server Live Graphs (CPU, RAM, Disk, Net)', desc: 'Real-time server CPU %, RAM %, Disk usage, Temp & Rx/Tx Mbps', defaultOn: false },
    { id: 'docker_health', title: 'Docker Container Health', desc: 'Live Docker container status, CPU % & RAM usage', defaultOn: false },
    { id: 'dns_benchmark', title: 'DNS Resolver Benchmark', desc: 'Live latency comparison across Unbound, Cloudflare, Google & Quad9', defaultOn: false },
    { id: 'tailscale_mesh', title: 'Tailscale Mesh Status', desc: 'Live online/offline status, IPv4, Direct/DERP path & traffic for tailnet devices', defaultOn: false },
    { id: 'speedtest_graph', title: 'Speedtest.net Bandwidth Graph', desc: 'Download/Upload Mbps history chart and latest speed results', defaultOn: false },
    { id: 'ssl_monitor', title: 'HTTP / SSL Certificate Monitor', desc: 'Website availability, response latency & TLS cert expiry', defaultOn: false },
    { id: 'snmp_monitor', title: 'SNMP Interface Bandwidth', desc: 'Switch/Router/NAS Rx & Tx Mbps interface throughput', defaultOn: false },
    { id: 'threat_monitor', title: 'Newly Observed & Threat Domains', desc: 'Recent newly seen and high-entropy DGA-flagged domains', defaultOn: false },
    { id: 'system_resources', title: 'Engine & Host Resources', desc: 'DNS cache hit rate, process memory & system uptime', defaultOn: true }
  ];

  function getDefaultDashLayout() {
    return DASH_WIDGET_CATALOG.map((w) => ({ id: w.id, enabled: w.defaultOn }));
  }

  function loadDashLayout() {
    let raw = null;
    try { raw = JSON.parse(localStorage.getItem('lquid8_dash_widgets') || 'null'); } catch { raw = null; }
    if (!Array.isArray(raw) || raw.length === 0) return getDefaultDashLayout();
    const known = new Set(DASH_WIDGET_CATALOG.map((w) => w.id));
    const seen = new Set();
    const out = [];
    for (const item of raw) {
      if (item && known.has(item.id) && !seen.has(item.id)) {
        seen.add(item.id);
        out.push({ id: item.id, enabled: item.enabled !== false });
      }
    }
    for (const w of DASH_WIDGET_CATALOG) {
      if (!seen.has(w.id)) out.push({ id: w.id, enabled: w.defaultOn });
    }
    return out;
  }

  async function saveDashLayout(layout) {
    try { localStorage.setItem('lquid8_dash_widgets', JSON.stringify(layout)); } catch { /* ignore */ }
    if (LQ.state.auth.authenticated) {
      try { await LQ.api('PATCH', '/api/settings', { ui: { dashboardWidgets: layout } }); } catch { /* ignore */ }
    }
  }

  function stopDashboardLive() {
    if (dashPollTimer) { clearInterval(dashPollTimer); dashPollTimer = null; }
    if (dashBurstTimer) { clearTimeout(dashBurstTimer); dashBurstTimer = null; }
    if (dashStream) { try { dashStream.close(); } catch { /* ignore */ } dashStream = null; }
  }

  v.dashboard = async function (el) {
    stopDashboardLive();
    let liveEnabled = true;
    let liveFeedRows = [];
    let refreshing = false;
    let layout = loadDashLayout();

    const enabledSet = () => new Set(layout.filter((w) => w.enabled).map((w) => w.id));

    const fetchAll = async () => {
      const active = enabledSet();
      const [summary, overtime, top, types, upstreams, uptime, speedtest, httpMon, snmp, threats, dockerMon, dnsBench, hostMon, tailscaleMon] = await Promise.all([
        LQ.api('GET', '/api/stats/summary?hours=24'),
        active.has('overtime_chart') ? LQ.api('GET', '/api/stats/overtime?hours=24&bucket=10') : Promise.resolve(null),
        active.has('top_lists') ? LQ.api('GET', '/api/stats/top?hours=24&limit=10') : Promise.resolve(null),
        active.has('types_upstreams') ? LQ.api('GET', '/api/stats/types?hours=24') : Promise.resolve(null),
        active.has('types_upstreams') ? LQ.api('GET', '/api/stats/upstreams?hours=24') : Promise.resolve(null),
        active.has('uptime_monitor') ? LQ.api('GET', '/api/uptime?hours=24').catch(() => null) : Promise.resolve(null),
        active.has('speedtest_graph') ? LQ.api('GET', '/api/speedtest').catch(() => null) : Promise.resolve(null),
        active.has('ssl_monitor') ? LQ.api('GET', '/api/monitors/http').catch(() => null) : Promise.resolve(null),
        active.has('snmp_monitor') ? LQ.api('GET', '/api/snmp').catch(() => null) : Promise.resolve(null),
        active.has('threat_monitor') ? LQ.api('GET', '/api/security/observed?limit=8').catch(() => null) : Promise.resolve(null),
        active.has('docker_health') ? LQ.api('GET', '/api/monitor/docker?stats=true').catch(() => null) : Promise.resolve(null),
        active.has('dns_benchmark') ? LQ.api('GET', '/api/monitor/dns-benchmark').catch(() => null) : Promise.resolve(null),
        active.has('host_live_graphs') ? LQ.api('GET', '/api/monitor/host').catch(() => null) : Promise.resolve(null),
        active.has('tailscale_mesh') ? LQ.api('GET', '/api/lan/tailscale').catch(() => null) : Promise.resolve(null)
      ]);
      return { summary, overtime, top, types, upstreams, uptime, speedtest, httpMon, snmp, threats, dockerMon, dnsBench, hostMon, tailscaleMon };
    };

    const initial = await fetchAll();
    LQ.state.summary = initial.summary;
    LQ.updateTopbarStatus();

    const widgetShell = (id, innerHtml) => `<section class="dash-widget" data-widget-id="${id}">${innerHtml}</section>`;
    const removeBtnHtml = (id, title = 'Remove from Dashboard') =>
      `<button class="btn btn-xs btn-ghost muted" data-remove-widget="${id}" title="${title}" type="button">&times;</button>`;

    const renderWidgetsShell = () => {
      const enabledWidgets = layout.filter((w) => w.enabled);
      if (!enabledWidgets.length) {
        return `<div class="card"><div class="muted">No dashboard widgets enabled. Click <strong>Customize Dashboard</strong> above to add graphs and monitors.</div></div>`;
      }
      return enabledWidgets.map((w) => {
        switch (w.id) {
          case 'kpi_summary':
            return widgetShell(w.id, `
              <div class="kpi-grid">
                <div class="kpi-card">
                  <div class="kpi-label">Total Queries (24h)</div>
                  <div class="kpi-value" id="kpi-total-val" style="color:var(--primary);">0</div>
                  <div class="kpi-foot" id="kpi-total-foot">0 active clients</div>
                </div>
                <div class="kpi-card">
                  <div class="kpi-label">Queries Blocked (24h)</div>
                  <div class="kpi-value" id="kpi-blk-val" style="color:var(--danger);">0</div>
                  <div class="kpi-foot" id="kpi-blk-foot">0 unique domains</div>
                </div>
                <div class="kpi-card">
                  <div class="kpi-label">Percent Blocked</div>
                  <div class="kpi-value" id="kpi-pct-val" style="color:var(--warning);">0%</div>
                  <div class="kpi-foot" id="kpi-pct-foot">Blocking Active</div>
                </div>
                <div class="kpi-card">
                  <div class="kpi-label">Domains on Blocklists</div>
                  <div class="kpi-value" id="kpi-dom-val" style="color:var(--accent);">0</div>
                  <div class="kpi-foot" id="kpi-dom-foot">0 lists</div>
                </div>
                <div class="kpi-card" style="cursor:pointer;" id="kpi-lan-card">
                  <div class="kpi-label">LAN Devices Online</div>
                  <div class="kpi-value" id="kpi-lan-val" style="color:#38bdf8;">0</div>
                  <div class="kpi-foot" id="kpi-lan-foot">0 expected</div>
                </div>
                <div class="kpi-card" style="cursor:pointer;" id="kpi-alert-card">
                  <div class="kpi-label">Network Alerts</div>
                  <div class="kpi-value" id="kpi-alert-val" style="color:var(--accent);">0</div>
                  <div class="kpi-foot" id="kpi-alert-foot">0 unexpected</div>
                </div>
              </div>`);
          case 'overtime_chart':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <h3 class="card-title">Total Queries Over Last 24 Hours (10-min intervals)</h3>
                  <div class="dash-widget-tools small-text">
                    <span class="pill pill-blue">Permitted</span>
                    <span class="pill pill-green">Cached</span>
                    <span class="pill pill-red">Blocked</span>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="chart-box"><canvas id="chart-overtime"></canvas></div>
              </div>`);
          case 'types_upstreams':
            return widgetShell(w.id, `
              <div class="grid-2">
                <div class="card" style="margin-bottom:0;">
                  <div class="card-header"><h3 class="card-title">Query Types</h3>${removeBtnHtml(w.id)}</div>
                  <div id="chart-types"></div>
                </div>
                <div class="card" style="margin-bottom:0;">
                  <div class="card-header"><h3 class="card-title">Answers &amp; Upstreams</h3></div>
                  <div id="chart-upstreams"></div>
                </div>
              </div>`);
          case 'top_lists':
            return widgetShell(w.id, `
              <div class="grid-3">
                <div class="card" style="margin-bottom:0;">
                  <div class="card-header"><h3 class="card-title">Top Permitted Domains</h3></div>
                  <div class="table-wrap"><table><thead><tr><th>Domain</th><th>Hits</th><th></th></tr></thead><tbody id="top-perm-body"></tbody></table></div>
                </div>
                <div class="card" style="margin-bottom:0;">
                  <div class="card-header"><h3 class="card-title">Top Blocked Domains</h3></div>
                  <div class="table-wrap"><table><thead><tr><th>Domain</th><th>Hits</th><th></th></tr></thead><tbody id="top-blk-body"></tbody></table></div>
                </div>
                <div class="card" style="margin-bottom:0;">
                  <div class="card-header">
                    <h3 class="card-title">Top Clients (LAN Integrated)</h3>
                    <div class="dash-widget-tools"><span class="small-text muted">Click row</span>${removeBtnHtml(w.id)}</div>
                  </div>
                  <div class="table-wrap"><table><thead><tr><th>Device / IP</th><th>Total</th><th>Blocked</th></tr></thead><tbody id="top-cli-body"></tbody></table></div>
                </div>
              </div>`);
          case 'live_dns_feed':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <h3 class="card-title">Live DNS Query Feed</h3>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-tail" type="button">Full Tail Log</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Time</th><th>Client</th><th>Type</th><th>Domain</th><th>Status</th><th>Reply</th></tr></thead>
                    <tbody id="dash-live-feed"><tr><td colspan="6" class="muted small-text">Listening for live DNS queries...</td></tr></tbody>
                  </table>
                </div>
              </div>`);
          case 'uptime_monitor':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <h3 class="card-title">Service &amp; Network Health (Live)</h3>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-uptime" type="button">Open Health Monitor</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="grid-2" id="dash-uptime-grid" style="margin-bottom:0;"></div>
              </div>`);
          case 'host_live_graphs':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <div>
                    <h3 class="card-title">Linux Server Live Graphs</h3>
                    <div class="small-text muted" id="dash-host-meta">Collecting telemetry...</div>
                  </div>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-host" type="button">Open Server Health</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="grid-2" style="margin-bottom:0;">
                  <div class="chart-box"><canvas id="dash-host-cpu"></canvas></div>
                  <div class="chart-box"><canvas id="dash-host-net"></canvas></div>
                </div>
              </div>`);
          case 'docker_health':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <h3 class="card-title">Docker Container Health</h3>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-docker" type="button">Open Health Monitor</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Container</th><th>State</th><th>CPU</th><th>RAM</th></tr></thead>
                    <tbody id="dash-docker-body"></tbody>
                  </table>
                </div>
              </div>`);
          case 'dns_benchmark':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <h3 class="card-title">DNS Resolver Latency Benchmark</h3>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-dnsb" type="button">Open Benchmark</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Resolver</th><th>Status</th><th>Live RTT</th><th>Avg</th></tr></thead>
                    <tbody id="dash-dnsb-body"></tbody>
                  </table>
                </div>
              </div>`);
          case 'tailscale_mesh':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <div>
                    <h3 class="card-title">Tailscale Mesh Status</h3>
                    <div class="small-text muted" id="dash-ts-meta">Loading tailnet...</div>
                  </div>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-ts" type="button">Open Mesh Monitor</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Device</th><th>Status</th><th>Tailscale IP</th><th>Connection</th></tr></thead>
                    <tbody id="dash-ts-body"></tbody>
                  </table>
                </div>
              </div>`);
          case 'speedtest_graph':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <div>
                    <h3 class="card-title">Speedtest.net Bandwidth History</h3>
                    <div class="small-text muted" id="dash-st-meta">Latest bandwidth results</div>
                  </div>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-st" type="button">Open Speedtest</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="chart-box"><canvas id="dash-st-chart"></canvas></div>
              </div>`);
          case 'ssl_monitor':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <h3 class="card-title">HTTP / SSL Certificate Monitor</h3>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-ssl" type="button">Open SSL Monitor</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Target</th><th>Status</th><th>Latency</th><th>SSL Expiry</th></tr></thead>
                    <tbody id="dash-ssl-body"></tbody>
                  </table>
                </div>
              </div>`);
          case 'snmp_monitor':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <h3 class="card-title">SNMP Infrastructure Bandwidth</h3>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-snmp" type="button">Open SNMP</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Host</th><th>Rx</th><th>Tx</th><th>Polled</th></tr></thead>
                    <tbody id="dash-snmp-body"></tbody>
                  </table>
                </div>
              </div>`);
          case 'threat_monitor':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header">
                  <h3 class="card-title">Newly Observed &amp; Threat Domains</h3>
                  <div class="dash-widget-tools">
                    <button class="btn btn-xs" id="dash-open-threat" type="button">Open Threat Log</button>
                    ${removeBtnHtml(w.id)}
                  </div>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Domain</th><th>Entropy</th><th>Status</th><th>First Seen</th></tr></thead>
                    <tbody id="dash-threat-body"></tbody>
                  </table>
                </div>
              </div>`);
          case 'system_resources':
            return widgetShell(w.id, `
              <div class="card">
                <div class="card-header"><h3 class="card-title">Engine &amp; Host Resources</h3>${removeBtnHtml(w.id)}</div>
                <div class="row-gap small-text muted" id="dash-sys-row"></div>
              </div>`);
          default:
            return '';
        }
      }).join('');
    };

    function renderLiveFeed() {
      const tbody = document.getElementById('dash-live-feed');
      if (!tbody) return;
      if (!liveFeedRows.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="muted small-text">Listening for live DNS queries...</td></tr>';
        return;
      }
      tbody.innerHTML = liveFeedRows.map((q) => `
        <tr>
          <td class="small-text muted">${LQ.esc(new Date(q.timestamp).toLocaleTimeString())}</td>
          <td class="mono small-text">${LQ.esc(q.client_ip)}</td>
          <td><span class="pill">${LQ.esc(q.type)}</span></td>
          <td class="mono small-text">${LQ.esc(q.domain)}</td>
          <td>${statusPillHtml(q.status, q.blocked)}</td>
          <td class="small-text muted">${Number(q.reply_time_ms || 0)} ms</td>
        </tr>`).join('');
    }

    function applyDashboardData(d) {
      const s = d.summary;
      if (LQ.state.route !== 'dashboard' || !s) return;
      LQ.state.summary = s;
      LQ.updateTopbarStatus();
      const ac = (s.lan?.unexpected_online || 0) + (s.lan?.missing_expected || 0);

      if (document.getElementById('kpi-total-val')) {
        document.getElementById('kpi-total-val').textContent = LQ.fmtNum(s.total_queries);
        document.getElementById('kpi-total-foot').textContent = `${LQ.fmtNum(s.unique_clients)} active clients • ${LQ.fmtNum(s.cached_queries)} cached`;
        document.getElementById('kpi-blk-val').textContent = LQ.fmtNum(s.blocked_queries);
        document.getElementById('kpi-blk-foot').textContent = `${LQ.fmtNum(s.unique_domains)} unique domains queried`;
        document.getElementById('kpi-pct-val').textContent = `${Number(s.percent_blocked || 0)}%`;
        document.getElementById('kpi-pct-foot').textContent = s.blocking?.enabled ? 'Blocking Active' : 'Blocking Paused';
        document.getElementById('kpi-dom-val').textContent = LQ.fmtNum(s.domains_being_blocked);
        document.getElementById('kpi-dom-foot').textContent = `${LQ.fmtNum(s.enabled_lists)} lists • ${LQ.fmtNum(s.deny_rules)} deny / ${LQ.fmtNum(s.allow_rules)} allow`;
        document.getElementById('kpi-lan-val').innerHTML = `${LQ.fmtNum(s.lan?.online_devices)} <span class="muted" style="font-size:15px;">/ ${LQ.fmtNum(s.lan?.total_devices)}</span>`;
        document.getElementById('kpi-lan-foot').textContent = `${LQ.fmtNum(s.lan?.expected_devices)} expected devices tracked`;
        const alertValEl = document.getElementById('kpi-alert-val');
        alertValEl.textContent = LQ.fmtNum(ac);
        alertValEl.style.color = ac > 0 ? 'var(--warning)' : 'var(--accent)';
        document.getElementById('kpi-alert-foot').textContent = `${LQ.fmtNum(s.lan?.unexpected_online)} unexpected • ${LQ.fmtNum(s.lan?.missing_expected)} missing`;
      }

      const updEl = document.getElementById('dash-last-upd');
      if (updEl) updEl.textContent = `Updated ${new Date().toLocaleTimeString()}`;

      const sysRow = document.getElementById('dash-sys-row');
      if (sysRow) {
        const ra = s.remoteAccess || { activeCount: 0, adminCount: 0, standardCount: 0 };
        sysRow.innerHTML = `
          <span>DNS Cache: <strong>${LQ.fmtNum(s.dns?.cache?.size)}</strong> entries (${s.dns?.cache?.hitRate || 0}% hit rate)</span>
          <span>&bull;</span>
          <span>Remote Devices: <strong>${LQ.fmtNum(ra.activeCount)}</strong> (${LQ.fmtNum(ra.adminCount)} Admin / ${LQ.fmtNum(ra.standardCount)} Standard)</span>
          <span>&bull;</span>
          <span>Host: <strong>${LQ.esc(s.system?.hostname)}</strong></span>
          <span>&bull;</span>
          <span>Process RSS: <strong>${s.system?.processRssMb} MB</strong> / ${s.system?.totalMemMb} MB RAM</span>
          <span>&bull;</span>
          <span>Uptime: <strong>${Math.floor((s.system?.uptimeSec || 0) / 60)}m</strong></span>`;
      }

      const otCanvas = document.getElementById('chart-overtime');
      if (otCanvas && d.overtime) LQ.drawOvertimeChart(otCanvas, d.overtime.buckets);

      const tyEl = document.getElementById('chart-types');
      const upEl = document.getElementById('chart-upstreams');
      if (tyEl && d.types) LQ.drawHBarList(tyEl, d.types.types, 'type', 'count', '#0ea5e9');
      if (upEl && d.upstreams) LQ.drawHBarList(upEl, d.upstreams.upstreams, 'destination', 'count', '#22c55e');

      if (d.top && document.getElementById('top-perm-body')) {
        const tp = d.top;
        document.getElementById('top-perm-body').innerHTML = tp.topPermitted.length
          ? tp.topPermitted.map((r) => `
            <tr>
              <td class="mono small-text">${LQ.esc(r.domain)}</td>
              <td>${LQ.fmtNum(r.count)}</td>
              <td><button class="btn btn-xs btn-danger quick-rule" data-type="1" data-dom="${LQ.esc(r.domain)}">Block</button></td>
            </tr>`).join('')
          : '<tr><td colspan="3" class="muted">No permitted queries yet.</td></tr>';

        document.getElementById('top-blk-body').innerHTML = tp.topBlocked.length
          ? tp.topBlocked.map((r) => `
            <tr>
              <td class="mono small-text">${LQ.esc(r.domain)}</td>
              <td>${LQ.fmtNum(r.count)}</td>
              <td><button class="btn btn-xs btn-success quick-rule" data-type="0" data-dom="${LQ.esc(r.domain)}">Allow</button></td>
            </tr>`).join('')
          : '<tr><td colspan="3" class="muted">No blocked queries yet.</td></tr>';

        document.getElementById('top-cli-body').innerHTML = tp.topClients.length
          ? tp.topClients.map((c) => `
            <tr class="${c.device_id ? 'clickable' : ''}" ${c.device_id ? `data-inspect-id="${c.device_id}"` : ''}>
              <td>
                <div><strong>${LQ.esc(c.name || c.client_ip)}</strong></div>
                <div class="small-text muted mono">${LQ.esc(c.client_ip)}${c.vendor ? ' &bull; ' + LQ.esc(c.vendor) : ''}</div>
              </td>
              <td>${LQ.fmtNum(c.total)}</td>
              <td><span style="color:var(--danger);font-weight:600;">${LQ.fmtNum(c.blocked)}</span></td>
            </tr>`).join('')
          : '<tr><td colspan="3" class="muted">No client queries yet.</td></tr>';

        el.querySelectorAll('.quick-rule').forEach((btn) => {
          btn.onclick = async () => {
            try {
              await LQ.api('POST', '/api/domains', { type: Number(btn.dataset.type), domain: btn.dataset.dom, comment: 'Quick rule from Dashboard' });
              LQ.toast(`${btn.dataset.type === '0' ? 'Allowed' : 'Blocked'} ${btn.dataset.dom}`, 'success');
              refreshInPlace();
            } catch (err) { LQ.toast(err.message, 'error'); }
          };
        });
        el.querySelectorAll('[data-inspect-id]').forEach((row) => {
          row.onclick = () => LQ.openDeviceInspector(Number(row.dataset.inspectId));
        });
      }

      const upGrid = document.getElementById('dash-uptime-grid');
      if (upGrid && d.uptime) {
        const targets = d.uptime.targets || [];
        upGrid.innerHTML = targets.length ? targets.map((t) => {
          const stPill = t.last_alive === null
            ? '<span class="pill">Pending</span>'
            : (t.last_alive ? `<span class="pill pill-green">UP &bull; ${t.last_rtt_ms ?? '-'} ms</span>` : '<span class="pill pill-red">DOWN</span>');
          const spark = typeof LQ.buildSparklineSvg === 'function' ? LQ.buildSparklineSvg(t.history?.samples) : '';
          const isTcp = t.probe_type === 'tcp' && t.port;
          const addr = isTcp ? `${t.host}:${t.port}` : t.host;
          return `
            <div class="card stack-sm" style="margin-bottom:0;background:var(--surface-2);">
              <div class="card-header" style="margin-bottom:4px;">
                <div><strong>${LQ.esc(t.name)}</strong> ${isTcp ? `<span class="pill pill-purple">TCP :${t.port}</span>` : ''} <span class="mono small-text muted">${LQ.esc(addr)}</span></div>
                ${stPill}
              </div>
              <div>${spark}</div>
              <div class="row-gap small-text muted" style="justify-content:space-between;">
                <span>24h: <strong>${t.history?.uptime_percent ?? '-'}%</strong></span>
                <span>Avg: <strong>${t.history?.avg_rtt_ms ?? '-'} ms</strong></span>
                <span>Loss: <strong>${t.last_loss ?? 0}%</strong></span>
                <span>${t.last_checked ? LQ.fmtRelTime(t.last_checked) : 'Never'}</span>
              </div>
            </div>`;
        }).join('') : '<div class="muted small-text">No uptime targets configured.</div>';
      }

      const stCanvas = document.getElementById('dash-st-chart');
      if (stCanvas && d.speedtest) {
        if (typeof LQ.drawSpeedtestChart === 'function') {
          LQ.drawSpeedtestChart(stCanvas, d.speedtest.history || []);
        }
        const metaEl = document.getElementById('dash-st-meta');
        const lt = d.speedtest.latest;
        if (metaEl) {
          metaEl.textContent = lt
            ? `Latest: ${lt.download_mbps} Mbps Down / ${lt.upload_mbps} Mbps Up (${lt.ping_ms !== null && Number(lt.ping_ms) < 60000 ? lt.ping_ms + ' ms' : '-'}) • ${LQ.esc(lt.server_name || 'Auto')}`
            : 'No speedtest runs yet';
        }
      }

      const sslBody = document.getElementById('dash-ssl-body');
      if (sslBody && d.httpMon) {
        const mons = d.httpMon.monitors || [];
        sslBody.innerHTML = mons.length ? mons.map((m) => `
          <tr>
            <td><strong>${LQ.esc(m.name)}</strong><div class="mono small-text muted">${LQ.esc(m.url)}</div></td>
            <td><span class="pill ${m.last_ok ? 'pill-green' : 'pill-red'}">${m.last_ok ? `UP (${m.last_status || 200})` : 'DOWN'}</span></td>
            <td class="mono small-text">${m.last_latency_ms !== null ? m.last_latency_ms + ' ms' : '-'}</td>
            <td class="small-text">${m.ssl_days_left !== null ? `${m.ssl_days_left} days` : '-'}</td>
          </tr>`).join('') : '<tr><td colspan="4" class="muted small-text">No HTTP/SSL monitors configured.</td></tr>';
      }

      const snmpBody = document.getElementById('dash-snmp-body');
      if (snmpBody && d.snmp) {
        const targets = d.snmp.targets || [];
        snmpBody.innerHTML = targets.length ? targets.map((t) => `
          <tr>
            <td><strong>${LQ.esc(t.name)}</strong><div class="mono small-text muted">${LQ.esc(t.host)}</div></td>
            <td style="color:var(--primary);font-weight:600;">${t.last_rx_mbps !== null ? t.last_rx_mbps + ' Mbps' : '-'}</td>
            <td style="color:var(--accent);font-weight:600;">${t.last_tx_mbps !== null ? t.last_tx_mbps + ' Mbps' : '-'}</td>
            <td class="small-text muted">${t.last_polled ? LQ.fmtRelTime(t.last_polled) : 'Never'}</td>
          </tr>`).join('') : '<tr><td colspan="4" class="muted small-text">No SNMP targets configured.</td></tr>';
      }

      const threatBody = document.getElementById('dash-threat-body');
      if (threatBody && d.threats) {
        const rows = d.threats.domains || [];
        threatBody.innerHTML = rows.length ? rows.map((r) => `
          <tr>
            <td class="mono small-text">${LQ.esc(r.domain)}</td>
            <td class="mono small-text">${Number(r.entropy || 0).toFixed(2)}</td>
            <td><span class="pill ${r.suspicious ? 'pill-red' : 'pill-blue'}">${r.suspicious ? 'Suspicious' : 'Observed'}</span></td>
            <td class="small-text muted">${LQ.fmtRelTime(r.first_seen)}</td>
          </tr>`).join('') : '<tr><td colspan="4" class="muted small-text">No newly observed domains yet.</td></tr>';
      }

      const docBody = document.getElementById('dash-docker-body');
      if (docBody && d.dockerMon) {
        if (!d.dockerMon.available) {
          docBody.innerHTML = `<tr><td colspan="4" class="muted small-text">${LQ.esc(d.dockerMon.reason)}</td></tr>`;
        } else {
          const rows = d.dockerMon.containers || [];
          docBody.innerHTML = rows.length ? rows.map((c) => `
            <tr>
              <td><strong>${LQ.esc(c.name)}</strong></td>
              <td><span class="pill ${c.state === 'running' ? 'pill-green' : 'pill-red'}">${LQ.esc(c.health ? `${c.state} (${c.health})` : c.state)}</span></td>
              <td class="mono small-text">${c.cpu_percent !== null ? c.cpu_percent + '%' : '-'}</td>
              <td class="mono small-text">${c.mem_mb !== null ? c.mem_mb + ' MB' : '-'}</td>
            </tr>`).join('') : '<tr><td colspan="4" class="muted small-text">No containers found.</td></tr>';
        }
      }

      const dashHostMeta = document.getElementById('dash-host-meta');
      if (dashHostMeta && d.hostMon?.current) {
        const hc = d.hostMon.current;
        const tStr = hc.tempC !== null && hc.tempC !== undefined ? ` • ${hc.tempC}°C` : '';
        dashHostMeta.textContent = `CPU ${hc.cpuPct}% • RAM ${hc.ramPct}% (${hc.ramUsedGb}/${hc.ramTotalGb} GB) • Disk ${hc.diskPct}%${tStr} • ↓${hc.rxMbps} ↑${hc.txMbps} Mbps`;
        if (typeof LQ.drawDualLineChart === 'function') {
          LQ.drawDualLineChart(document.getElementById('dash-host-cpu'), d.hostMon.history || [], { key: 'cpuPct', color: '#0ea5e9', unit: '%' }, { key: 'ramPct', color: '#8b5cf6' }, 100);
          LQ.drawDualLineChart(document.getElementById('dash-host-net'), d.hostMon.history || [], { key: 'rxMbps', color: '#0ea5e9', unit: 'M' }, { key: 'txMbps', color: '#22c55e' });
        }
      }

      const dnsbBody = document.getElementById('dash-dnsb-body');
      if (dnsbBody && d.dnsBench) {
        const rows = d.dnsBench.results || [];
        dnsbBody.innerHTML = rows.length ? rows.map((r, idx) => `
          <tr>
            <td><strong>${LQ.esc(r.name)}</strong> ${idx === 0 && r.ok ? '<span class="pill pill-green">Fastest</span>' : ''}</td>
            <td><span class="pill ${r.ok ? 'pill-green' : 'pill-red'}">${r.ok ? 'OK' : 'Fail'}</span></td>
            <td class="mono small-text">${r.rtt_ms !== null ? r.rtt_ms + ' ms' : '-'}</td>
            <td class="mono small-text muted">${r.avg_rtt_ms !== null ? r.avg_rtt_ms + ' ms' : '-'}</td>
          </tr>`).join('') : '<tr><td colspan="4" class="muted small-text">No benchmark data yet.</td></tr>';
      }

      const tsBody = document.getElementById('dash-ts-body');
      const tsMeta = document.getElementById('dash-ts-meta');
      if (tsBody && d.tailscaleMon) {
        const ts = d.tailscaleMon;
        const nodes = ts.self ? [ts.self, ...(ts.peers || [])] : (ts.peers || []);
        const onlineCount = nodes.filter((n) => n.online).length;
        if (tsMeta) {
          tsMeta.textContent = ts.running
            ? `${ts.tailnet_name || 'Tailnet'} • ${onlineCount}/${nodes.length} online`
            : `Backend: ${ts.backend_state || 'Unavailable'}`;
        }
        tsBody.innerHTML = nodes.length ? nodes.slice(0, 12).map((n) => `
          <tr>
            <td><strong>${LQ.esc(n.hostname || 'unknown')}</strong>${n.is_self ? ' <span class="pill pill-blue">Self</span>' : ''}</td>
            <td><span class="pill ${n.online ? 'pill-green' : ''}">${n.online ? (n.active ? 'Active' : 'Online') : 'Offline'}</span></td>
            <td class="mono small-text">${LQ.esc(n.ip || '-')}</td>
            <td class="mono small-text muted">${LQ.esc(n.connection || '-')}</td>
          </tr>`).join('') : '<tr><td colspan="4" class="muted small-text">No Tailscale mesh devices found.</td></tr>';
      }
    }

    function openCustomizeModal() {
      const renderPickerBody = () => layout.map((item, idx) => {
        const meta = DASH_WIDGET_CATALOG.find((w) => w.id === item.id);
        if (!meta) return '';
        return `
          <div class="widget-picker-row">
            <label class="inline-check" style="flex:1;">
              <input type="checkbox" data-pick-toggle="${item.id}" ${item.enabled ? 'checked' : ''}>
              <span>
                <strong>${LQ.esc(meta.title)}</strong>
                <div class="small-text muted">${LQ.esc(meta.desc)}</div>
              </span>
            </label>
            <div class="row-gap">
              <button class="btn btn-xs" data-pick-up="${idx}" ${idx === 0 ? 'disabled' : ''} type="button">&#8593;</button>
              <button class="btn btn-xs" data-pick-down="${idx}" ${idx === layout.length - 1 ? 'disabled' : ''} type="button">&#8595;</button>
            </div>
          </div>`;
      }).join('');

      LQ.openModal('Customize Dashboard Widgets & Graphs', `
        <div class="stack-md">
          <div class="small-text muted">Choose which graphs and live monitors appear on your Dashboard and reorder them.</div>
          <div id="dash-picker-list">${renderPickerBody()}</div>
          <div class="row-gap" style="justify-content:space-between;">
            <button class="btn btn-sm" id="dash-picker-reset" type="button">Reset to Default</button>
            <button class="btn btn-sm btn-primary" id="dash-picker-done" type="button">Done</button>
          </div>
        </div>`, (body) => {
        const bindPicker = () => {
          body.querySelectorAll('[data-pick-toggle]').forEach((cb) => {
            cb.onchange = () => {
              const target = layout.find((x) => x.id === cb.dataset.pickToggle);
              if (target) target.enabled = cb.checked;
              saveDashLayout(layout);
              rebuildDashboardGrid();
            };
          });
          body.querySelectorAll('[data-pick-up]').forEach((b) => {
            b.onclick = () => {
              const i = Number(b.dataset.pickUp);
              if (i > 0) {
                [layout[i - 1], layout[i]] = [layout[i], layout[i - 1]];
                saveDashLayout(layout);
                document.getElementById('dash-picker-list').innerHTML = renderPickerBody();
                bindPicker();
                rebuildDashboardGrid();
              }
            };
          });
          body.querySelectorAll('[data-pick-down]').forEach((b) => {
            b.onclick = () => {
              const i = Number(b.dataset.pickDown);
              if (i < layout.length - 1) {
                [layout[i + 1], layout[i]] = [layout[i], layout[i + 1]];
                saveDashLayout(layout);
                document.getElementById('dash-picker-list').innerHTML = renderPickerBody();
                bindPicker();
                rebuildDashboardGrid();
              }
            };
          });
        };
        bindPicker();
        body.querySelector('#dash-picker-reset').onclick = () => {
          layout = getDefaultDashLayout();
          saveDashLayout(layout);
          document.getElementById('dash-picker-list').innerHTML = renderPickerBody();
          bindPicker();
          rebuildDashboardGrid();
        };
        body.querySelector('#dash-picker-done').onclick = () => LQ.closeModal();
      });
    }

    function bindWidgetLinks() {
      const kpiLan = document.getElementById('kpi-lan-card');
      const kpiAlert = document.getElementById('kpi-alert-card');
      const openTail = document.getElementById('dash-open-tail');
      const openUptime = document.getElementById('dash-open-uptime');
      const openSt = document.getElementById('dash-open-st');
      const openSsl = document.getElementById('dash-open-ssl');
      const openSnmp = document.getElementById('dash-open-snmp');
      const openThreat = document.getElementById('dash-open-threat');
      if (kpiLan) kpiLan.onclick = () => LQ.navigate('lan-devices');
      if (kpiAlert) kpiAlert.onclick = () => LQ.navigate('lan-devices');
      if (openTail) openTail.onclick = () => LQ.navigate('taillog');
      if (openUptime) openUptime.onclick = () => LQ.navigate('uptime');
      const openDoc = document.getElementById('dash-open-docker');
      const openDnsb = document.getElementById('dash-open-dnsb');
      const openHost = document.getElementById('dash-open-host');
      const openTs = document.getElementById('dash-open-ts');
      if (openDoc) openDoc.onclick = () => LQ.navigate('uptime');
      if (openDnsb) openDnsb.onclick = () => LQ.navigate('uptime');
      if (openHost) openHost.onclick = () => { LQ.state.uptimeTab = 'host'; LQ.navigate('uptime'); };
      if (openTs) openTs.onclick = () => { LQ.state.uptimeTab = 'tailscale'; LQ.navigate('uptime'); };
      if (openSt) openSt.onclick = () => LQ.navigate('speedtest');
      if (openSsl) openSsl.onclick = () => LQ.navigate('ssl-monitor');
      if (openSnmp) openSnmp.onclick = () => LQ.navigate('snmp-ddns');
      if (openThreat) openThreat.onclick = () => LQ.navigate('threat-audit');

      el.querySelectorAll('[data-remove-widget]').forEach((btn) => {
        btn.onclick = () => {
          const item = layout.find((w) => w.id === btn.dataset.removeWidget);
          if (item) item.enabled = false;
          saveDashLayout(layout);
          rebuildDashboardGrid();
        };
      });
    }

    async function rebuildDashboardGrid() {
      const rootGrid = document.getElementById('dash-widgets-root');
      if (!rootGrid) return;
      rootGrid.innerHTML = renderWidgetsShell();
      bindWidgetLinks();
      renderLiveFeed();
      await refreshInPlace();
    }

    el.innerHTML = `
      <div class="page-header">
        <div>
          <div class="row-gap">
            <h2>Network &amp; DNS Dashboard</h2>
            <span class="pill pill-green" id="dash-live-pill"><span class="dot dot-green"></span> Live</span>
          </div>
          <div class="page-sub">Pi-hole DNS Sinkhole + LQUID8 LAN Device Intelligence (Last 24 hours) &bull; <span id="dash-last-upd">Updated ${new Date().toLocaleTimeString()}</span></div>
        </div>
        <div class="row-gap">
          <button class="btn btn-sm" id="dash-customize-btn" type="button">+ Customize Dashboard</button>
          <button class="btn btn-sm" id="dash-live-toggle" type="button">Pause Live</button>
          <button class="btn btn-sm" id="dash-refresh" type="button">Refresh</button>
          <button class="btn btn-sm btn-primary" id="dash-gravity" type="button">Update Gravity</button>
        </div>
      </div>

      ${!initial.summary.dns?.running && initial.summary.dns?.bindError ? `
        <div class="form-error" style="margin-bottom:14px;">
          <strong>DNS Listener Warning:</strong> ${LQ.esc(initial.summary.dns.bindError)}
        </div>
      ` : ''}

      <div id="dash-widgets-root" class="stack-md">${renderWidgetsShell()}</div>
    `;

    async function refreshInPlace() {
      if (refreshing || LQ.state.route !== 'dashboard' || !document.getElementById('dash-widgets-root')) return;
      refreshing = true;
      try {
        const d = await fetchAll();
        applyDashboardData(d);
      } catch { /* ignore transient poll errors */ }
      finally { refreshing = false; }
    }

    applyDashboardData(initial);
    bindWidgetLinks();

    document.getElementById('dash-customize-btn').onclick = openCustomizeModal;
    document.getElementById('dash-refresh').onclick = () => refreshInPlace();
    document.getElementById('dash-gravity').onclick = () => LQ.navigate('gravity');

    const startLive = () => {
      stopDashboardLive();
      dashPollTimer = setInterval(() => {
        if (LQ.state.route !== 'dashboard' || !document.getElementById('dash-widgets-root')) {
          stopDashboardLive();
          return;
        }
        if (liveEnabled && !document.hidden) refreshInPlace();
      }, 5000);

      try {
        dashStream = new EventSource('/api/tail/stream');
        dashStream.addEventListener('query', (evt) => {
          if (LQ.state.route !== 'dashboard' || !document.getElementById('dash-widgets-root')) {
            stopDashboardLive();
            return;
          }
          if (!liveEnabled) return;
          try {
            const q = JSON.parse(evt.data);
            liveFeedRows.unshift(q);
            if (liveFeedRows.length > 8) liveFeedRows.length = 8;
            renderLiveFeed();
            if (!dashBurstTimer) {
              dashBurstTimer = setTimeout(() => {
                dashBurstTimer = null;
                if (liveEnabled && !document.hidden) refreshInPlace();
              }, 1500);
            }
          } catch { /* ignore */ }
        });
      } catch { /* ignore if EventSource unavailable */ }
    };

    document.getElementById('dash-live-toggle').onclick = () => {
      liveEnabled = !liveEnabled;
      const pill = document.getElementById('dash-live-pill');
      const btn = document.getElementById('dash-live-toggle');
      if (btn) btn.textContent = liveEnabled ? 'Pause Live' : 'Resume Live';
      if (pill) {
        pill.className = liveEnabled ? 'pill pill-green' : 'pill pill-amber';
        pill.innerHTML = liveEnabled
          ? '<span class="dot dot-green"></span> Live'
          : '<span class="dot dot-amber"></span> Paused';
      }
      if (liveEnabled) {
        refreshInPlace();
        startLive();
      } else {
        stopDashboardLive();
      }
    };

    startLive();
  };

  /* ==================== Query Log ==================== */
  let qState = { search: '', status: '', type: '', client: '', offset: 0, limit: 50 };

  v.queries = async function (el) {
    const qs = new URLSearchParams({
      search: qState.search,
      status: qState.status,
      type: qState.type,
      client: qState.client,
      limit: String(qState.limit),
      offset: String(qState.offset)
    });
    const data = await LQ.api('GET', `/api/queries?${qs.toString()}`);

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>DNS Query Log</h2>
          <div class="page-sub">Showing ${LQ.fmtNum(data.queries.length)} of ${LQ.fmtNum(data.total)} queries (server-side paginated)</div>
        </div>
        <div class="row-gap">
          <a class="btn btn-sm" href="/api/export/queries?format=csv" download>Export CSV</a>
          <a class="btn btn-sm" href="/api/export/queries?format=json" download>Export JSON</a>
          <button class="btn btn-sm" id="q-refresh">Refresh</button>
          <button class="btn btn-sm btn-danger" id="q-clear">Clear Log</button>
        </div>
      </div>

      <div class="card">
        <div class="toolbar">
          <input type="text" id="q-search" value="${LQ.esc(qState.search)}" placeholder="Search domain, client IP, or rule..." style="max-width:280px;">
          <input type="text" id="q-client" value="${LQ.esc(qState.client)}" placeholder="Exact client IP..." style="max-width:170px;">
          <select id="q-status" style="max-width:170px;">
            <option value="">All Statuses</option>
            <option value="blocked" ${qState.status === 'blocked' ? 'selected' : ''}>All Blocked</option>
            <option value="permitted" ${qState.status === 'permitted' ? 'selected' : ''}>All Permitted</option>
            <option value="GRAVITY" ${qState.status === 'GRAVITY' ? 'selected' : ''}>GRAVITY</option>
            <option value="DENYLIST" ${qState.status === 'DENYLIST' ? 'selected' : ''}>DENYLIST</option>
            <option value="FORWARDED" ${qState.status === 'FORWARDED' ? 'selected' : ''}>FORWARDED</option>
            <option value="CACHED" ${qState.status === 'CACHED' ? 'selected' : ''}>CACHED</option>
            <option value="LOCAL_DNS" ${qState.status === 'LOCAL_DNS' ? 'selected' : ''}>LOCAL_DNS</option>
          </select>
          <select id="q-type" style="max-width:120px;">
            <option value="">All Types</option>
            ${['A', 'AAAA', 'HTTPS', 'PTR', 'SRV', 'TXT', 'MX', 'CNAME'].map((t) => `<option value="${t}" ${qState.type === t ? 'selected' : ''}>${t}</option>`).join('')}
          </select>
          <button class="btn btn-sm btn-primary" id="q-apply">Filter</button>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th><th>Type</th><th>Domain</th><th>Client / Device</th><th>Status &amp; Rule</th><th>Reply</th><th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${data.queries.length ? data.queries.map((q) => `
                <tr>
                  <td class="small-text muted">${LQ.esc(new Date(q.timestamp).toLocaleTimeString())}</td>
                  <td><code>${LQ.esc(q.type)}</code></td>
                  <td class="mono small-text">
                    ${LQ.esc(q.domain)}
                    ${q.cname_domain ? `<div class="muted">CNAME: ${LQ.esc(q.cname_domain)}</div>` : ''}
                  </td>
                  <td>
                    ${q.device_id
                      ? `<button class="btn btn-xs btn-ghost q-dev" data-id="${q.device_id}" style="padding:2px 4px;color:var(--primary);">${LQ.esc(q.client_name || q.client_ip)}</button><div class="small-text muted mono">${LQ.esc(q.client_ip)}</div>`
                      : `<span class="mono small-text">${LQ.esc(q.client_ip)}</span>`}
                  </td>
                  <td>
                    ${statusPillHtml(q.status, q.blocked)}
                    ${q.adlist_comment || q.rule_source ? `<div class="small-text muted">${LQ.esc(q.adlist_comment || q.rule_source)}</div>` : ''}
                  </td>
                  <td class="small-text muted">${LQ.esc(q.reply_type || '-')} (${Number(q.reply_time_ms || 0)}ms)</td>
                  <td>
                    <div class="row-gap">
                      ${q.blocked
                        ? `<button class="btn btn-xs btn-success q-rule" data-type="0" data-dom="${LQ.esc(q.domain)}">Allow</button>`
                        : `<button class="btn btn-xs btn-danger q-rule" data-type="1" data-dom="${LQ.esc(q.domain)}">Block</button>`}
                    </div>
                  </td>
                </tr>`).join('') : '<tr><td colspan="7" class="muted">No matching queries found.</td></tr>'}
            </tbody>
          </table>
        </div>

        <div class="row-gap" style="justify-content:space-between;margin-top:12px;">
          <span class="small-text muted">Page ${Math.floor(qState.offset / qState.limit) + 1} of ${Math.max(1, Math.ceil(data.total / qState.limit))}</span>
          <div class="row-gap">
            <button class="btn btn-sm" id="q-prev" ${qState.offset <= 0 ? 'disabled' : ''}>Previous</button>
            <button class="btn btn-sm" id="q-next" ${qState.offset + qState.limit >= data.total ? 'disabled' : ''}>Next</button>
          </div>
        </div>
      </div>`;

    const applyFilter = () => {
      qState.search = document.getElementById('q-search').value.trim();
      qState.client = document.getElementById('q-client').value.trim();
      qState.status = document.getElementById('q-status').value;
      qState.type = document.getElementById('q-type').value;
      qState.offset = 0;
      v.queries(el);
    };
    document.getElementById('q-apply').onclick = applyFilter;
    document.getElementById('q-refresh').onclick = () => v.queries(el);
    document.getElementById('q-search').onkeydown = (e) => { if (e.key === 'Enter') applyFilter(); };
    document.getElementById('q-prev').onclick = () => { qState.offset = Math.max(0, qState.offset - qState.limit); v.queries(el); };
    document.getElementById('q-next').onclick = () => { qState.offset += qState.limit; v.queries(el); };
    document.getElementById('q-clear').onclick = async () => {
      await LQ.api('DELETE', '/api/queries');
      LQ.toast('Query log cleared', 'success');
      qState.offset = 0;
      v.queries(el);
    };
    el.querySelectorAll('.q-rule').forEach((btn) => {
      btn.onclick = async () => {
        try {
          await LQ.api('POST', '/api/domains', { type: Number(btn.dataset.type), domain: btn.dataset.dom, comment: 'Added from Query Log' });
          LQ.toast(`Rule saved for ${btn.dataset.dom}`, 'success');
          v.queries(el);
        } catch (err) { LQ.toast(err.message, 'error'); }
      };
    });
    el.querySelectorAll('.q-dev').forEach((btn) => {
      btn.onclick = () => LQ.openDeviceInspector(Number(btn.dataset.id));
    });
  };

  /* ==================== Live Tail Log ==================== */
  let tailSource = null;
  v.taillog = async function (el) {
    if (tailSource) { tailSource.close(); tailSource = null; }
    let paused = false;

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>Live DNS Tail Log</h2>
          <div class="page-sub">Real-time Server-Sent Events stream of incoming DNS queries</div>
        </div>
        <div class="row-gap">
          <button class="btn btn-sm" id="tail-pause">Pause Stream</button>
          <button class="btn btn-sm" id="tail-clear">Clear</button>
        </div>
      </div>
      <div class="card">
        <div class="terminal-log" id="tail-box">Connected. Waiting for live DNS queries...\n</div>
      </div>`;

    const box = document.getElementById('tail-box');
    const es = new EventSource('/api/tail/stream');
    tailSource = es;

    es.addEventListener('query', (evt) => {
      if (paused || !document.getElementById('tail-box')) {
        if (!document.getElementById('tail-box')) es.close();
        return;
      }
      try {
        const q = JSON.parse(evt.data);
        const ts = new Date(q.timestamp).toLocaleTimeString();
        const line = `[${ts}] ${q.client_ip.padEnd(15)} ${String(q.type).padEnd(5)} ${q.domain} -> ${q.status}${q.rule_source ? ` (${q.rule_source})` : ''} [${q.reply_time_ms}ms]\n`;
        box.textContent += line;
        if (box.textContent.length > 50000) box.textContent = box.textContent.slice(-40000);
        box.scrollTop = box.scrollHeight;
      } catch { /* ignore */ }
    });

    document.getElementById('tail-pause').onclick = (e) => {
      paused = !paused;
      e.target.textContent = paused ? 'Resume Stream' : 'Pause Stream';
    };
    document.getElementById('tail-clear').onclick = () => { box.textContent = ''; };
  };

  /* ==================== Groups ==================== */
  v.groups = async function (el) {
    const { groups } = await LQ.api('GET', '/api/groups');
    el.innerHTML = `
      <div class="page-header">
        <div><h2>Pi-hole Groups</h2><div class="page-sub">Assign clients, domain rules, and blocklists to groups for per-device filtering</div></div>
      </div>
      <div class="card">
        <h3 class="card-title" style="margin-bottom:10px;">Add New Group</h3>
        <form id="grp-form" class="form-grid">
          <label class="field">Name<input type="text" id="grp-name" required placeholder="e.g. Kids, IoT, Guest"></label>
          <label class="field">Description<input type="text" id="grp-desc" placeholder="Optional description"></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary" type="submit">Add Group</button></div>
        </form>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Name</th><th>Description</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>
            ${groups.map((g) => `
              <tr>
                <td><code>${g.id}</code></td>
                <td><strong>${LQ.esc(g.name)}</strong></td>
                <td>${LQ.esc(g.description || '-')}</td>
                <td>
                  <button class="btn btn-xs ${g.enabled ? 'btn-success' : ''}" data-toggle-grp="${g.id}" data-en="${g.enabled ? '1' : '0'}">${g.enabled ? 'Enabled' : 'Disabled'}</button>
                </td>
                <td>
                  ${g.id === 0 ? '<span class="muted small-text">Protected Default</span>' : `<button class="btn btn-xs btn-danger" data-del-grp="${g.id}">Delete</button>`}
                </td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>`;

    document.getElementById('grp-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/groups', {
          name: document.getElementById('grp-name').value.trim(),
          description: document.getElementById('grp-desc').value.trim()
        });
        LQ.toast('Group created', 'success');
        v.groups(el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    el.querySelectorAll('[data-toggle-grp]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('PUT', `/api/groups/${b.dataset.toggleGrp}`, { enabled: b.dataset.en !== '1' });
        v.groups(el);
      };
    });
    el.querySelectorAll('[data-del-grp]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('DELETE', `/api/groups/${b.dataset.delGrp}`);
        LQ.toast('Group deleted', 'success');
        v.groups(el);
      };
    });
  };

  /* ==================== Clients ==================== */
  v.clients = async function (el) {
    const [{ clients }, { groups }, lanRes] = await Promise.all([
      LQ.api('GET', '/api/clients'),
      LQ.api('GET', '/api/groups'),
      LQ.api('GET', '/api/lan/devices')
    ]);
    const groupMap = new Map(groups.map((g) => [g.id, g.name]));

    el.innerHTML = `
      <div class="page-header">
        <div><h2>Pi-hole Client Group Management</h2><div class="page-sub">Match devices by IP, MAC address, CIDR subnet, or hostname</div></div>
      </div>
      <div class="card">
        <form id="cli-form" class="stack-sm">
          <div class="form-grid">
            <label class="field">Client Identifier (IP / MAC / CIDR / Hostname)
              <input type="text" id="cli-ip" list="lan-dev-datalist" required placeholder="192.168.1.50 or AA:BB:CC:DD:EE:FF">
              <datalist id="lan-dev-datalist">
                ${(lanRes.devices || []).map((d) => `<option value="${LQ.esc(d.ip)}">${LQ.esc(d.display_name)} (${LQ.esc(d.mac || 'no MAC')})</option>`).join('')}
              </datalist>
            </label>
            <label class="field">Comment<input type="text" id="cli-comment" placeholder="Living Room Apple TV"></label>
          </div>
          <div class="row-gap">
            <span class="small-text muted">Groups:</span>
            ${groups.map((g) => `<label class="inline-check"><input type="checkbox" class="cli-grp-chk" value="${g.id}" ${g.id === 0 ? 'checked' : ''}> ${LQ.esc(g.name)}</label>`).join('')}
            <button class="btn btn-primary btn-sm" type="submit" style="margin-left:auto;">Add Client</button>
          </div>
        </form>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Identifier</th><th>Comment</th><th>Assigned Groups</th><th>Actions</th></tr></thead>
          <tbody>
            ${clients.length ? clients.map((c) => `
              <tr>
                <td class="mono"><strong>${LQ.esc(c.ip)}</strong></td>
                <td>${LQ.esc(c.comment || '-')}</td>
                <td>
                  <div class="row-gap">
                    ${groups.map((g) => `
                      <label class="inline-check small-text">
                        <input type="checkbox" class="cli-row-grp" data-cid="${c.id}" value="${g.id}" ${c.groups.includes(g.id) ? 'checked' : ''}>
                        ${LQ.esc(groupMap.get(g.id) || g.id)}
                      </label>`).join('')}
                  </div>
                </td>
                <td><button class="btn btn-xs btn-danger" data-del-cli="${c.id}">Delete</button></td>
              </tr>`).join('') : '<tr><td colspan="4" class="muted">No custom clients configured. Unmatched clients automatically use Default group (0).</td></tr>'}
          </tbody>
        </table>
      </div>`;

    document.getElementById('cli-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const gids = [...document.querySelectorAll('.cli-grp-chk:checked')].map((c) => Number(c.value));
        await LQ.api('POST', '/api/clients', {
          ip: document.getElementById('cli-ip').value.trim(),
          comment: document.getElementById('cli-comment').value.trim(),
          groups: gids.length ? gids : [0]
        });
        LQ.toast('Client added', 'success');
        v.clients(el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };

    el.querySelectorAll('.cli-row-grp').forEach((chk) => {
      chk.onchange = async () => {
        const cid = chk.dataset.cid;
        const gids = [...el.querySelectorAll(`.cli-row-grp[data-cid="${cid}"]:checked`)].map((c) => Number(c.value));
        await LQ.api('PUT', `/api/clients/${cid}`, { groups: gids });
        LQ.toast('Client groups updated', 'success');
      };
    });

    el.querySelectorAll('[data-del-cli]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('DELETE', `/api/clients/${b.dataset.delCli}`);
        LQ.toast('Client removed', 'success');
        v.clients(el);
      };
    });
  };

  /* ==================== Domains (Allow / Deny / Wildcard / Regex) ==================== */
  let domTab = 1; // 0=allow, 1=deny, 2=regex_allow, 3=regex_deny
  v.domains = async function (el) {
    const [{ domains }, { groups }] = await Promise.all([
      LQ.api('GET', `/api/domains?type=${domTab}`),
      LQ.api('GET', '/api/groups')
    ]);
    const groupMap = new Map(groups.map((g) => [g.id, g.name]));
    const tabLabels = [
      { t: 1, label: 'Exact Denylist' },
      { t: 0, label: 'Exact Allowlist' },
      { t: 3, label: 'Regex Denylist' },
      { t: 2, label: 'Regex Allowlist' }
    ];

    el.innerHTML = `
      <div class="page-header">
        <div><h2>Domain Rules</h2><div class="page-sub">Exact, Wildcard, and Regular Expression Allow/Deny rules per Pi-hole Group</div></div>
      </div>

      <div class="filter-pills" style="margin-bottom:14px;">
        ${tabLabels.map((tb) => `<button class="filter-pill ${domTab === tb.t ? 'active' : ''}" data-dom-tab="${tb.t}">${tb.label}</button>`).join('')}
      </div>

      <div class="card">
        <form id="dom-form" class="stack-sm">
          <div class="form-grid">
            <label class="field">${domTab >= 2 ? 'Regular Expression Pattern' : 'Domain(s) — space or newline separated'}
              <textarea id="dom-input" rows="2" required placeholder="${domTab >= 2 ? '(\\.|^)tracker\\.example\\.com$' : 'ads.example.com\ntracking.example.net'}"></textarea>
            </label>
            <label class="field">Comment
              <input type="text" id="dom-comment" placeholder="Optional note">
            </label>
          </div>
          <div class="row-gap">
            ${domTab < 2 ? `<label class="inline-check"><input type="checkbox" id="dom-wildcard"> Add as Wildcard (matches domain &amp; all subdomains via regex)</label>` : ''}
            <span class="small-text muted" style="margin-left:8px;">Groups:</span>
            ${groups.map((g) => `<label class="inline-check small-text"><input type="checkbox" class="dom-grp-chk" value="${g.id}" ${g.id === 0 ? 'checked' : ''}> ${LQ.esc(g.name)}</label>`).join('')}
            <button class="btn btn-primary btn-sm" type="submit" style="margin-left:auto;">Add Rule(s)</button>
          </div>
        </form>
      </div>

      <div class="table-wrap">
        <table>
          <thead><tr><th>Domain / Pattern</th><th>Comment</th><th>Groups</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>
            ${domains.length ? domains.map((d) => `
              <tr>
                <td class="mono small-text"><strong>${LQ.esc(d.domain)}</strong></td>
                <td>${LQ.esc(d.comment || '-')}</td>
                <td>${d.groups.map((gid) => `<span class="pill pill-blue">${LQ.esc(groupMap.get(gid) || gid)}</span>`).join(' ')}</td>
                <td><button class="btn btn-xs ${d.enabled ? 'btn-success' : ''}" data-toggle-dom="${d.id}" data-en="${d.enabled ? '1' : '0'}">${d.enabled ? 'Enabled' : 'Disabled'}</button></td>
                <td><button class="btn btn-xs btn-danger" data-del-dom="${d.id}">Delete</button></td>
              </tr>`).join('') : '<tr><td colspan="5" class="muted">No rules in this category.</td></tr>'}
          </tbody>
        </table>
      </div>`;

    el.querySelectorAll('[data-dom-tab]').forEach((b) => {
      b.onclick = () => { domTab = Number(b.dataset.domTab); v.domains(el); };
    });

    document.getElementById('dom-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const raw = document.getElementById('dom-input').value.trim();
        const wildcard = document.getElementById('dom-wildcard')?.checked || false;
        const gids = [...document.querySelectorAll('.dom-grp-chk:checked')].map((c) => Number(c.value));
        const comment = document.getElementById('dom-comment').value.trim();
        if (domTab >= 2) {
          await LQ.api('POST', '/api/domains', { type: domTab, domain: raw, comment, groups: gids.length ? gids : [0] });
        } else {
          const domains = raw.split(/[\r\n\s,]+/).filter(Boolean);
          await LQ.api('POST', '/api/domains', { type: domTab, domains, comment, wildcard, groups: gids.length ? gids : [0] });
        }
        LQ.toast('Domain rule(s) saved', 'success');
        if (wildcard) domTab = domTab === 0 ? 2 : 3;
        v.domains(el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };

    el.querySelectorAll('[data-toggle-dom]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('PUT', `/api/domains/${b.dataset.toggleDom}`, { enabled: b.dataset.en !== '1' });
        v.domains(el);
      };
    });
    el.querySelectorAll('[data-del-dom]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('DELETE', `/api/domains/${b.dataset.delDom}`);
        LQ.toast('Rule deleted', 'success');
        v.domains(el);
      };
    });
  };

  /* ==================== GitHub & Blocklists (Gravity & Antigravity) ==================== */
  v.lists = async function (el) {
    const [{ lists }, { groups }, { catalog }] = await Promise.all([
      LQ.api('GET', '/api/lists'),
      LQ.api('GET', '/api/groups'),
      LQ.api('GET', '/api/lists/catalog')
    ]);
    const groupMap = new Map(groups.map((g) => [g.id, g.name]));
    const statusLabel = (st) => {
      if (st === 1) return '<span class="pill pill-green">Synced OK</span>';
      if (st === 2) return '<span class="pill pill-blue">Cached (304)</span>';
      if (st === 3) return '<span class="pill pill-red">Fetch Error</span>';
      return '<span class="pill pill-amber">Pending Gravity</span>';
    };

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>GitHub &amp; Subscribed Blocklists</h2>
          <div class="page-sub">Subscribe to GitHub hosts, Adblock Plus, or domain lists — plus Antigravity subscribed allowlists</div>
        </div>
        <div class="row-gap">
          <button class="btn btn-sm" id="btn-gh-library">Browse GitHub Blocklists Library</button>
          <button class="btn btn-sm btn-primary" id="btn-run-gravity">Update Gravity Now</button>
        </div>
      </div>

      <div class="card">
        <h3 class="card-title" style="margin-bottom:8px;">Add GitHub or Custom List URL(s)</h3>
        <p class="small-text muted" style="margin-top:0;">Supports Hosts files, plain domain lists, and Adblock/AdGuard (<code>||domain^</code>). Standard <code>https://github.com/.../blob/...</code> links are automatically converted to <code>raw.githubusercontent.com</code>.</p>
        <form id="list-form" class="stack-sm">
          <div class="form-grid">
            <label class="field">List URL(s) — one per line
              <textarea id="list-urls" rows="2" required placeholder="https://github.com/StevenBlack/hosts/blob/master/hosts&#10;https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt"></textarea>
            </label>
            <div class="stack-sm">
              <label class="field">List Role
                <select id="list-type">
                  <option value="0">Blocklist (Gravity)</option>
                  <option value="1">Allowlist (Antigravity)</option>
                </select>
              </label>
              <label class="field">Comment / Name
                <input type="text" id="list-comment" placeholder="Optional label">
              </label>
            </div>
          </div>
          <div class="row-gap">
            <span class="small-text muted">Groups:</span>
            ${groups.map((g) => `<label class="inline-check small-text"><input type="checkbox" class="list-grp-chk" value="${g.id}" ${g.id === 0 ? 'checked' : ''}> ${LQ.esc(g.name)}</label>`).join('')}
            <button class="btn btn-primary btn-sm" type="submit" style="margin-left:auto;">Subscribe List(s)</button>
          </div>
        </form>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Role</th><th>List Address &amp; Comment</th><th>Domains</th><th>Status</th><th>Groups</th><th>Enabled</th><th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${lists.length ? lists.map((l) => `
              <tr>
                <td><span class="pill ${l.type === 1 ? 'pill-green' : 'pill-red'}">${l.type === 1 ? 'Allowlist' : 'Blocklist'}</span></td>
                <td>
                  <div><strong>${LQ.esc(l.comment || 'Subscribed List')}</strong></div>
                  <div class="mono small-text muted" style="word-break:break-all;">${LQ.esc(l.address)}</div>
                  ${l.last_error ? `<div class="small-text" style="color:var(--danger);">${LQ.esc(l.last_error)}</div>` : ''}
                </td>
                <td>
                  <strong>${LQ.fmtNum(l.number)}</strong>
                  <div class="small-text muted">${LQ.fmtNum(l.abp_entries)} ABP &bull; ${LQ.fmtNum(l.invalid_domains)} skipped</div>
                </td>
                <td>
                  ${statusLabel(l.status)}
                  <div class="small-text muted">${l.date_updated ? LQ.fmtRelTime(l.date_updated * 1000) : 'Never'}</div>
                </td>
                <td>${l.groups.map((gid) => `<span class="pill pill-blue">${LQ.esc(groupMap.get(gid) || gid)}</span>`).join(' ')}</td>
                <td><button class="btn btn-xs ${l.enabled ? 'btn-success' : ''}" data-toggle-list="${l.id}" data-en="${l.enabled ? '1' : '0'}">${l.enabled ? 'Enabled' : 'Disabled'}</button></td>
                <td><button class="btn btn-xs btn-danger" data-del-list="${l.id}">Delete</button></td>
              </tr>`).join('') : '<tr><td colspan="7" class="muted">No lists subscribed yet. Click "Browse GitHub Blocklists Library" to add recommended lists.</td></tr>'}
          </tbody>
        </table>
      </div>`;

    document.getElementById('list-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const addresses = document.getElementById('list-urls').value.split(/[\r\n]+/).map((s) => s.trim()).filter(Boolean);
        const type = Number(document.getElementById('list-type').value);
        const comment = document.getElementById('list-comment').value.trim();
        const gids = [...document.querySelectorAll('.list-grp-chk:checked')].map((c) => Number(c.value));
        await LQ.api('POST', '/api/lists', { addresses, type, comment, groups: gids.length ? gids : [0] });
        LQ.toast(`Subscribed ${addresses.length} list(s). Run Update Gravity to download domains.`, 'success');
        v.lists(el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };

    document.getElementById('btn-run-gravity').onclick = async () => {
      await LQ.api('POST', '/api/gravity/update', { force: true });
      LQ.navigate('gravity');
    };

    document.getElementById('btn-gh-library').onclick = () => {
      const catHtml = catalog.map((c) => `
        <div style="padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--surface-2);display:flex;justify-content:space-between;gap:12px;align-items:center;">
          <div>
            <div><strong>${LQ.esc(c.name)}</strong> <span class="pill ${c.type === 1 ? 'pill-green' : 'pill-blue'}">${LQ.esc(c.category)}</span></div>
            <div class="small-text muted">${LQ.esc(c.description)}</div>
            <div class="mono small-text muted" style="margin-top:3px;word-break:break-all;">${LQ.esc(c.url)}</div>
          </div>
          <button class="btn btn-sm ${c.subscribed ? 'btn-success' : 'btn-primary'} cat-sub-btn" data-url="${LQ.esc(c.url)}" data-type="${c.type}" data-name="${LQ.esc(c.name)}" ${c.subscribed ? 'disabled' : ''}>
            ${c.subscribed ? 'Subscribed' : 'Subscribe'}
          </button>
        </div>`).join('');

      LQ.openModal('Curated GitHub Blocklists & Allowlists Library', `<div class="stack-sm">${catHtml}</div>`, (body) => {
        body.querySelectorAll('.cat-sub-btn').forEach((btn) => {
          btn.onclick = async () => {
            try {
              await LQ.api('POST', '/api/lists', { address: btn.dataset.url, type: Number(btn.dataset.type), comment: btn.dataset.name });
              btn.textContent = 'Subscribed';
              btn.className = 'btn btn-sm btn-success';
              btn.disabled = true;
              LQ.toast(`Subscribed ${btn.dataset.name}`, 'success');
              v.lists(el);
            } catch (err) { LQ.toast(err.message, 'error'); }
          };
        });
      });
    };

    el.querySelectorAll('[data-toggle-list]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('PUT', `/api/lists/${b.dataset.toggleList}`, { enabled: b.dataset.en !== '1' });
        v.lists(el);
      };
    });
    el.querySelectorAll('[data-del-list]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('DELETE', `/api/lists/${b.dataset.delList}`);
        LQ.toast('List removed', 'success');
        v.lists(el);
      };
    });
  };

  /* ==================== Local DNS & CNAME ==================== */
  v['local-dns'] = async function (el) {
    const [{ records: dnsRecs }, { records: cnames }] = await Promise.all([
      LQ.api('GET', '/api/local-dns'),
      LQ.api('GET', '/api/local-cname')
    ]);

    el.innerHTML = `
      <div class="page-header">
        <div><h2>Local DNS &amp; CNAME Records</h2><div class="page-sub">Resolve local homelab hostnames without external lookups (auto-generates reverse PTR)</div></div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h3 class="card-title" style="margin-bottom:10px;">Local A / AAAA DNS Records</h3>
          <form id="ldns-form" class="form-grid" style="margin-bottom:12px;">
            <label class="field">Domain<input type="text" id="ldns-dom" required placeholder="nas.lan"></label>
            <label class="field">IP Address<input type="text" id="ldns-ip" required placeholder="192.168.1.20"></label>
            <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add Record</button></div>
          </form>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Domain</th><th>Type</th><th>IP</th><th></th></tr></thead>
              <tbody>
                ${dnsRecs.length ? dnsRecs.map((r) => `
                  <tr>
                    <td class="mono">${LQ.esc(r.domain)}</td>
                    <td><code>${LQ.esc(r.record_type)}</code></td>
                    <td class="mono">${LQ.esc(r.ip)}</td>
                    <td><button class="btn btn-xs btn-danger" data-del-ldns="${r.id}">Delete</button></td>
                  </tr>`).join('') : '<tr><td colspan="4" class="muted">No local DNS records.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <h3 class="card-title" style="margin-bottom:10px;">Local CNAME Records</h3>
          <form id="lcname-form" class="form-grid" style="margin-bottom:12px;">
            <label class="field">Domain Alias<input type="text" id="lc-dom" required placeholder="portainer.lan"></label>
            <label class="field">Target Domain<input type="text" id="lc-target" required placeholder="nas.lan"></label>
            <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add CNAME</button></div>
          </form>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Domain</th><th>Target</th><th></th></tr></thead>
              <tbody>
                ${cnames.length ? cnames.map((r) => `
                  <tr>
                    <td class="mono">${LQ.esc(r.domain)}</td>
                    <td class="mono">${LQ.esc(r.target)}</td>
                    <td><button class="btn btn-xs btn-danger" data-del-lc="${r.id}">Delete</button></td>
                  </tr>`).join('') : '<tr><td colspan="3" class="muted">No CNAME records.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>
      </div>`;

    document.getElementById('ldns-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/local-dns', {
          domain: document.getElementById('ldns-dom').value.trim(),
          ip: document.getElementById('ldns-ip').value.trim()
        });
        LQ.toast('Local DNS record added', 'success');
        v['local-dns'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    document.getElementById('lcname-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/local-cname', {
          domain: document.getElementById('lc-dom').value.trim(),
          target: document.getElementById('lc-target').value.trim()
        });
        LQ.toast('CNAME record added', 'success');
        v['local-dns'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    el.querySelectorAll('[data-del-ldns]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/local-dns/${b.dataset.delLdns}`); v['local-dns'](el); };
    });
    el.querySelectorAll('[data-del-lc]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/local-cname/${b.dataset.delLc}`); v['local-dns'](el); };
    });
  };

  /* ==================== DHCP Server & Leases ==================== */
  v.dhcp = async function (el) {
    const [{ settings }, { status, leases: activeLeases }, { leases: staticLeases }] = await Promise.all([
      LQ.api('GET', '/api/settings'),
      LQ.api('GET', '/api/dhcp/leases'),
      LQ.api('GET', '/api/dhcp/static')
    ]);
    const d = settings.dhcp || {};

    el.innerHTML = `
      <div class="page-header">
        <div><h2>DHCP Server &amp; Static Leases</h2><div class="page-sub">Optional dnsmasq DHCP-only server (runs with <code>port=0</code> so DNS remains handled by LQUID8)</div></div>
        <span class="pill ${status.running ? 'pill-green' : 'pill-amber'}">${status.running ? 'DHCP Running' : (d.enabled ? 'DHCP Stopped' : 'DHCP Disabled')}</span>
      </div>

      <div class="card">
        <h3 class="card-title" style="margin-bottom:10px;">DHCP Range Configuration</h3>
        <form id="dhcp-cfg-form" class="stack-md">
          <label class="inline-check"><input type="checkbox" id="dhcp-enabled" ${d.enabled ? 'checked' : ''}> Enable built-in DHCP server (disable your router's DHCP server before enabling)</label>
          <div class="form-grid">
            <label class="field">Range Start IP<input type="text" id="dhcp-start" value="${LQ.esc(d.start)}"></label>
            <label class="field">Range End IP<input type="text" id="dhcp-end" value="${LQ.esc(d.end)}"></label>
            <label class="field">Router / Gateway IP<input type="text" id="dhcp-router" value="${LQ.esc(d.router)}"></label>
            <label class="field">Lease Time<input type="text" id="dhcp-lease" value="${LQ.esc(d.leaseTime)}"></label>
            <label class="field">Domain Name<input type="text" id="dhcp-dom" value="${LQ.esc(d.domain)}"></label>
          </div>
          <label class="inline-check"><input type="checkbox" id="dhcp-rapid" ${d.rapidCommit ? 'checked' : ''}> Enable IPv4 Rapid Commit</label>
          <div><button class="btn btn-primary btn-sm" type="submit">Save DHCP Settings</button></div>
        </form>
      </div>

      <div class="grid-2">
        <div class="card">
          <h3 class="card-title" style="margin-bottom:10px;">Static DHCP Reservations</h3>
          <form id="dhcp-static-form" class="form-grid" style="margin-bottom:12px;">
            <label class="field">MAC Address<input type="text" id="sdhcp-mac" required placeholder="aa:bb:cc:dd:ee:ff"></label>
            <label class="field">IP Address<input type="text" id="sdhcp-ip" required placeholder="192.168.1.50"></label>
            <label class="field">Hostname<input type="text" id="sdhcp-host" placeholder="nas"></label>
            <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add Reservation</button></div>
          </form>
          <div class="table-wrap">
            <table>
              <thead><tr><th>MAC</th><th>IP</th><th>Hostname</th><th></th></tr></thead>
              <tbody>
                ${staticLeases.length ? staticLeases.map((l) => `
                  <tr>
                    <td class="mono small-text">${LQ.esc(l.mac)}</td>
                    <td class="mono">${LQ.esc(l.ip)}</td>
                    <td>${LQ.esc(l.hostname || '-')}</td>
                    <td><button class="btn btn-xs btn-danger" data-del-sdhcp="${l.id}">Delete</button></td>
                  </tr>`).join('') : '<tr><td colspan="4" class="muted">No static DHCP leases.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <h3 class="card-title" style="margin-bottom:10px;">Active DHCP Leases (${activeLeases.length})</h3>
          <div class="table-wrap">
            <table>
              <thead><tr><th>IP</th><th>MAC</th><th>Hostname</th><th>Expires</th></tr></thead>
              <tbody>
                ${activeLeases.length ? activeLeases.map((l) => `
                  <tr>
                    <td class="mono">${LQ.esc(l.ip)}</td>
                    <td class="mono small-text">${LQ.esc(l.mac)}</td>
                    <td>${LQ.esc(l.hostname || '-')}</td>
                    <td class="small-text muted">${LQ.fmtTime(l.expires_at)}</td>
                  </tr>`).join('') : '<tr><td colspan="4" class="muted">No active DHCP leases.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>
      </div>`;

    document.getElementById('dhcp-cfg-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('PATCH', '/api/settings', {
          dhcp: {
            enabled: document.getElementById('dhcp-enabled').checked,
            start: document.getElementById('dhcp-start').value.trim(),
            end: document.getElementById('dhcp-end').value.trim(),
            router: document.getElementById('dhcp-router').value.trim(),
            leaseTime: document.getElementById('dhcp-lease').value.trim(),
            domain: document.getElementById('dhcp-dom').value.trim(),
            rapidCommit: document.getElementById('dhcp-rapid').checked
          }
        });
        LQ.toast('DHCP settings saved', 'success');
        v.dhcp(el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };

    document.getElementById('dhcp-static-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/dhcp/static', {
          mac: document.getElementById('sdhcp-mac').value.trim(),
          ip: document.getElementById('sdhcp-ip').value.trim(),
          hostname: document.getElementById('sdhcp-host').value.trim()
        });
        LQ.toast('Static DHCP lease added', 'success');
        v.dhcp(el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };

    el.querySelectorAll('[data-del-sdhcp]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/dhcp/static/${b.dataset.delSdhcp}`); v.dhcp(el); };
    });
  };

  /* ==================== Update Gravity ==================== */
  let gravSource = null;
  v.gravity = async function (el) {
    if (gravSource) { gravSource.close(); gravSource = null; }
    const status = await LQ.api('GET', '/api/gravity/status');
    const auto = status.autoUpdate || { enabled: true, intervalHours: 24, autoSyncOnListChange: true, lastRun: null, nextRunAt: null };
    const freqChoices = [
      [6, 'Every 6 hours'],
      [12, 'Every 12 hours'],
      [24, 'Daily (Every 24 hours)'],
      [72, 'Every 3 days (72 hours)'],
      [168, 'Weekly (Every 7 days)']
    ];

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>Update Gravity Database</h2>
          <div class="page-sub">Automatic scheduled blocklist updates with on-demand manual rebuild</div>
        </div>
        <div class="row-gap">
          <span class="pill ${auto.enabled ? 'pill-green' : 'pill-amber'}">${auto.enabled ? 'Auto-Update Active' : 'Manual Only'}</span>
          <button class="btn btn-primary" id="grav-start-btn" ${status.running ? 'disabled' : ''}>${status.running ? 'Updating...' : 'Update Gravity Now (Manual)'}</button>
        </div>
      </div>

      <div class="card">
        <div class="card-header" style="margin-bottom:10px;">
          <h3 class="card-title">Automatic Gravity Update Schedule</h3>
          <div class="small-text muted">
            Last Update: <strong>${auto.lastRun ? LQ.fmtTime(auto.lastRun) : 'Not recorded yet'}</strong>
            &nbsp;&bull;&nbsp;
            Next Auto-Update: <strong>${auto.enabled && auto.nextRunAt ? LQ.fmtTime(auto.nextRunAt) : 'Disabled'}</strong>
          </div>
        </div>
        <form id="grav-auto-form" class="stack-sm">
          <div class="form-grid">
            <label class="inline-check"><input type="checkbox" id="grav-auto-en" ${auto.enabled ? 'checked' : ''}> Automatically update Gravity database on schedule</label>
            <label class="inline-check"><input type="checkbox" id="grav-auto-change" ${auto.autoSyncOnListChange !== false ? 'checked' : ''}> Auto-update whenever blocklists are added, toggled, or removed</label>
          </div>
          <div class="row-gap">
            <label class="field" style="max-width:260px;">Update Frequency
              <select id="grav-auto-freq">
                ${freqChoices.map(([hrs, lbl]) => `<option value="${hrs}" ${Number(auto.intervalHours) === hrs ? 'selected' : ''}>${lbl}</option>`).join('')}
              </select>
            </label>
            <div style="padding-top:18px;">
              <button class="btn btn-sm btn-primary" type="submit">Save Auto-Update Schedule</button>
            </div>
          </div>
        </form>
      </div>

      <div class="card stack-sm">
        <div class="card-header" style="margin-bottom:4px;">
          <h3 class="card-title">Live Gravity Sync Output</h3>
          <span class="small-text muted" id="grav-pct-lbl">${status.progress || 0}%</span>
        </div>
        <div class="progress-bar-bg"><div class="progress-bar-fill" id="grav-prog" style="width:${status.progress || 0}%;"></div></div>
        <div class="terminal-log" id="grav-log">${LQ.esc((status.logs || []).join('\n') || 'Ready. Gravity updates automatically on schedule, or click "Update Gravity Now (Manual)" anytime.')}</div>
      </div>`;

    document.getElementById('grav-auto-form').onsubmit = async (e) => {
      e.preventDefault();
      await LQ.api('PATCH', '/api/settings', {
        gravityAutoUpdate: {
          enabled: document.getElementById('grav-auto-en').checked,
          autoSyncOnListChange: document.getElementById('grav-auto-change').checked,
          intervalHours: Number(document.getElementById('grav-auto-freq').value) || 24
        }
      });
      LQ.toast('Automatic Gravity schedule saved', 'success');
      v.gravity(el);
    };

    const logBox = document.getElementById('grav-log');
    const progBar = document.getElementById('grav-prog');
    const pctLbl = document.getElementById('grav-pct-lbl');
    const startBtn = document.getElementById('grav-start-btn');

    const es = new EventSource('/api/gravity/stream');
    gravSource = es;
    es.addEventListener('progress', (evt) => {
      if (!document.getElementById('grav-log')) { es.close(); return; }
      const d = JSON.parse(evt.data);
      if (d.message) logBox.textContent += (logBox.textContent ? '\n' : '') + d.message;
      if (d.progress !== undefined) {
        progBar.style.width = `${d.progress}%`;
        if (pctLbl) pctLbl.textContent = `${d.progress}%`;
      }
      logBox.scrollTop = logBox.scrollHeight;
      if (d.type === 'done' || d.type === 'error') {
        startBtn.disabled = false;
        startBtn.textContent = 'Update Gravity Now (Manual)';
        LQ.refreshSummary();
      }
    });

    startBtn.onclick = async () => {
      startBtn.disabled = true;
      startBtn.textContent = 'Updating...';
      logBox.textContent = '';
      progBar.style.width = '5%';
      await LQ.api('POST', '/api/gravity/update', { force: true });
    };
  };

  /* ==================== Search Lists (pihole -q) ==================== */
  v.search = async function (el) {
    el.innerHTML = `
      <div class="page-header"><div><h2>Search Lists (pihole -q)</h2><div class="page-sub">Inspect which allowlists, denylists, regex rules, Antigravity, or Gravity lists match a domain</div></div></div>
      <div class="card">
        <form id="srch-form" class="row-gap" style="margin-bottom:14px;">
          <input type="text" id="srch-dom" required placeholder="e.g. ads.doubleclick.net" style="max-width:360px;">
          <button class="btn btn-primary" type="submit">Search Lists</button>
        </form>
        <div id="srch-out" class="muted small-text">Enter a domain above to trace exact, regex, Antigravity, and Gravity matches.</div>
      </div>`;

    document.getElementById('srch-form').onsubmit = async (e) => {
      e.preventDefault();
      const out = document.getElementById('srch-out');
      try {
        const res = await LQ.api('GET', `/api/search?domain=${encodeURIComponent(document.getElementById('srch-dom').value.trim())}`);
        if (res.matchCount === 0) {
          out.innerHTML = `<div class="info-banner">No matches found for <code>${LQ.esc(res.domain)}</code> in any active rule or list.</div>`;
          return;
        }
        out.innerHTML = `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Action</th><th>Source</th><th>Matched Pattern</th><th>List / Comment</th><th>Status</th></tr></thead>
              <tbody>
                ${res.matches.map((m) => `
                  <tr>
                    <td><span class="pill ${m.action === 'ALLOW' ? 'pill-green' : 'pill-red'}">${LQ.esc(m.action)}</span></td>
                    <td>${LQ.esc(m.source)}</td>
                    <td class="mono small-text">${LQ.esc(m.pattern)}</td>
                    <td class="small-text">${LQ.esc(m.comment || m.address || '-')}</td>
                    <td>${m.enabled ? '<span class="pill pill-green">Enabled</span>' : '<span class="pill">Disabled</span>'}</td>
                  </tr>`).join('')}
              </tbody>
            </table>
          </div>`;
      } catch (err) { out.innerHTML = `<div class="form-error">${LQ.esc(err.message)}</div>`; }
    };
  };

  /* ==================== Diagnostics & Interfaces ==================== */
  v.diagnostics = async function (el) {
    const { diagnostics } = await LQ.api('GET', '/api/diagnostics');
    el.innerHTML = `
      <div class="page-header"><div><h2>System &amp; DNS Diagnostics</h2><div class="page-sub">Pi-hole style warnings, upstream failures, rate-limit alerts, and bind status</div></div></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Time</th><th>Level</th><th>Type</th><th>Message</th><th></th></tr></thead>
          <tbody>
            ${diagnostics.length ? diagnostics.map((d) => `
              <tr>
                <td class="small-text muted">${LQ.fmtTime(d.timestamp)}</td>
                <td><span class="pill ${d.level === 'ERROR' ? 'pill-red' : 'pill-amber'}">${LQ.esc(d.level)}</span></td>
                <td><code>${LQ.esc(d.type)}</code></td>
                <td>${LQ.esc(d.message)}</td>
                <td><button class="btn btn-xs" data-res-diag="${d.id}">Dismiss</button></td>
              </tr>`).join('') : '<tr><td colspan="5" class="muted">No active diagnostic warnings. Everything looks healthy!</td></tr>'}
          </tbody>
        </table>
      </div>`;
    el.querySelectorAll('[data-res-diag]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/diagnostics/${b.dataset.resDiag}`); v.diagnostics(el); };
    });
  };

  v.interfaces = async function (el) {
    const { interfaces } = await LQ.api('GET', '/api/interfaces');
    el.innerHTML = `
      <div class="page-header"><div><h2>Host Network Interfaces</h2><div class="page-sub">Network adapters visible inside this container/host</div></div></div>
      <div class="stack-md">
        ${interfaces.map((iface) => `
          <div class="card">
            <h3 class="card-title mono" style="margin-bottom:8px;">${LQ.esc(iface.name)}</h3>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Family</th><th>Address</th><th>CIDR</th><th>MAC</th></tr></thead>
                <tbody>
                  ${iface.addresses.map((a) => `
                    <tr>
                      <td><code>${LQ.esc(a.family)}</code></td>
                      <td class="mono">${LQ.esc(a.address)}</td>
                      <td class="mono small-text">${LQ.esc(a.cidr || '-')}</td>
                      <td class="mono small-text">${LQ.esc(a.mac || '-')}</td>
                    </tr>`).join('')}
                </tbody>
              </table>
            </div>
          </div>`).join('')}
      </div>`;
  };

  /* ==================== Settings: DNS ==================== */
  v['settings-dns'] = async function (el) {
    const [{ settings }, { providers }] = await Promise.all([
      LQ.api('GET', '/api/settings'),
      LQ.api('GET', '/api/dns/providers')
    ]);
    const dns = settings.dns || {};
    const curUps = dns.upstreams || [];

    el.innerHTML = `
      <div class="page-header"><div><h2>DNS Settings</h2><div class="page-sub">Upstream DNS resolvers, Pi-hole blocking behavior, rate limiting, and conditional forwarding</div></div></div>
      <form id="sdns-form" class="stack-md">
        <div class="card">
          <h3 class="card-title" style="margin-bottom:10px;">Upstream DNS Providers</h3>
          <div class="table-wrap" style="margin-bottom:12px;">
            <table>
              <thead><tr><th>Provider</th><th>IPv4</th><th>IPv6</th><th>DoH / DoT (Encrypted)</th></tr></thead>
              <tbody>
                ${providers.map((p) => `
                  <tr>
                    <td><strong>${LQ.esc(p.name)}</strong></td>
                    <td>${p.v4.map((ip) => `<label class="inline-check small-text"><input type="checkbox" class="sdns-up" value="${LQ.esc(ip)}" ${curUps.includes(ip) ? 'checked' : ''}> <code>${LQ.esc(ip)}</code></label>`).join('<br>')}</td>
                    <td>${p.v6.map((ip) => `<label class="inline-check small-text"><input type="checkbox" class="sdns-up" value="${LQ.esc(ip)}" ${curUps.includes(ip) ? 'checked' : ''}> <code>${LQ.esc(ip)}</code></label>`).join('<br>') || '<span class="muted">-</span>'}</td>
                    <td>
                      ${(p.doh || []).map((u) => `<label class="inline-check small-text"><input type="checkbox" class="sdns-up" value="${LQ.esc(u)}" ${curUps.includes(u) ? 'checked' : ''}> DoH</label>`).join('<br>')}
                      ${(p.dot || []).map((u) => `<label class="inline-check small-text"><input type="checkbox" class="sdns-up" value="${LQ.esc(u)}" ${curUps.includes(u) ? 'checked' : ''}> DoT</label>`).join('<br>')}
                      ${!(p.doh?.length || p.dot?.length) ? '<span class="muted">-</span>' : ''}
                    </td>
                  </tr>`).join('')}
              </tbody>
            </table>
          </div>
          <label class="field">All Active Upstreams (one per line — supports IP, IP#port, or https:// DoH URL)
            <textarea id="sdns-custom" rows="3">${LQ.esc(curUps.join('\n'))}</textarea>
          </label>
        </div>

        <div class="card stack-md">
          <h3 class="card-title">Blocking &amp; Protocol Behavior</h3>
          <div class="form-grid">
            <label class="field">Blocking Mode
              <select id="sdns-mode">
                ${['NULL', 'NXDOMAIN', 'NODATA', 'IP', 'IP-NODATA-AAAA'].map((m) => `<option value="${m}" ${dns.blockingMode === m ? 'selected' : ''}>${m}</option>`).join('')}
              </select>
            </label>
            <label class="field">Local Domain Suffix
              <input type="text" id="sdns-locdom" value="${LQ.esc(dns.localDomain || 'lan')}">
            </label>
            <label class="field">Rate Limit (queries per client)
              <input type="number" id="sdns-rl-cnt" min="0" value="${Number(dns.rateLimit?.count ?? 1000)}">
            </label>
            <label class="field">Rate Limit Interval (seconds)
              <input type="number" id="sdns-rl-int" min="0" value="${Number(dns.rateLimit?.interval ?? 60)}">
            </label>
          </div>
          <div class="form-grid">
            <label class="inline-check"><input type="checkbox" id="sdns-cname" ${dns.cnameDeepInspect !== false ? 'checked' : ''}> CNAME Deep Inspection (block CNAME cloaking)</label>
            <label class="inline-check"><input type="checkbox" id="sdns-esni" ${dns.blockESNI !== false ? 'checked' : ''}> Block <code>_esni.*</code> subdomains</label>
            <label class="inline-check"><input type="checkbox" id="sdns-special" ${dns.specialDomains !== false ? 'checked' : ''}> Block Special Canary Domains (Apple Relay / Firefox DoH)</label>
            <label class="inline-check"><input type="checkbox" id="sdns-bogus" ${dns.bogusPriv !== false ? 'checked' : ''}> Never forward non-FQDN reverse lookups (bogusPriv)</label>
            <label class="inline-check"><input type="checkbox" id="sdns-domneed" ${dns.domainNeeded ? 'checked' : ''}> Never forward non-FQDN A/AAAA (domainNeeded)</label>
            <label class="inline-check"><input type="checkbox" id="sdns-expand" ${dns.expandHosts !== false ? 'checked' : ''}> Expand LAN hostnames with local domain suffix</label>
          </div>
          <label class="field">Conditional Forwarding Rules (<code>enabled,CIDR,routerIP,localDomain</code> — one per line)
            <textarea id="sdns-rev" rows="3" placeholder="true,192.168.1.0/24,192.168.1.1,lan">${LQ.esc((dns.revServers || []).map((r) => typeof r === 'string' ? r : `${r.enabled !== false},${r.cidr},${r.targetIp},${r.domain}`).join('\n'))}</textarea>
          </label>
          <div><button class="btn btn-primary" type="submit">Save DNS Settings</button></div>
        </div>
      </form>`;

    // Sync checkboxes with textarea
    el.querySelectorAll('.sdns-up').forEach((chk) => {
      chk.onchange = () => {
        const lines = document.getElementById('sdns-custom').value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        const val = chk.value;
        if (chk.checked && !lines.includes(val)) lines.push(val);
        else if (!chk.checked) {
          const idx = lines.indexOf(val);
          if (idx !== -1) lines.splice(idx, 1);
        }
        document.getElementById('sdns-custom').value = lines.join('\n');
      };
    });

    document.getElementById('sdns-form').onsubmit = async (e) => {
      e.preventDefault();
      const upstreams = document.getElementById('sdns-custom').value.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
      const revServers = document.getElementById('sdns-rev').value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      await LQ.api('PATCH', '/api/settings', {
        dns: {
          upstreams: upstreams.length ? upstreams : ['1.1.1.1'],
          blockingMode: document.getElementById('sdns-mode').value,
          localDomain: document.getElementById('sdns-locdom').value.trim() || 'lan',
          rateLimit: {
            count: Number(document.getElementById('sdns-rl-cnt').value) || 0,
            interval: Number(document.getElementById('sdns-rl-int').value) || 0
          },
          cnameDeepInspect: document.getElementById('sdns-cname').checked,
          blockESNI: document.getElementById('sdns-esni').checked,
          specialDomains: document.getElementById('sdns-special').checked,
          bogusPriv: document.getElementById('sdns-bogus').checked,
          domainNeeded: document.getElementById('sdns-domneed').checked,
          expandHosts: document.getElementById('sdns-expand').checked,
          revServers
        }
      });
      LQ.toast('DNS settings saved & cache invalidated', 'success');
      v['settings-dns'](el);
    };
  };

  /* ==================== Settings: Privacy, Theme & System ==================== */
  v['settings-privacy'] = async function (el) {
    const { settings } = await LQ.api('GET', '/api/settings');
    const curThemeId = LQ.state.auth.theme || settings.ui?.theme || 'dark';
    el.innerHTML = `
      <div class="page-header"><div><h2>Privacy, Theme &amp; System Controls</h2><div class="page-sub">Choose your UI theme, query privacy levels, Gravity auto-sync schedule, and maintenance actions</div></div></div>
      <div class="card stack-md">
        <h3 class="card-title">Theme &amp; Appearance</h3>
        <div class="row-gap">
          ${LQ.THEMES.map((t) => `
            <button class="btn ${t.id === curThemeId ? 'btn-primary' : ''}" data-settings-theme="${t.id}" type="button">
              <span class="theme-swatch" style="background:${t.swatch};"></span>
              <span>${LQ.esc(t.label)}</span>
              ${t.id === curThemeId ? '<span>&#10003;</span>' : ''}
            </button>`).join('')}
        </div>
      </div>
      <div class="grid-2">
        <form id="priv-form" class="card stack-md">
          <h3 class="card-title">Privacy &amp; Retention</h3>
          <label class="field">Query Log Privacy Level
            <select id="priv-lvl">
              <option value="0" ${settings.dns?.privacyLevel === 0 ? 'selected' : ''}>0 — Show everything (required for per-device query &amp; block tracking)</option>
              <option value="1" ${settings.dns?.privacyLevel === 1 ? 'selected' : ''}>1 — Hide domains</option>
              <option value="2" ${settings.dns?.privacyLevel === 2 ? 'selected' : ''}>2 — Hide domains and clients</option>
              <option value="3" ${settings.dns?.privacyLevel === 3 ? 'selected' : ''}>3 — Anonymous aggregate stats only</option>
            </select>
          </label>
          <label class="field">Query Log Retention (days)
            <input type="number" id="priv-days" min="1" max="3650" value="${Number(settings.dns?.maxDbDays ?? 30)}">
          </label>
          <label class="inline-check"><input type="checkbox" id="grav-auto" ${settings.gravityAutoUpdate?.enabled !== false ? 'checked' : ''}> Automatically update Gravity blocklists</label>
          <label class="field">Auto-Update Interval (hours)
            <input type="number" id="grav-hrs" min="1" value="${Number(settings.gravityAutoUpdate?.intervalHours ?? 168)}">
          </label>
          <div><button class="btn btn-primary" type="submit">Save Settings</button></div>
        </form>

        <div class="card stack-md">
          <h3 class="card-title">System Maintenance</h3>
          <button class="btn" id="sys-flush-cache">Flush DNS Cache</button>
          <button class="btn" id="sys-restart-dns">Restart DNS Server</button>
          <button class="btn btn-warning" id="sys-flush-queries">Flush Query Log History</button>
          <button class="btn btn-danger" id="sys-flush-devs">Clear Discovered LAN Devices</button>
        </div>
      </div>`;

    el.querySelectorAll('[data-settings-theme]').forEach((b) => {
      b.onclick = () => LQ.setTheme(b.dataset.settingsTheme);
    });

    document.getElementById('priv-form').onsubmit = async (e) => {
      e.preventDefault();
      await LQ.api('PATCH', '/api/settings', {
        dns: {
          privacyLevel: Number(document.getElementById('priv-lvl').value),
          maxDbDays: Number(document.getElementById('priv-days').value) || 30
        },
        gravityAutoUpdate: {
          enabled: document.getElementById('grav-auto').checked,
          intervalHours: Number(document.getElementById('grav-hrs').value) || 168
        }
      });
      LQ.toast('Privacy & schedule settings updated', 'success');
    };
    document.getElementById('sys-flush-cache').onclick = async () => { await LQ.api('POST', '/api/system/flush-cache', {}); LQ.toast('DNS cache flushed', 'success'); };
    document.getElementById('sys-restart-dns').onclick = async () => { await LQ.api('POST', '/api/system/restart-dns', {}); LQ.toast('DNS server restarted', 'success'); };
    document.getElementById('sys-flush-queries').onclick = async () => { await LQ.api('POST', '/api/system/flush-network', { mode: 'queries' }); LQ.toast('Query log flushed', 'success'); };
    document.getElementById('sys-flush-devs').onclick = async () => { await LQ.api('POST', '/api/system/flush-network', { mode: 'devices' }); LQ.toast('LAN device inventory cleared', 'success'); };
  };

  /* ==================== Settings: API Tokens & Users ==================== */
  v['settings-api'] = async function (el) {
    const isAdmin = LQ.isAdmin();
    const [tokRes, usrRes, totpSt, remoteRes] = await Promise.all([
      isAdmin ? LQ.api('GET', '/api/tokens') : Promise.resolve({ tokens: [] }),
      isAdmin ? LQ.api('GET', '/api/users') : Promise.resolve({ users: [] }),
      LQ.api('GET', '/api/auth/totp/status'),
      LQ.api('GET', '/api/remote-access').catch(() => ({ clients: [], activeCount: 0, adminCount: 0, standardCount: 0 }))
    ]);
    const tokens = tokRes.tokens || [];
    const users = usrRes.users || [];
    const remoteClients = remoteRes.clients || [];

    const roleLabel = (r) => (r === 'admin' ? 'Admin (Full Access)' : 'Standard User (Read-Only)');

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>Remote Access, API Tokens &amp; User Accounts</h2>
          <div class="page-sub">View connected remote devices, manage Admin &amp; Standard (Read-Only) accounts, and configure 2FA</div>
        </div>
        <button class="btn btn-sm" id="ra-refresh-btn" type="button">Refresh</button>
      </div>

      <div class="card stack-md">
        <div class="card-header" style="margin-bottom:0;">
          <div>
            <h3 class="card-title">Remote Access &amp; Connected Devices</h3>
            <div class="small-text muted">Web browsers, Android app clients, and API token devices active in the last 24 hours</div>
          </div>
          <div class="row-gap">
            <span class="pill pill-blue">${LQ.fmtNum(remoteRes.activeCount || 0)} Remote Devices</span>
            <span class="pill pill-purple">${LQ.fmtNum(remoteRes.adminCount || 0)} Admin</span>
            <span class="pill pill-amber">${LQ.fmtNum(remoteRes.standardCount || 0)} Standard (Read-Only)</span>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Device / Client</th><th>User</th><th>Access Level</th><th>IP Address</th><th>Auth</th><th>Last Active</th>${isAdmin ? '<th></th>' : ''}</tr></thead>
            <tbody>
              ${remoteClients.length ? remoteClients.map((c) => `
                <tr>
                  <td><strong>${LQ.esc(c.client_label)}</strong></td>
                  <td><strong>${LQ.esc(c.username)}</strong></td>
                  <td><span class="pill ${c.role === 'admin' ? 'pill-purple' : 'pill-amber'}">${LQ.esc(roleLabel(c.role))}</span></td>
                  <td class="mono small-text">${LQ.esc(c.ip)}</td>
                  <td class="small-text muted">${LQ.esc(c.auth_method === 'api_token' ? 'API Token' : 'Session')}</td>
                  <td class="small-text muted">${LQ.fmtRelTime(c.last_seen)}</td>
                  ${isAdmin ? `<td><button class="btn btn-xs btn-danger" data-disconnect-ra="${LQ.esc(c.key)}">Disconnect</button></td>` : ''}
                </tr>`).join('') : `<tr><td colspan="${isAdmin ? 7 : 6}" class="muted">No remote sessions recorded yet.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>

      <div class="grid-2">
        ${isAdmin ? `
          <div class="card stack-md">
            <h3 class="card-title">API Bearer Tokens</h3>
            <form id="tok-form" class="row-gap">
              <input type="text" id="tok-name" required placeholder="Token name (e.g. Android App / Home Assistant)" style="max-width:280px;">
              <button class="btn btn-primary btn-sm" type="submit">Create Token</button>
            </form>
            <div id="tok-reveal" class="info-banner hidden"></div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>Prefix</th><th>Last Used</th><th></th></tr></thead>
                <tbody>
                  ${tokens.length ? tokens.map((t) => `
                    <tr>
                      <td><strong>${LQ.esc(t.name)}</strong></td>
                      <td><code>${LQ.esc(t.prefix)}...</code></td>
                      <td class="small-text muted">${t.last_used_at ? LQ.fmtRelTime(t.last_used_at) : 'Never'}</td>
                      <td><button class="btn btn-xs btn-danger" data-del-tok="${t.id}">Revoke</button></td>
                    </tr>`).join('') : '<tr><td colspan="4" class="muted">No API tokens created.</td></tr>'}
                </tbody>
              </table>
            </div>
          </div>
        ` : `
          <div class="card stack-md">
            <h3 class="card-title">My Account Permissions</h3>
            <div class="row-gap">
              <span>Signed in as <strong>${LQ.esc(LQ.state.auth.user?.username || 'user')}</strong></span>
              <span class="pill pill-amber">Standard User (Read-Only View)</span>
            </div>
            <p class="small-text muted" style="margin:0;">Standard users can view live dashboards, query logs, LAN devices, and uptime monitors. Creating users, API tokens, and changing settings requires an Admin account.</p>
          </div>
        `}

        <div class="card stack-md">
          <h3 class="card-title">${isAdmin ? 'Users, Roles & Password' : 'My Password & 2FA'}</h3>
          <form id="pw-form" class="stack-sm">
            <div class="form-grid">
              <label class="field">Current Password<input type="password" id="pw-cur" required></label>
              <label class="field">New Password<input type="password" id="pw-new" required></label>
            </div>
            <div><button class="btn btn-sm" type="submit">Change My Password</button></div>
          </form>
          ${isAdmin ? `
            <hr style="border-color:var(--border);width:100%;">
            <form id="usr-form" class="form-grid">
              <label class="field">Username<input type="text" id="usr-name" required></label>
              <label class="field">Password<input type="password" id="usr-pass" required></label>
              <label class="field">Role
                <select id="usr-role">
                  <option value="admin">Admin (Full Access)</option>
                  <option value="viewer">Standard User (Read-Only View)</option>
                </select>
              </label>
              <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add User</button></div>
            </form>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Username</th><th>Role</th><th>2FA</th><th></th></tr></thead>
                <tbody>
                  ${users.map((u) => `
                    <tr>
                      <td><strong>${LQ.esc(u.username)}</strong></td>
                      <td>
                        ${u.id === LQ.state.auth.user?.id
                          ? `<span class="pill pill-purple">${LQ.esc(roleLabel(u.role))}</span>`
                          : `<select data-role-usr="${u.id}" style="min-width:170px;padding:4px 8px;font-size:12px;">
                              <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>Admin (Full Access)</option>
                              <option value="viewer" ${u.role !== 'admin' ? 'selected' : ''}>Standard (Read-Only)</option>
                            </select>`}
                      </td>
                      <td><span class="pill ${u.totp_enabled ? 'pill-green' : ''}">${u.totp_enabled ? 'TOTP On' : 'Off'}</span></td>
                      <td>${u.id === LQ.state.auth.user?.id ? '<span class="muted small-text">Current</span>' : `<button class="btn btn-xs btn-danger" data-del-usr="${u.id}">Delete</button>`}</td>
                    </tr>`).join('')}
                </tbody>
              </table>
            </div>
          ` : ''}
          ${totpSt.supported ? `
            <hr style="border-color:var(--border);width:100%;">
            <div class="stack-sm">
              <div class="row-gap" style="justify-content:space-between;">
                <strong>Two-Factor Authentication (TOTP Authenticator)</strong>
                <span class="pill ${totpSt.totp_enabled ? 'pill-green' : ''}">${totpSt.totp_enabled ? 'Enabled' : 'Disabled'}</span>
              </div>
              ${totpSt.totp_enabled
                ? `<div><button class="btn btn-sm btn-danger" id="totp-disable-btn" type="button">Disable 2FA</button></div>`
                : `<div><button class="btn btn-sm btn-primary" id="totp-setup-btn" type="button">Setup Authenticator App (2FA)</button></div><div id="totp-setup-box"></div>`}
            </div>
          ` : ''}
        </div>
      </div>`;

    document.getElementById('ra-refresh-btn').onclick = () => v['settings-api'](el);

    if (isAdmin) {
      el.querySelectorAll('[data-disconnect-ra]').forEach((b) => {
        b.onclick = async () => {
          await LQ.api('DELETE', `/api/remote-access/${b.dataset.disconnectRa}`);
          LQ.toast('Remote device disconnected', 'info');
          v['settings-api'](el);
        };
      });
      document.getElementById('tok-form').onsubmit = async (e) => {
        e.preventDefault();
        const created = await LQ.api('POST', '/api/tokens', { name: document.getElementById('tok-name').value.trim() });
        const box = document.getElementById('tok-reveal');
        box.innerHTML = `<strong>Copy your new API token now (it will not be shown again):</strong><br><code class="mono" style="word-break:break-all;">${LQ.esc(created.token)}</code>`;
        box.classList.remove('hidden');
        LQ.toast('API token created', 'success');
      };
      el.querySelectorAll('[data-del-tok]').forEach((b) => {
        b.onclick = async () => { await LQ.api('DELETE', `/api/tokens/${b.dataset.delTok}`); v['settings-api'](el); };
      });
      document.getElementById('usr-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          await LQ.api('POST', '/api/users', {
            username: document.getElementById('usr-name').value.trim(),
            password: document.getElementById('usr-pass').value,
            role: document.getElementById('usr-role').value
          });
          LQ.toast('User created', 'success');
          v['settings-api'](el);
        } catch (err) { LQ.toast(err.message, 'error'); }
      };
      el.querySelectorAll('[data-role-usr]').forEach((sel) => {
        sel.onchange = async () => {
          try {
            await LQ.api('PATCH', `/api/users/${sel.dataset.roleUsr}/role`, { role: sel.value });
            LQ.toast('User role updated', 'success');
            v['settings-api'](el);
          } catch (err) { LQ.toast(err.message, 'error'); }
        };
      });
      el.querySelectorAll('[data-del-usr]').forEach((b) => {
        b.onclick = async () => {
          try {
            await LQ.api('DELETE', `/api/users/${b.dataset.delUsr}`);
            v['settings-api'](el);
          } catch (err) { LQ.toast(err.message, 'error'); }
        };
      });
    }

    document.getElementById('pw-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/auth/password', {
          currentPassword: document.getElementById('pw-cur').value,
          newPassword: document.getElementById('pw-new').value
        });
        LQ.toast('Password updated', 'success');
        e.target.reset();
      } catch (err) { LQ.toast(err.message, 'error'); }
    };

    const totpDisBtn = document.getElementById('totp-disable-btn');
    if (totpDisBtn) {
      totpDisBtn.onclick = async () => {
        await LQ.api('POST', '/api/auth/totp/disable', {});
        LQ.toast('2FA disabled', 'info');
        v['settings-api'](el);
      };
    }

    const totpSetupBtn = document.getElementById('totp-setup-btn');
    if (totpSetupBtn) {
      totpSetupBtn.onclick = async () => {
        const { secret, otpauthUri } = await LQ.api('POST', '/api/auth/totp/setup', {});
        const box = document.getElementById('totp-setup-box');
        box.innerHTML = `
          <div class="info-banner stack-sm">
            <div>Add this key to Google Authenticator / Authy / 1Password:</div>
            <div><code class="mono">${LQ.esc(secret)}</code></div>
            <div class="small-text muted" style="word-break:break-all;">URI: ${LQ.esc(otpauthUri)}</div>
            <div class="row-gap">
              <input type="text" id="totp-verify-code" placeholder="6-digit code" maxlength="6" style="max-width:150px;">
              <button class="btn btn-sm btn-success" id="totp-confirm-btn" type="button">Verify &amp; Enable 2FA</button>
            </div>
          </div>`;
        document.getElementById('totp-confirm-btn').onclick = async () => {
          try {
            await LQ.api('POST', '/api/auth/totp/enable', {
              secret,
              code: document.getElementById('totp-verify-code').value.trim()
            });
            LQ.toast('2FA enabled!', 'success');
            v['settings-api'](el);
          } catch (err) { LQ.toast(err.message, 'error'); }
        };
      };
    }
  };

  /* ==================== Teleporter Backup & Restore ==================== */
  v.teleporter = async function (el) {
    const sections = [
      ['groups', 'Pi-hole Groups'],
      ['clients', 'Pi-hole Clients'],
      ['domains', 'Allow/Deny Domain Rules'],
      ['adlists', 'GitHub & Blocklists'],
      ['localDns', 'Local DNS Records'],
      ['localCnames', 'Local CNAME Records'],
      ['dhcpStaticLeases', 'DHCP Static Leases'],
      ['lanDevices', 'LAN Devices'],
      ['lanGroups', 'LAN Groups'],
      ['lanLocations', 'LAN Locations'],
      ['lanSnapshots', 'LAN Snapshots'],
      ['webhooks', 'Webhook Alerts'],
      ['settings', 'DNS / LAN / DHCP Settings']
    ];

    el.innerHTML = `
      <div class="page-header"><div><h2>Teleporter Backup &amp; Restore</h2><div class="page-sub">Export and restore all Pi-hole rules, GitHub lists, Local DNS, LAN devices, and webhooks</div></div></div>
      <div class="grid-2">
        <div class="card stack-md">
          <h3 class="card-title">Export Full Configuration</h3>
          <p class="muted">Downloads a portable JSON archive containing all Pi-hole and LAN configuration (passwords and API token secrets are excluded).</p>
          <div><a class="btn btn-primary" href="/api/teleporter/export" download>Download Teleporter Archive (.json)</a></div>
        </div>
        <form id="tp-form" class="card stack-md">
          <h3 class="card-title">Restore from Teleporter Archive</h3>
          <label class="field">Select Archive File (.json)
            <input type="file" id="tp-file" accept=".json,application/json" required>
          </label>
          <div class="form-grid">
            ${sections.map(([k, lbl]) => `<label class="inline-check small-text"><input type="checkbox" class="tp-sec" value="${k}" checked> ${LQ.esc(lbl)}</label>`).join('')}
          </div>
          <label class="inline-check"><input type="checkbox" id="tp-clear"> Replace existing entries in selected sections before importing</label>
          <div><button class="btn btn-primary" type="submit">Import Teleporter Archive</button></div>
        </form>
      </div>`;

    document.getElementById('tp-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const file = document.getElementById('tp-file').files[0];
        if (!file) return;
        const archive = JSON.parse(await file.text());
        const chosen = [...document.querySelectorAll('.tp-sec:checked')].map((c) => c.value);
        const clearExisting = document.getElementById('tp-clear').checked;
        const res = await LQ.api('POST', '/api/teleporter/import', { archive, sections: chosen, clearExisting });
        LQ.toast(`Teleporter restore complete! (${res.summary?.domains || 0} rules, ${res.summary?.adlists || 0} lists, ${res.summary?.lanDevices || 0} devices)`, 'success');
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
  };
})(window.LQ);
