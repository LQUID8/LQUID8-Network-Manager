'use strict';

(function (LQ) {
  const v = LQ.views;

  /* ==================== 1-Click App Blockers, Bedtime Schedules & SafeSearch ==================== */
  let selectedServiceGroup = 0;

  v['app-blockers'] = async function (el) {
    const [svcRes, schedRes, safeRes] = await Promise.all([
      LQ.api('GET', `/api/services?group_id=${selectedServiceGroup}`),
      LQ.api('GET', '/api/schedules'),
      LQ.api('GET', '/api/safesearch')
    ]);

    const groups = svcRes.groups || [];
    const groupMap = new Map(groups.map((g) => [g.id, g.name]));
    const blockedSet = new Set((svcRes.blocks || []).filter((b) => b.enabled).map((b) => b.service_id));
    const safeByGroup = new Map((safeRes.rules || []).map((r) => [r.group_id, r]));
    const dayNames = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

    // Group services by category
    const byCat = new Map();
    for (const s of svcRes.catalog || []) {
      if (!byCat.has(s.category)) byCat.set(s.category, []);
      byCat.get(s.category).push(s);
    }

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>App Blockers, Bedtime Schedules &amp; SafeSearch</h2>
          <div class="page-sub">1-click per-group service blocking, time-of-day focus/bedtime schedules, and SafeSearch enforcement</div>
        </div>
        <div class="row-gap">
          <label class="inline-check small-text">
            Target Pi-hole Group:
            <select id="svc-grp-sel" style="width:auto;min-width:140px;">
              ${groups.map((g) => `<option value="${g.id}" ${g.id === selectedServiceGroup ? 'selected' : ''}>${LQ.esc(g.name)}</option>`).join('')}
            </select>
          </label>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">1-Click Service / App Blockers (${LQ.esc(groupMap.get(selectedServiceGroup) || 'Default')})</h3>
          <span class="pill pill-red">${blockedSet.size} blocked</span>
        </div>
        <div class="stack-md">
          ${[...byCat.entries()].map(([cat, items]) => `
            <div>
              <div class="small-text muted" style="font-weight:700;text-transform:uppercase;margin-bottom:8px;">${LQ.esc(cat)}</div>
              <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:10px;">
                ${items.map((s) => {
                  const isBlk = blockedSet.has(s.id);
                  return `
                    <div style="padding:10px 12px;border:1px solid ${isBlk ? 'rgba(239,68,68,0.45)' : 'var(--border)'};border-radius:8px;background:${isBlk ? 'rgba(239,68,68,0.08)' : 'var(--surface-2)'};display:flex;align-items:center;justify-content:space-between;gap:8px;">
                      <div>
                        <strong>${LQ.esc(s.name)}</strong>
                        <div class="small-text muted">${s.domains.length} domains</div>
                      </div>
                      <button class="btn btn-xs ${isBlk ? 'btn-danger' : ''}" data-svc-toggle="${LQ.esc(s.id)}" data-blk="${isBlk ? '1' : '0'}">${isBlk ? 'Blocked' : 'Allowed'}</button>
                    </div>`;
                }).join('')}
              </div>
            </div>
          `).join('')}
        </div>
      </div>

      <div class="grid-2">
        <div class="card stack-md">
          <h3 class="card-title">Bedtime &amp; Focus Schedules</h3>
          <form id="sched-form" class="stack-sm">
            <div class="form-grid">
              <label class="field">Schedule Name<input type="text" id="sch-name" required placeholder="Kids Bedtime"></label>
              <label class="field">Pi-hole Group
                <select id="sch-grp">
                  ${groups.map((g) => `<option value="${g.id}" ${g.id === selectedServiceGroup ? 'selected' : ''}>${LQ.esc(g.name)}</option>`).join('')}
                </select>
              </label>
              <label class="field">Start Time<input type="text" id="sch-start" value="21:00" placeholder="21:00"></label>
              <label class="field">End Time<input type="text" id="sch-end" value="07:00" placeholder="07:00"></label>
            </div>
            <label class="field">Action Mode
              <select id="sch-mode">
                <option value="services">Block Selected Services (e.g. YouTube, TikTok, Roblox)</option>
                <option value="block_all">Block ALL DNS Queries (Full Internet Bedtime)</option>
              </select>
            </label>
            <div class="row-gap">
              <span class="small-text muted">Days:</span>
              ${dayNames.map((dn, idx) => `<label class="inline-check small-text"><input type="checkbox" class="sch-day" value="${idx}" checked> ${dn}</label>`).join('')}
            </div>
            <div class="row-gap" id="sch-svc-box">
              <span class="small-text muted">Services:</span>
              ${(svcRes.catalog || []).slice(0, 12).map((s) => `<label class="inline-check small-text"><input type="checkbox" class="sch-svc" value="${LQ.esc(s.id)}" ${['youtube', 'tiktok', 'roblox'].includes(s.id) ? 'checked' : ''}> ${LQ.esc(s.name)}</label>`).join('')}
            </div>
            <div><button class="btn btn-primary btn-sm" type="submit">Add Schedule</button></div>
          </form>

          <div class="table-wrap">
            <table>
              <thead><tr><th>Schedule</th><th>Group</th><th>Window</th><th>Status</th><th></th></tr></thead>
              <tbody>
                ${(schedRes.schedules || []).length ? schedRes.schedules.map((s) => `
                  <tr>
                    <td>
                      <strong>${LQ.esc(s.name)}</strong>
                      <div class="small-text muted">${s.mode === 'block_all' ? 'Block ALL DNS' : `Services: ${LQ.esc(s.service_ids.join(', ') || 'none')}`}</div>
                    </td>
                    <td><span class="pill pill-blue">${LQ.esc(groupMap.get(s.group_id) || s.group_id)}</span></td>
                    <td class="mono small-text">${LQ.esc(s.start_time)}–${LQ.esc(s.end_time)}</td>
                    <td>
                      ${s.active_now ? '<span class="pill pill-red">Active Now</span>' : `<button class="btn btn-xs ${s.enabled ? 'btn-success' : ''}" data-sch-tog="${s.id}" data-en="${s.enabled ? '1' : '0'}">${s.enabled ? 'Armed' : 'Paused'}</button>`}
                    </td>
                    <td><button class="btn btn-xs btn-danger" data-sch-del="${s.id}">Delete</button></td>
                  </tr>`).join('') : '<tr><td colspan="5" class="muted">No schedules configured.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card stack-md">
          <h3 class="card-title">SafeSearch &amp; YouTube Restricted Mode</h3>
          <p class="small-text muted" style="margin:0;">Enforces search-engine SafeSearch CNAME overrides per Pi-hole Group.</p>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Group</th><th>Google</th><th>Bing</th><th>DuckDuckGo</th><th>YouTube</th><th></th></tr></thead>
              <tbody>
                ${groups.map((g) => {
                  const r = safeByGroup.get(g.id) || { google: false, bing: false, duckduckgo: false, pixabay: false, youtube_mode: 'off' };
                  return `
                    <tr>
                      <td><strong>${LQ.esc(g.name)}</strong></td>
                      <td><input type="checkbox" class="ss-g" data-gid="${g.id}" ${r.google ? 'checked' : ''}></td>
                      <td><input type="checkbox" class="ss-b" data-gid="${g.id}" ${r.bing ? 'checked' : ''}></td>
                      <td><input type="checkbox" class="ss-d" data-gid="${g.id}" ${r.duckduckgo ? 'checked' : ''}></td>
                      <td>
                        <select class="ss-yt" data-gid="${g.id}" style="padding:4px 6px;font-size:12px;">
                          <option value="off" ${r.youtube_mode === 'off' ? 'selected' : ''}>Off</option>
                          <option value="moderate" ${r.youtube_mode === 'moderate' ? 'selected' : ''}>Moderate</option>
                          <option value="strict" ${r.youtube_mode === 'strict' ? 'selected' : ''}>Strict</option>
                        </select>
                      </td>
                      <td><button class="btn btn-xs btn-primary ss-save" data-gid="${g.id}">Save</button></td>
                    </tr>`;
                }).join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>`;

    document.getElementById('svc-grp-sel').onchange = (e) => {
      selectedServiceGroup = Number(e.target.value);
      v['app-blockers'](el);
    };

    el.querySelectorAll('[data-svc-toggle]').forEach((btn) => {
      btn.onclick = async () => {
        const nextBlk = btn.dataset.blk !== '1';
        await LQ.api('POST', '/api/services/toggle', {
          service_id: btn.dataset.svcToggle,
          group_id: selectedServiceGroup,
          enabled: nextBlk
        });
        LQ.toast(`${btn.dataset.svcToggle} ${nextBlk ? 'blocked' : 'allowed'}`, 'success');
        v['app-blockers'](el);
      };
    });

    document.getElementById('sch-mode').onchange = (e) => {
      document.getElementById('sch-svc-box').classList.toggle('hidden', e.target.value === 'block_all');
    };

    document.getElementById('sched-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/schedules', {
          name: document.getElementById('sch-name').value.trim(),
          group_id: Number(document.getElementById('sch-grp').value),
          start_time: document.getElementById('sch-start').value.trim(),
          end_time: document.getElementById('sch-end').value.trim(),
          mode: document.getElementById('sch-mode').value,
          days: [...document.querySelectorAll('.sch-day:checked')].map((c) => Number(c.value)),
          service_ids: [...document.querySelectorAll('.sch-svc:checked')].map((c) => c.value)
        });
        LQ.toast('Schedule saved', 'success');
        v['app-blockers'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };

    el.querySelectorAll('[data-sch-tog]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('PUT', `/api/schedules/${b.dataset.schTog}`, { enabled: b.dataset.en !== '1' });
        v['app-blockers'](el);
      };
    });
    el.querySelectorAll('[data-sch-del]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('DELETE', `/api/schedules/${b.dataset.schDel}`);
        LQ.toast('Schedule deleted', 'success');
        v['app-blockers'](el);
      };
    });

    el.querySelectorAll('.ss-save').forEach((btn) => {
      btn.onclick = async () => {
        const gid = Number(btn.dataset.gid);
        await LQ.api('POST', '/api/safesearch', {
          group_id: gid,
          google: el.querySelector(`.ss-g[data-gid="${gid}"]`).checked,
          bing: el.querySelector(`.ss-b[data-gid="${gid}"]`).checked,
          duckduckgo: el.querySelector(`.ss-d[data-gid="${gid}"]`).checked,
          youtube_mode: el.querySelector(`.ss-yt[data-gid="${gid}"]`).value
        });
        LQ.toast('SafeSearch settings saved', 'success');
      };
    });
  };

  /* ==================== Live Latency & Uptime Monitor (SmokePing-style) ==================== */
  function buildSparklineSvg(samples) {
    const w = 260, h = 44;
    if (!samples || samples.length < 2) {
      return `<svg width="${w}" height="${h}"><text x="4" y="26" fill="var(--muted)" font-size="11">Collecting samples...</text></svg>`;
    }
    const vals = samples.map((s) => (s.alive && s.rtt_ms !== null ? Number(s.rtt_ms) : 0));
    const maxVal = Math.max(5, ...vals);
    const pts = samples.map((s, idx) => {
      const x = (idx / (samples.length - 1)) * (w - 4) + 2;
      const y = s.alive ? (h - 4 - ((Number(s.rtt_ms || 0) / maxVal) * (h - 10))) : (h - 4);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(' ');
    const downBars = samples.map((s, idx) => {
      if (s.alive) return '';
      const x = (idx / (samples.length - 1)) * (w - 4) + 2;
      return `<line x1="${x.toFixed(1)}" y1="2" x2="${x.toFixed(1)}" y2="${h - 2}" stroke="#ef4444" stroke-width="2" opacity="0.7"/>`;
    }).join('');
    return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" style="display:block;">
      ${downBars}
      <polyline fill="none" stroke="#0ea5e9" stroke-width="2" points="${pts}" />
    </svg>`;
  }

  LQ.buildSparklineSvg = buildSparklineSvg;

  let uptimeStream = null;
  let hostStream = null;
  let uptimeTickTimer = null;

  function stopUptimeLive() {
    if (uptimeStream) { try { uptimeStream.close(); } catch { /* ignore */ } uptimeStream = null; }
    if (hostStream) { try { hostStream.close(); } catch { /* ignore */ } hostStream = null; }
    if (uptimeTickTimer) { clearInterval(uptimeTickTimer); uptimeTickTimer = null; }
  }

  LQ.drawDualLineChart = function (canvas, rows, seriesA, seriesB = null, fixedMax = null) {
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(280, rect.width || 560);
    const h = 190;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const cs = getComputedStyle(document.documentElement);
    const gridCol = cs.getPropertyValue('--border').trim() || '#26354d';
    const textCol = cs.getPropertyValue('--muted').trim() || '#8ea0b8';

    ctx.clearRect(0, 0, w, h);
    if (!rows || rows.length < 2) {
      ctx.fillStyle = textCol;
      ctx.font = '12.5px sans-serif';
      ctx.fillText('Collecting live samples...', 16, 40);
      return;
    }

    const padL = 44, padR = 12, padT = 14, padB = 24;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const allVals = [];
    rows.forEach((r) => {
      if (r[seriesA.key] !== null && r[seriesA.key] !== undefined) allVals.push(Number(r[seriesA.key]));
      if (seriesB && r[seriesB.key] !== null && r[seriesB.key] !== undefined) allVals.push(Number(r[seriesB.key]));
    });
    const maxVal = fixedMax || Math.max(5, ...(allVals.length ? allVals : [10]));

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
      const lbl = (maxVal * (1 - i / 4)).toFixed(maxVal >= 20 ? 0 : 1);
      ctx.fillText(`${lbl}${seriesA.unit || ''}`, 4, y + 4);
    }

    const drawSeries = (s) => {
      if (!s) return;
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 2;
      ctx.beginPath();
      let started = false;
      rows.forEach((r, idx) => {
        const raw = r[s.key];
        if (raw === null || raw === undefined) return;
        const x = padL + (idx / (rows.length - 1)) * plotW;
        const y = padT + plotH - ((Math.min(maxVal, Number(raw)) / maxVal) * plotH);
        if (!started) { ctx.moveTo(x, y); started = true; }
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    };

    drawSeries(seriesA);
    if (seriesB) drawSeries(seriesB);

    ctx.fillStyle = textCol;
    const first = rows[0];
    const last = rows[rows.length - 1];
    if (first?.ts) ctx.fillText(new Date(first.ts).toLocaleTimeString(), padL, h - 6);
    if (last?.ts) ctx.fillText(new Date(last.ts).toLocaleTimeString(), w - padR - 64, h - 6);
  };

  let uptimeTab = 'targets';

  v.uptime = async function (el) {
    stopUptimeLive();
    if (LQ.state.uptimeTab) {
      uptimeTab = LQ.state.uptimeTab;
      LQ.state.uptimeTab = null;
    }
    let liveEnabled = true;
    let latestTargets = (await LQ.api('GET', '/api/uptime?hours=24')).targets || [];
    let wanData = { incidents: [], openOutage: null, publicIp: '' };
    let dockerData = { available: true, containers: [] };
    let dnsBenchData = { results: [], fastest: null, checkedAt: null };
    let hostData = { current: null, history: [], diskWarnPct: 85 };
    let tailscaleData = { running: false, connected: false, backend_state: 'Unknown', tailnet_name: '', self: null, peer_count: 0, online_peers: 0, peers: [] };

    if (uptimeTab === 'wan') {
      wanData = await LQ.api('GET', '/api/monitor/wan-incidents').catch(() => wanData);
    } else if (uptimeTab === 'docker') {
      dockerData = await LQ.api('GET', '/api/monitor/docker').catch(() => dockerData);
    } else if (uptimeTab === 'dns') {
      dnsBenchData = await LQ.api('GET', '/api/monitor/dns-benchmark').catch(() => dnsBenchData);
    } else if (uptimeTab === 'host') {
      hostData = await LQ.api('GET', '/api/monitor/host').catch(() => hostData);
    } else if (uptimeTab === 'tailscale') {
      tailscaleData = await LQ.api('GET', '/api/lan/tailscale').catch(() => tailscaleData);
    }

    el.innerHTML = `
      <div class="page-header">
        <div>
          <div class="row-gap">
            <h2>Service &amp; Network Health Monitor</h2>
            <span class="pill pill-green" id="up-live-pill"><span class="dot dot-green"></span> Live (5s)</span>
          </div>
          <div class="page-sub">Live Ping/TCP services, WAN &amp; ISP outage timeline, Docker containers &amp; DNS resolver speed &bull; <span id="up-last-upd">Updated ${new Date().toLocaleTimeString()}</span></div>
        </div>
        <div class="row-gap">
          <button class="btn btn-sm" id="up-live-toggle" type="button">Pause Live</button>
          <button class="btn btn-sm btn-primary" id="up-probe-now" type="button">Refresh / Probe Now</button>
        </div>
      </div>

      <div class="filter-pills" style="margin-bottom:14px;">
        <button class="filter-pill ${uptimeTab === 'targets' ? 'active' : ''}" data-up-tab="targets" type="button">Ping &amp; TCP Services (${latestTargets.length})</button>
        <button class="filter-pill ${uptimeTab === 'host' ? 'active' : ''}" data-up-tab="host" type="button">Server &amp; Host (Live)</button>
        <button class="filter-pill ${uptimeTab === 'wan' ? 'active' : ''}" data-up-tab="wan" type="button">WAN &amp; ISP Timeline</button>
        <button class="filter-pill ${uptimeTab === 'docker' ? 'active' : ''}" data-up-tab="docker" type="button">Docker Containers</button>
        <button class="filter-pill ${uptimeTab === 'dns' ? 'active' : ''}" data-up-tab="dns" type="button">DNS Resolver Benchmark</button>
        <button class="filter-pill ${uptimeTab === 'tailscale' ? 'active' : ''}" data-up-tab="tailscale" type="button">Tailscale Mesh</button>
      </div>

      ${uptimeTab === 'host' ? `<div id="host-live-root" class="stack-md"></div>` : ''}
      ${uptimeTab === 'tailscale' ? `<div id="tailscale-live-root" class="stack-md"></div>` : ''}

      ${uptimeTab === 'targets' ? `
        <div class="card">
          <form id="up-add-form" class="form-grid">
            <label class="field">Target Name<input type="text" id="up-name" required placeholder="e.g. QNAP SMB, SSH Server, or Google WAN"></label>
            <label class="field">Host or IP<input type="text" id="up-host" required placeholder="192.168.68.65 or 8.8.8.8"></label>
            <label class="field">Category
              <select id="up-kind">
                <option value="lan">LAN Device / Service</option>
                <option value="wan">WAN / Internet</option>
              </select>
            </label>
            <label class="field">Probe Type
              <select id="up-probe-type">
                <option value="ping">ICMP Ping (Host)</option>
                <option value="tcp">TCP Port / Service</option>
              </select>
            </label>
            <label class="field hidden" id="up-port-wrap">TCP Port (1–65535)
              <input type="number" id="up-port" min="1" max="65535" placeholder="e.g. 445, 22, 3389, 443">
            </label>
            <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add Monitor Target</button></div>
          </form>
          <div class="row-gap small-text hidden" id="up-port-presets" style="margin-top:10px;">
            <span class="muted">Quick Ports:</span>
            <button class="btn btn-xs" type="button" data-port-preset="22" data-port-name="SSH">22 (SSH)</button>
            <button class="btn btn-xs" type="button" data-port-preset="80" data-port-name="HTTP">80 (HTTP)</button>
            <button class="btn btn-xs" type="button" data-port-preset="443" data-port-name="HTTPS">443 (HTTPS)</button>
            <button class="btn btn-xs" type="button" data-port-preset="445" data-port-name="SMB">445 (SMB)</button>
            <button class="btn btn-xs" type="button" data-port-preset="3389" data-port-name="RDP">3389 (RDP)</button>
            <button class="btn btn-xs" type="button" data-port-preset="5432" data-port-name="Postgres">5432 (Postgres)</button>
            <button class="btn btn-xs" type="button" data-port-preset="8080" data-port-name="WebUI">8080 (WebUI)</button>
          </div>
        </div>
        <div class="grid-2" id="up-targets-grid"></div>
      ` : ''}

      ${uptimeTab === 'wan' ? `
        <div class="card stack-md">
          <div class="card-header" style="margin-bottom:0;">
            <div>
              <h3 class="card-title">WAN &amp; ISP Incident Timeline</h3>
              <div class="small-text muted">Current Public IP: <code>${LQ.esc(wanData.publicIp || 'Detecting...')}</code> &bull; ${wanData.openOutage ? '<span style="color:var(--danger);font-weight:700;">OUTAGE IN PROGRESS</span>' : '<span style="color:var(--accent);font-weight:700;">WAN Online</span>'}</div>
            </div>
            <div class="row-gap">
              <button class="btn btn-sm btn-primary" id="wan-check-btn" type="button">Check WAN &amp; IP Now</button>
              <button class="btn btn-sm btn-danger" id="wan-clear-btn" type="button">Clear Timeline</button>
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Started</th><th>Type</th><th>Duration</th><th>Summary &amp; Traceroute</th></tr></thead>
              <tbody>
                ${(wanData.incidents || []).length ? wanData.incidents.map((inc) => `
                  <tr>
                    <td class="small-text muted">${LQ.fmtTime(inc.started_at)}</td>
                    <td><span class="pill ${inc.kind === 'outage' ? (inc.ended_at ? 'pill-amber' : 'pill-red') : 'pill-blue'}">${LQ.esc(inc.kind === 'outage' ? (inc.ended_at ? 'Outage' : 'Active Outage') : 'IP Change')}</span></td>
                    <td class="mono small-text">${inc.duration_sec !== null && inc.duration_sec !== undefined ? `${inc.duration_sec}s` : (inc.ended_at ? '-' : 'Ongoing')}</td>
                    <td>
                      <div class="small-text"><strong>${LQ.esc(inc.summary)}</strong></div>
                      ${inc.traceroute ? `<details style="margin-top:4px;"><summary class="small-text muted" style="cursor:pointer;">View Captured Traceroute</summary><pre class="terminal-log" style="margin-top:6px;max-height:180px;">${LQ.esc(inc.traceroute)}</pre></details>` : ''}
                    </td>
                  </tr>`).join('') : '<tr><td colspan="4" class="muted">No WAN outages or public IP changes recorded yet.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>
      ` : ''}

      ${uptimeTab === 'docker' ? `
        <div class="card stack-md">
          <div class="card-header" style="margin-bottom:0;">
            <div>
              <h3 class="card-title">Docker Container Health Monitor</h3>
              <div class="small-text muted">Live status, CPU, and RAM usage of containers on this Docker host</div>
            </div>
            <button class="btn btn-sm" id="doc-refresh-btn" type="button">Refresh Containers</button>
          </div>
          ${!dockerData.available ? `<div class="info-banner">${LQ.esc(dockerData.reason)}</div>` : `
            <div class="table-wrap">
              <table>
                <thead><tr><th>Container</th><th>Image</th><th>State</th><th>CPU %</th><th>Memory</th><th>Status</th></tr></thead>
                <tbody>
                  ${(dockerData.containers || []).length ? dockerData.containers.map((c) => `
                    <tr>
                      <td><strong>${LQ.esc(c.name)}</strong><div class="mono small-text muted">${LQ.esc(c.id)}</div></td>
                      <td class="mono small-text">${LQ.esc(c.image)}</td>
                      <td><span class="pill ${c.state === 'running' ? (c.health === 'unhealthy' ? 'pill-amber' : 'pill-green') : 'pill-red'}">${LQ.esc(c.health ? `${c.state} (${c.health})` : c.state)}</span></td>
                      <td class="mono small-text">${c.cpu_percent !== null ? c.cpu_percent + '%' : '-'}</td>
                      <td class="mono small-text">${c.mem_mb !== null ? `${c.mem_mb} MB` + (c.mem_limit_mb ? ` / ${c.mem_limit_mb} MB` : '') : '-'}</td>
                      <td class="small-text muted">${LQ.esc(c.status)}</td>
                    </tr>`).join('') : '<tr><td colspan="6" class="muted">No containers found.</td></tr>'}
                </tbody>
              </table>
            </div>`}
        </div>
      ` : ''}

      ${uptimeTab === 'dns' ? `
        <div class="card stack-md">
          <div class="card-header" style="margin-bottom:0;">
            <div>
              <h3 class="card-title">Upstream DNS Resolver Latency &amp; Health Benchmark</h3>
              <div class="small-text muted">${dnsBenchData.fastest ? `Fastest right now: <strong>${LQ.esc(dnsBenchData.fastest.name)} (${dnsBenchData.fastest.rtt_ms} ms)</strong>` : 'Run a live benchmark across public & local resolvers'}</div>
            </div>
            <button class="btn btn-sm btn-primary" id="dnsb-run-btn" type="button">Run Benchmark Now</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Resolver</th><th>Address</th><th>Status</th><th>Live RTT</th><th>Rolling Avg</th></tr></thead>
              <tbody>
                ${(dnsBenchData.results || []).length ? dnsBenchData.results.map((r, idx) => `
                  <tr>
                    <td><strong>${LQ.esc(r.name)}</strong> ${idx === 0 && r.ok ? '<span class="pill pill-green" style="margin-left:6px;">Fastest</span>' : ''}</td>
                    <td class="mono small-text">${LQ.esc(r.host)}:${r.port}</td>
                    <td><span class="pill ${r.ok ? 'pill-green' : 'pill-red'}">${r.ok ? 'OK' : LQ.esc(r.error || 'Fail')}</span></td>
                    <td class="mono" style="font-weight:700;color:${r.ok ? 'var(--primary)' : 'var(--danger)'};">${r.rtt_ms !== null ? r.rtt_ms + ' ms' : '-'}</td>
                    <td class="mono small-text muted">${r.avg_rtt_ms !== null ? r.avg_rtt_ms + ' ms' : '-'}</td>
                  </tr>`).join('') : '<tr><td colspan="5" class="muted">Benchmark results loading...</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>
      ` : ''}`;

    el.querySelectorAll('[data-up-tab]').forEach((b) => {
      b.onclick = () => {
        uptimeTab = b.dataset.upTab;
        v.uptime(el);
      };
    });

    function renderTargetsGrid(targets) {
      latestTargets = targets || [];
      const grid = document.getElementById('up-targets-grid');
      if (!grid || LQ.state.route !== 'uptime' || uptimeTab !== 'targets') return;
      grid.innerHTML = latestTargets.length ? latestTargets.map((t) => {
        const stPill = t.last_alive === null
          ? '<span class="pill">Pending</span>'
          : (t.last_alive ? `<span class="pill pill-green">UP &bull; ${t.last_rtt_ms ?? '-'} ms</span>` : '<span class="pill pill-red">DOWN</span>');
        const isTcp = t.probe_type === 'tcp' && t.port;
        const addrLabel = isTcp ? `${t.host}:${t.port}` : t.host;
        return `
          <div class="card stack-sm" style="margin-bottom:0;">
            <div class="card-header" style="margin-bottom:4px;">
              <div>
                <strong>${LQ.esc(t.name)}</strong>
                <span class="pill pill-blue" style="margin-left:6px;">${LQ.esc(t.kind.toUpperCase())}</span>
                ${isTcp ? `<span class="pill pill-purple" style="margin-left:4px;">TCP :${t.port}</span>` : ''}
                <div class="mono small-text muted">${LQ.esc(addrLabel)}</div>
              </div>
              <div class="row-gap">
                ${stPill}
                <button class="btn btn-xs btn-danger" data-del-up="${t.id}">Remove</button>
              </div>
            </div>
            <div>${buildSparklineSvg(t.history?.samples)}</div>
            <div class="row-gap small-text muted" style="justify-content:space-between;">
              <span>24h Uptime: <strong>${t.history?.uptime_percent !== null && t.history?.uptime_percent !== undefined ? t.history.uptime_percent + '%' : '-'}</strong></span>
              <span>Avg RTT: <strong>${t.history?.avg_rtt_ms !== null && t.history?.avg_rtt_ms !== undefined ? t.history.avg_rtt_ms + ' ms' : '-'}</strong></span>
              <span>Loss: <strong>${t.last_loss ?? 0}%</strong></span>
              <span data-up-checked="${t.id}">Checked: ${t.last_checked ? LQ.fmtRelTime(t.last_checked) : 'Never'}</span>
            </div>
          </div>`;
      }).join('') : '<div class="muted">No uptime targets configured yet.</div>';

      grid.querySelectorAll('[data-del-up]').forEach((b) => {
        b.onclick = async () => {
          await LQ.api('DELETE', `/api/uptime/targets/${b.dataset.delUp}`);
          const res = await LQ.api('GET', '/api/uptime?hours=24');
          renderTargetsGrid(res.targets || []);
        };
      });
    }

    if (uptimeTab === 'targets') {
      renderTargetsGrid(latestTargets);

      const probeTypeEl = document.getElementById('up-probe-type');
      const portWrapEl = document.getElementById('up-port-wrap');
      const presetsEl = document.getElementById('up-port-presets');
      const portInputEl = document.getElementById('up-port');
      probeTypeEl.onchange = () => {
        const isTcp = probeTypeEl.value === 'tcp';
        portWrapEl.classList.toggle('hidden', !isTcp);
        presetsEl.classList.toggle('hidden', !isTcp);
        portInputEl.required = isTcp;
      };
      presetsEl.querySelectorAll('[data-port-preset]').forEach((b) => {
        b.onclick = () => {
          portInputEl.value = b.dataset.portPreset;
          const nameEl = document.getElementById('up-name');
          if (nameEl && !nameEl.value.trim()) {
            nameEl.value = `${b.dataset.portName} Service`;
          }
        };
      });

      document.getElementById('up-add-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          const probeType = probeTypeEl.value;
          await LQ.api('POST', '/api/uptime/targets', {
            name: document.getElementById('up-name').value.trim(),
            host: document.getElementById('up-host').value.trim(),
            kind: document.getElementById('up-kind').value,
            probe_type: probeType,
            port: probeType === 'tcp' ? Number(portInputEl.value) : null
          });
          document.getElementById('up-name').value = '';
          document.getElementById('up-host').value = '';
          portInputEl.value = '';
          const res = await LQ.api('GET', '/api/uptime?hours=24');
          renderTargetsGrid(res.targets || []);
          LQ.toast('Target added and probed', 'success');
        } catch (err) { LQ.toast(err.message, 'error'); }
      };
    }

    function renderHostMonitor(hd) {
      const root = document.getElementById('host-live-root');
      if (!root || LQ.state.route !== 'uptime' || uptimeTab !== 'host') return;
      const c = hd?.current;
      const hist = hd?.history || [];
      if (!c) {
        root.innerHTML = '<div class="card muted">Collecting host telemetry...</div>';
        return;
      }

      if (!document.getElementById('host-cpu-val')) {
        root.innerHTML = `
          <div id="host-disk-warn" class="form-error hidden"></div>
          <div class="kpi-grid">
            <div class="kpi-card">
              <div class="kpi-label">CPU Load</div>
              <div class="kpi-value" id="host-cpu-val" style="color:var(--primary);">0%</div>
              <div class="kpi-foot" id="host-cpu-foot">Load avg: 0</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">RAM Usage</div>
              <div class="kpi-value" id="host-ram-val" style="color:var(--purple);">0%</div>
              <div class="kpi-foot" id="host-ram-foot">0 / 0 GB</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Disk Usage</div>
              <div class="kpi-value" id="host-disk-val" style="color:var(--accent);">0%</div>
              <div class="kpi-foot" id="host-disk-foot">0 GB free</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">CPU Temperature</div>
              <div class="kpi-value" id="host-temp-val" style="color:var(--warning);">-</div>
              <div class="kpi-foot" id="host-temp-foot">Thermal sensor</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Network (<span id="host-iface-lbl">${LQ.esc(c.iface)}</span>)</div>
              <div class="kpi-value" id="host-net-val" style="font-size:20px;">0 &darr; / 0 &uarr; <span style="font-size:12px;">Mbps</span></div>
              <div class="kpi-foot" id="host-net-foot">Live Rx / Tx throughput</div>
            </div>
          </div>
          <div class="grid-2">
            <div class="card" style="margin-bottom:0;">
              <div class="card-header">
                <h3 class="card-title">CPU &amp; RAM % (Live)</h3>
                <div class="row-gap small-text"><span class="pill pill-blue">CPU %</span><span class="pill pill-purple">RAM %</span></div>
              </div>
              <div class="chart-box"><canvas id="host-chart-cpu"></canvas></div>
            </div>
            <div class="card" style="margin-bottom:0;">
              <div class="card-header">
                <h3 class="card-title">Ethernet / Wi-Fi Throughput (Live)</h3>
                <div class="row-gap small-text"><span class="pill pill-blue">Rx Mbps</span><span class="pill pill-green">Tx Mbps</span></div>
              </div>
              <div class="chart-box"><canvas id="host-chart-net"></canvas></div>
            </div>
          </div>
          <div class="card">
            <div class="card-header">
              <h3 class="card-title">CPU Temperature (&deg;C) &amp; Storage</h3>
              <span class="small-text muted" id="host-sys-meta"></span>
            </div>
            <div class="chart-box"><canvas id="host-chart-temp"></canvas></div>
          </div>`;
      }

      const warnEl = document.getElementById('host-disk-warn');
      if (warnEl) {
        if (c.diskPct >= (hd.diskWarnPct || 85)) {
          warnEl.textContent = `Low Disk Space Warning: ${c.diskMount} is ${c.diskPct}% full (${c.diskAvailGb} GB free of ${c.diskTotalGb} GB).`;
          warnEl.classList.remove('hidden');
        } else {
          warnEl.classList.add('hidden');
        }
      }

      document.getElementById('host-cpu-val').textContent = `${c.cpuPct}%`;
      document.getElementById('host-cpu-foot').textContent = `1m: ${c.load1m} • 5m: ${c.load5m}`;
      document.getElementById('host-ram-val').textContent = `${c.ramPct}%`;
      document.getElementById('host-ram-foot').textContent = `${c.ramUsedGb} / ${c.ramTotalGb} GB`;
      const dEl = document.getElementById('host-disk-val');
      dEl.textContent = `${c.diskPct}%`;
      dEl.style.color = c.diskPct >= 95 ? 'var(--danger)' : (c.diskPct >= 85 ? 'var(--warning)' : 'var(--accent)');
      document.getElementById('host-disk-foot').textContent = `${c.diskAvailGb} GB free of ${c.diskTotalGb} GB (${c.diskMount})`;
      document.getElementById('host-temp-val').textContent = c.tempC !== null && c.tempC !== undefined ? `${c.tempC}°C` : 'N/A';
      document.getElementById('host-iface-lbl').textContent = c.iface || 'eth0';
      document.getElementById('host-net-val').innerHTML = `${c.rxMbps} &darr; / ${c.txMbps} &uarr; <span style="font-size:12px;">Mbps</span>`;
      const metaEl = document.getElementById('host-sys-meta');
      if (metaEl) metaEl.textContent = `Host: ${c.hostname} • Uptime: ${Math.floor((c.uptimeSec || 0) / 3600)}h ${Math.floor(((c.uptimeSec || 0) % 3600) / 60)}m`;

      LQ.drawDualLineChart(document.getElementById('host-chart-cpu'), hist, { key: 'cpuPct', color: '#0ea5e9', unit: '%' }, { key: 'ramPct', color: '#8b5cf6' }, 100);
      LQ.drawDualLineChart(document.getElementById('host-chart-net'), hist, { key: 'rxMbps', color: '#0ea5e9', unit: 'M' }, { key: 'txMbps', color: '#22c55e' });
      LQ.drawDualLineChart(document.getElementById('host-chart-temp'), hist, { key: 'tempC', color: '#f59e0b', unit: '°C' }, null, 100);
    }

    if (uptimeTab === 'host') {
      renderHostMonitor(hostData);
    }

    if (uptimeTab === 'wan') {
      document.getElementById('wan-check-btn').onclick = async () => {
        await LQ.api('POST', '/api/monitor/wan-incidents/check', {});
        LQ.toast('WAN & public IP check complete', 'success');
        v.uptime(el);
      };
      document.getElementById('wan-clear-btn').onclick = async () => {
        await LQ.api('DELETE', '/api/monitor/wan-incidents');
        v.uptime(el);
      };
    }

    if (uptimeTab === 'docker') {
      const dr = document.getElementById('doc-refresh-btn');
      if (dr) dr.onclick = () => v.uptime(el);
    }

    function renderTailscaleMesh(ts) {
      const root = document.getElementById('tailscale-live-root');
      if (!root || LQ.state.route !== 'uptime' || uptimeTab !== 'tailscale') return;
      const peers = Array.isArray(ts?.peers) ? ts.peers : [];
      const allNodes = ts?.self ? [ts.self, ...peers] : peers;
      const onlineCount = allNodes.filter((n) => n.online).length;

      if (!ts || !ts.running) {
        root.innerHTML = `
          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">Tailscale Mesh Status</h3>
                <div class="small-text muted">Backend State: <code>${LQ.esc(ts?.backend_state || 'Unavailable')}</code></div>
              </div>
              <span class="pill pill-red">Disconnected</span>
            </div>
            <div class="small-text muted">Tailscale daemon socket (<code>/var/run/tailscale/tailscaled.sock</code>) is not reachable or Tailscale is not running on this host.</div>
          </div>`;
        return;
      }

      root.innerHTML = `
        <div class="stats-grid" style="grid-template-columns:repeat(auto-fit,minmax(175px,1fr));">
          <div class="stat-card">
            <div class="stat-label">Tailnet</div>
            <div class="stat-value" style="font-size:1.05rem;">${LQ.esc(ts.tailnet_name || 'Connected')}</div>
            <div class="stat-sub"><span class="pill ${ts.connected ? 'pill-green' : 'pill-amber'}">${LQ.esc(ts.backend_state)}</span></div>
          </div>
          <div class="stat-card">
            <div class="stat-label">Mesh Devices Online</div>
            <div class="stat-value" style="color:${onlineCount > 0 ? 'var(--accent)' : 'var(--muted)'};">${onlineCount} / ${allNodes.length}</div>
            <div class="stat-sub">${peers.length} peer${peers.length === 1 ? '' : 's'} + this host</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">This Host (Self)</div>
            <div class="stat-value mono" style="font-size:1.05rem;">${LQ.esc(ts.self_ip || '-')}</div>
            <div class="stat-sub">${LQ.esc(ts.self_hostname || '-')} ${ts.self?.relay ? '&bull; Relay ' + LQ.esc(ts.self.relay) : ''}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">Daemon Version</div>
            <div class="stat-value" style="font-size:0.95rem;">${LQ.esc((ts.version || '-').split('-')[0])}</div>
            <div class="stat-sub">Source: ${LQ.esc(ts.source || 'socket')}</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Tailscale Mesh Devices (${allNodes.length})</h3>
              <div class="small-text muted">Live peer reachability, Direct vs DERP relay path, and traffic counters</div>
            </div>
            <span class="pill ${ts.connected ? 'pill-green' : 'pill-amber'}">${onlineCount} Online</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Status</th>
                  <th>Tailscale IP</th>
                  <th>OS</th>
                  <th>Connection</th>
                  <th>Rx / Tx</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                ${allNodes.length ? allNodes.map((n) => {
                  const statusPill = n.online
                    ? `<span class="pill pill-green">${n.active ? 'Active' : 'Online'}</span>`
                    : '<span class="pill">Offline</span>';
                  const connColor = !n.online ? 'var(--muted)' : (String(n.connection || '').startsWith('Direct') ? 'var(--accent)' : 'var(--info)');
                  return `
                    <tr>
                      <td>
                        <strong>${LQ.esc(n.hostname || 'unknown')}</strong>
                        ${n.is_self ? '<span class="pill pill-blue" style="margin-left:6px;">This Host</span>' : ''}
                        ${n.exit_node ? '<span class="pill pill-purple" style="margin-left:6px;">Exit Node</span>' : ''}
                        ${n.exit_node_option && !n.exit_node ? '<span class="pill" style="margin-left:6px;">Exit Capable</span>' : ''}
                        <div class="small-text muted mono">${LQ.esc(n.dns_name || '')}</div>
                      </td>
                      <td>${statusPill}</td>
                      <td class="mono small-text">
                        <div>${LQ.esc(n.ip || '-')}</div>
                        ${n.ipv6 ? `<div class="muted" style="font-size:11px;">${LQ.esc(n.ipv6)}</div>` : ''}
                      </td>
                      <td class="small-text">${LQ.esc(n.os || '-')}</td>
                      <td class="mono small-text" style="color:${connColor};">${LQ.esc(n.connection || '-')}</td>
                      <td class="mono small-text">${n.is_self ? '-' : `${Number(n.rx_mb || 0).toFixed(2)} / ${Number(n.tx_mb || 0).toFixed(2)} MB`}</td>
                      <td class="small-text muted">${n.online ? 'Now' : (n.last_seen ? LQ.fmtRelTime(n.last_seen) : '-')}</td>
                    </tr>`;
                }).join('') : '<tr><td colspan="7" class="muted">No Tailscale mesh peers found.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>`;
    }

    if (uptimeTab === 'dns') {
      document.getElementById('dnsb-run-btn').onclick = async (e) => {
        e.target.disabled = true;
        e.target.textContent = 'Benchmarking...';
        await LQ.api('POST', '/api/monitor/dns-benchmark/run', {});
        v.uptime(el);
      };
    }

    if (uptimeTab === 'tailscale') {
      renderTailscaleMesh(tailscaleData);
    }

    const startLive = () => {
      stopUptimeLive();
      if (uptimeTab === 'tailscale') {
        uptimeTickTimer = setInterval(async () => {
          if (LQ.state.route !== 'uptime' || uptimeTab !== 'tailscale' || !document.getElementById('tailscale-live-root')) {
            stopUptimeLive();
            return;
          }
          if (!liveEnabled) return;
          try {
            const latest = await LQ.api('GET', '/api/lan/tailscale');
            renderTailscaleMesh(latest);
            const updEl = document.getElementById('up-last-upd');
            if (updEl) updEl.textContent = `Updated ${new Date().toLocaleTimeString()}`;
          } catch { /* ignore */ }
        }, 5000);
        return;
      }
      if (uptimeTab === 'host') {
        try {
          hostStream = new EventSource('/api/monitor/host/stream');
          hostStream.addEventListener('host', (evt) => {
            if (LQ.state.route !== 'uptime' || uptimeTab !== 'host' || !document.getElementById('host-live-root')) {
              stopUptimeLive();
              return;
            }
            if (!liveEnabled) return;
            try {
              const payload = JSON.parse(evt.data);
              renderHostMonitor(payload);
              const updEl = document.getElementById('up-last-upd');
              if (updEl) updEl.textContent = `Updated ${new Date().toLocaleTimeString()}`;
            } catch { /* ignore */ }
          });
        } catch { /* ignore */ }
        return;
      }
      if (uptimeTab !== 'targets') return;
      try {
        uptimeStream = new EventSource('/api/uptime/stream?hours=24');
        uptimeStream.addEventListener('uptime', (evt) => {
          if (LQ.state.route !== 'uptime' || uptimeTab !== 'targets' || !document.getElementById('up-targets-grid')) {
            stopUptimeLive();
            return;
          }
          if (!liveEnabled) return;
          try {
            const payload = JSON.parse(evt.data);
            renderTargetsGrid(payload.targets || []);
            const updEl = document.getElementById('up-last-upd');
            if (updEl) updEl.textContent = `Updated ${new Date().toLocaleTimeString()}`;
          } catch { /* ignore */ }
        });
      } catch { /* ignore */ }

      uptimeTickTimer = setInterval(() => {
        if (LQ.state.route !== 'uptime' || uptimeTab !== 'targets' || !document.getElementById('up-targets-grid')) {
          stopUptimeLive();
          return;
        }
        latestTargets.forEach((t) => {
          const span = document.querySelector(`[data-up-checked="${t.id}"]`);
          if (span) span.textContent = `Checked: ${t.last_checked ? LQ.fmtRelTime(t.last_checked) : 'Never'}`;
        });
      }, 1000);
    };

    document.getElementById('up-live-toggle').onclick = () => {
      liveEnabled = !liveEnabled;
      const pill = document.getElementById('up-live-pill');
      const btn = document.getElementById('up-live-toggle');
      if (btn) btn.textContent = liveEnabled ? 'Pause Live' : 'Resume Live';
      if (pill) {
        pill.className = liveEnabled ? 'pill pill-green' : 'pill pill-amber';
        pill.innerHTML = liveEnabled
          ? '<span class="dot dot-green"></span> Live (5s)'
          : '<span class="dot dot-amber"></span> Paused';
      }
      if (liveEnabled) {
        startLive();
      } else {
        stopUptimeLive();
      }
    };

    document.getElementById('up-probe-now').onclick = async (e) => {
      e.target.disabled = true;
      e.target.textContent = 'Probing...';
      try {
        if (uptimeTab === 'targets') {
          await LQ.api('POST', '/api/uptime/probe', {});
          const res = await LQ.api('GET', '/api/uptime?hours=24');
          renderTargetsGrid(res.targets || []);
          const updEl = document.getElementById('up-last-upd');
          if (updEl) updEl.textContent = `Updated ${new Date().toLocaleTimeString()}`;
          LQ.toast('Latency probe complete', 'success');
        } else {
          await v.uptime(el);
        }
      } finally {
        e.target.disabled = false;
        e.target.textContent = 'Refresh / Probe Now';
      }
    };

    startLive();
  };

  /* ==================== Interactive Network Topology Map ==================== */
  let topoOnlineOnly = true;

  v.topology = async function (el) {
    const data = await LQ.api('GET', '/api/topology');
    const devices = (data.devices || []).filter((d) => !topoOnlineOnly || d.online);

    const w = 1100;
    const cols = Math.max(4, Math.min(8, Math.ceil(Math.sqrt(Math.max(1, devices.length) * 2))));
    const rows = Math.max(1, Math.ceil(devices.length / cols));
    const h = Math.max(460, 290 + rows * 95);

    const wanX = w / 2, wanY = 48;
    const gwX = w / 2, gwY = 135;
    const srvX = w / 2, srvY = 225;

    const lines = [
      `<line x1="${wanX}" y1="${wanY + 22}" x2="${gwX}" y2="${gwY - 22}" stroke="#0ea5e9" stroke-width="2" stroke-dasharray="5,4"/>`,
      `<line x1="${gwX}" y1="${gwY + 22}" x2="${srvX}" y2="${srvY - 22}" stroke="#22c55e" stroke-width="2.5"/>`
    ];

    const nodes = [];
    const colSpan = (w - 140) / Math.max(1, cols - 1);

    devices.forEach((d, idx) => {
      const r = Math.floor(idx / cols);
      const c = idx % cols;
      const x = cols === 1 ? w / 2 : (70 + c * colSpan);
      const y = 330 + r * 92;

      const strokeCol = !d.online ? '#64748b' : (d.risks?.length || d.block_percent_24h > 30 ? '#ef4444' : (d.unexpected ? '#f59e0b' : '#22c55e'));
      lines.push(`<line x1="${srvX}" y1="${srvY + 22}" x2="${x}" y2="${y - 20}" stroke="${strokeCol}" stroke-width="1.2" opacity="0.45"/>`);

      const shortName = (d.display_name || d.ip).slice(0, 15);
      nodes.push(`
        <g class="topo-node" data-id="${d.id}" style="cursor:pointer;">
          <rect x="${x - 58}" y="${y - 22}" width="116" height="44" rx="9" fill="var(--surface-2)" stroke="${strokeCol}" stroke-width="2"/>
          <text x="${x}" y="${y - 3}" text-anchor="middle" fill="var(--text)" font-size="11.5" font-weight="700">${LQ.esc(shortName)}</text>
          <text x="${x}" y="${y + 13}" text-anchor="middle" fill="var(--muted)" font-size="10" font-family="monospace">${LQ.esc(d.ip)}</text>
        </g>`);
    });

    const wanLatency = data.wanTarget?.last_rtt_ms ? `${data.wanTarget.last_rtt_ms}ms` : 'WAN';

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>Interactive Network Topology</h2>
          <div class="page-sub">Live visual map of WAN &rarr; Router &rarr; LQUID8 DNS &rarr; LAN Devices (click any device to inspect DNS queries &amp; blocks)</div>
        </div>
        <div class="row-gap">
          <label class="inline-check small-text"><input type="checkbox" id="topo-on" ${topoOnlineOnly ? 'checked' : ''}> Online devices only</label>
          <button class="btn btn-sm" id="topo-ref">Refresh</button>
        </div>
      </div>

      <div class="card" style="overflow-x:auto;">
        <div class="row-gap small-text" style="margin-bottom:10px;">
          <span class="pill pill-green">Online / Clean</span>
          <span class="pill pill-amber">Unexpected Device</span>
          <span class="pill pill-red">High Block % or Risk</span>
          <span class="pill">Offline</span>
          <span class="pill pill-purple">mDNS: ${data.passive?.mdnsRunning ? 'Active (' + data.passive.mdnsPacketsSeen + ' pkts)' : 'Off'}</span>
        </div>
        <svg viewBox="0 0 ${w} ${h}" style="width:100%;min-width:720px;height:auto;display:block;">
          ${lines.join('')}
          <g>
            <rect x="${wanX - 85}" y="${wanY - 22}" width="170" height="44" rx="10" fill="rgba(14,165,233,0.16)" stroke="#0ea5e9" stroke-width="2"/>
            <text x="${wanX}" y="${wanY - 2}" text-anchor="middle" fill="var(--text)" font-size="12.5" font-weight="700">Internet / WAN</text>
            <text x="${wanX}" y="${wanY + 13}" text-anchor="middle" fill="#38bdf8" font-size="10.5">${LQ.esc(wanLatency)}</text>
          </g>
          <g>
            <rect x="${gwX - 95}" y="${gwY - 22}" width="190" height="44" rx="10" fill="var(--surface-2)" stroke="#38bdf8" stroke-width="2"/>
            <text x="${gwX}" y="${gwY - 2}" text-anchor="middle" fill="var(--text)" font-size="12.5" font-weight="700">Router / Gateway</text>
            <text x="${gwX}" y="${gwY + 13}" text-anchor="middle" fill="var(--muted)" font-size="10.5" font-family="monospace">${LQ.esc(data.gatewayIp || 'Auto Gateway')}</text>
          </g>
          <g>
            <rect x="${srvX - 115}" y="${srvY - 22}" width="230" height="44" rx="10" fill="rgba(34,197,94,0.16)" stroke="#22c55e" stroke-width="2.5"/>
            <text x="${srvX}" y="${srvY - 2}" text-anchor="middle" fill="var(--text)" font-size="12.5" font-weight="800">LQUID8 Network Manager</text>
            <text x="${srvX}" y="${srvY + 13}" text-anchor="middle" fill="#4ade80" font-size="10.5" font-family="monospace">${LQ.esc(data.hostIp)} (${devices.length} shown)</text>
          </g>
          ${nodes.join('')}
        </svg>
      </div>`;

    document.getElementById('topo-on').onchange = (e) => { topoOnlineOnly = e.target.checked; v.topology(el); };
    document.getElementById('topo-ref').onclick = () => v.topology(el);
    el.querySelectorAll('.topo-node').forEach((g) => {
      g.onclick = () => LQ.openDeviceInspector(Number(g.dataset.id));
    });
  };

  /* ==================== DNS Security: Unbound, DoT & Bypass Guard ==================== */
  v['dns-security'] = async function (el) {
    const sec = await LQ.api('GET', '/api/security/bypass?hours=24');
    const ub = sec.unbound || {};

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>DNS Security, Unbound &amp; Bypass Guard</h2>
          <div class="page-sub">Local recursive Unbound DNSSEC resolver, DNS-over-TLS (DoT), and public DoH/DoT bypass detection</div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card stack-md">
          <div class="card-header" style="margin-bottom:0;">
            <h3 class="card-title">Built-In Local Unbound Recursive Resolver</h3>
            <span class="pill ${ub.running ? 'pill-green' : (ub.enabled ? 'pill-red' : '')}">${ub.running ? `Running (127.0.0.1:${ub.port})` : (ub.enabled ? 'Error' : 'Disabled')}</span>
          </div>
          <p class="small-text muted" style="margin:0;">Resolves DNS queries directly against root nameservers with QNAME minimization and DNSSEC validation — zero third-party upstream DNS providers see your history.</p>
          ${ub.error ? `<div class="form-error">${LQ.esc(ub.error)}</div>` : ''}
          <div>
            <button class="btn btn-sm ${ub.enabled ? 'btn-danger' : 'btn-primary'}" id="btn-toggle-unbound">
              ${ub.enabled ? 'Disable Local Unbound' : 'Enable Local Unbound Recursive Mode'}
            </button>
          </div>
        </div>

        <div class="card stack-md">
          <div class="card-header" style="margin-bottom:0;">
            <h3 class="card-title">Public DoH / DoT Bypass Protection</h3>
            <span class="pill ${sec.blockDohBypass ? 'pill-green' : 'pill-amber'}">${sec.blockDohBypass ? 'Blocking Active' : 'Monitor Only'}</span>
          </div>
          <p class="small-text muted" style="margin:0;">Monitors <strong>${sec.monitoredDomainCount}</strong> known public DoH/DoT &amp; Private Relay endpoints (<code>dns.google</code>, <code>cloudflare-dns.com</code>, <code>dns.quad9.net</code>, etc.) so browsers/apps cannot silently bypass LQUID8.</p>
          <div class="row-gap">
            <button class="btn btn-sm ${sec.blockDohBypass ? '' : 'btn-primary'}" id="btn-toggle-bypass">
              ${sec.blockDohBypass ? 'Switch to Monitor Only' : 'Block All Public DoH Bypass Domains'}
            </button>
            <button class="btn btn-sm btn-danger" id="btn-clear-bypass">Clear Events</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Detected DNS Bypass Attempts (Last 24h)</h3>
          <span class="small-text muted">${sec.events.length} client/domain entries</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Device / Client</th><th>Bypass Endpoint Queried</th><th>Hits</th><th>Action Taken</th><th>Last Seen</th></tr></thead>
            <tbody>
              ${sec.events.length ? sec.events.map((e) => `
                <tr class="${e.device_id ? 'clickable' : ''}" ${e.device_id ? `data-bp-dev="${e.device_id}"` : ''}>
                  <td><strong>${LQ.esc(e.device_name || e.client_ip)}</strong><div class="mono small-text muted">${LQ.esc(e.client_ip)}</div></td>
                  <td class="mono small-text">${LQ.esc(e.domain)}</td>
                  <td><strong>${LQ.fmtNum(e.hits)}</strong></td>
                  <td><span class="pill ${e.action === 'BLOCKED' ? 'pill-red' : 'pill-amber'}">${LQ.esc(e.action)}</span></td>
                  <td class="small-text muted">${LQ.fmtRelTime(e.last_seen)}</td>
                </tr>`).join('') : '<tr><td colspan="5" class="muted">No DNS bypass attempts detected in the last 24 hours.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`;

    document.getElementById('btn-toggle-unbound').onclick = async () => {
      await LQ.api('PATCH', '/api/settings', { dns: { unboundEnabled: !ub.enabled } });
      LQ.toast(!ub.enabled ? 'Local Unbound recursive resolver enabled!' : 'Local Unbound disabled', 'success');
      v['dns-security'](el);
    };

    document.getElementById('btn-toggle-bypass').onclick = async () => {
      await LQ.api('PATCH', '/api/settings', { dns: { blockDohBypass: !sec.blockDohBypass } });
      LQ.toast(!sec.blockDohBypass ? 'Blocking all public DoH bypass domains' : 'Bypass guard set to monitor-only', 'success');
      v['dns-security'](el);
    };

    document.getElementById('btn-clear-bypass').onclick = async () => {
      await LQ.api('DELETE', '/api/security/bypass');
      LQ.toast('Bypass log cleared', 'success');
      v['dns-security'](el);
    };

    el.querySelectorAll('[data-bp-dev]').forEach((row) => {
      row.onclick = () => LQ.openDeviceInspector(Number(row.dataset.bpDev));
    });
  };

  /* ==================== Speedtest.net & History ==================== */
  LQ.drawSpeedtestChart = drawSpeedtestChart;

  let stPollTimer = null;
  let stServersCache = [];
  let stSelectedServerId = null;

  function drawSpeedtestChart(canvas, history) {
    if (!canvas) return;
    const okRows = (history || []).filter((r) => r.status === 'ok').slice(0, 30).reverse();
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(300, rect.width || 640);
    const h = 210;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const cs = getComputedStyle(document.documentElement);
    const gridCol = cs.getPropertyValue('--border').trim() || '#26354d';
    const textCol = cs.getPropertyValue('--muted').trim() || '#8ea0b8';

    ctx.clearRect(0, 0, w, h);
    if (okRows.length === 0) {
      ctx.fillStyle = textCol;
      ctx.font = '13px sans-serif';
      ctx.fillText('No speedtest results recorded yet. Click "Run Speedtest Now" above.', 16, 42);
      return;
    }

    const padL = 48, padR = 14, padT = 16, padB = 26;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const maxMbps = Math.max(10, ...okRows.map((r) => Math.max(Number(r.download_mbps || 0), Number(r.upload_mbps || 0))));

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
      ctx.fillText(Math.round(maxMbps * (1 - i / 4)) + 'M', 4, y + 4);
    }

    const drawSeries = (key, color) => {
      ctx.strokeStyle = color;
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      okRows.forEach((r, idx) => {
        const x = okRows.length === 1 ? (padL + plotW / 2) : (padL + (idx / (okRows.length - 1)) * plotW);
        const y = padT + plotH - ((Number(r[key] || 0) / maxMbps) * plotH);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();

      ctx.fillStyle = color;
      okRows.forEach((r, idx) => {
        const x = okRows.length === 1 ? (padL + plotW / 2) : (padL + (idx / (okRows.length - 1)) * plotW);
        const y = padT + plotH - ((Number(r[key] || 0) / maxMbps) * plotH);
        ctx.beginPath();
        ctx.arc(x, y, 3.5, 0, Math.PI * 2);
        ctx.fill();
      });
    };

    drawSeries('download_mbps', '#0ea5e9');
    drawSeries('upload_mbps', '#22c55e');

    // Time labels
    ctx.fillStyle = textCol;
    const first = okRows[0];
    const last = okRows[okRows.length - 1];
    ctx.fillText(new Date(first.timestamp).toLocaleDateString(), padL, h - 6);
    if (okRows.length > 1) {
      const lbl = new Date(last.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      ctx.fillText(lbl, w - padR - 46, h - 6);
    }
  }

  v.speedtest = async function (el) {
    if (stPollTimer) { clearInterval(stPollTimer); stPollTimer = null; }
    const data = await LQ.api('GET', '/api/speedtest');
    const st = data.status || { running: false };
    const cfg = data.settings || { enabled: false, intervalHours: 6, serverId: '', lastRun: null };
    if (stSelectedServerId === null) stSelectedServerId = cfg.serverId || '';
    const latest = data.latest;
    const avg = data.averages || { download_mbps: 0, upload_mbps: 0, ping_ms: 0, count: 0 };
    const history = data.history || [];
    const fmtPing = (p) => (p !== null && p !== undefined && Number.isFinite(Number(p)) && Number(p) < 60000 ? `${Number(p)} ms` : '-');
    let serverFilter = '';

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>Speedtest.net &amp; Bandwidth History</h2>
          <div class="page-sub">Measure real-world ISP Download, Upload, and Ping via Speedtest.net and track historical performance</div>
        </div>
        <div class="row-gap">
          <button class="btn btn-primary btn-sm" id="st-run-btn" ${st.running ? 'disabled' : ''}>${st.running ? 'Running Speedtest...' : 'Run Speedtest Now'}</button>
          <a class="btn btn-sm" href="/api/export/speedtest?format=csv" download>Export CSV</a>
          <button class="btn btn-sm btn-danger" id="st-clear-btn">Clear History</button>
        </div>
      </div>

      ${st.running ? `<div class="info-banner" style="margin-bottom:14px;"><strong>Speedtest.net in progress...</strong> Testing download &amp; upload bandwidth (usually takes 15–30 seconds).</div>` : ''}

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">Latest Download</div>
          <div class="kpi-value" style="color:var(--primary);">${latest ? latest.download_mbps : '0'} <span style="font-size:15px;">Mbps</span></div>
          <div class="kpi-foot">${latest ? LQ.fmtRelTime(latest.timestamp) : 'No tests run yet'}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Latest Upload</div>
          <div class="kpi-value" style="color:var(--accent);">${latest ? latest.upload_mbps : '0'} <span style="font-size:15px;">Mbps</span></div>
          <div class="kpi-foot">${latest?.isp ? LQ.esc(latest.isp) : 'ISP'}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Latest Ping</div>
          <div class="kpi-value" style="color:var(--warning);">${latest && latest.ping_ms !== null && Number(latest.ping_ms) < 60000 ? latest.ping_ms : '-'} <span style="font-size:15px;">ms</span></div>
          <div class="kpi-foot">${latest?.server_name ? LQ.esc(latest.server_name) : 'Server'}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Historical Average (${avg.count} runs)</div>
          <div class="kpi-value" style="font-size:20px;">${avg.download_mbps} &darr; / ${avg.upload_mbps} &uarr; <span style="font-size:13px;">Mbps</span></div>
          <div class="kpi-foot">Avg Ping: ${fmtPing(avg.ping_ms)}</div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Speedtest History (Last 30 Runs)</h3>
          <div class="row-gap small-text">
            <span class="pill pill-blue">Download (Mbps)</span>
            <span class="pill pill-green">Upload (Mbps)</span>
          </div>
        </div>
        <div class="chart-box"><canvas id="st-chart"></canvas></div>
      </div>

      <div class="card">
        <div class="card-header" style="margin-bottom:10px;">
          <div>
            <h3 class="card-title">Server Selection &amp; Automatic Schedule</h3>
            <div class="small-text muted" id="st-geo-info">${window._stGeoInfo ? LQ.esc(window._stGeoInfo) : 'Detecting router region...'}</div>
          </div>
          <button class="btn btn-xs" id="st-load-srv">Load / Refresh Speedtest.net Servers</button>
        </div>
        <div class="form-grid" style="margin-bottom:12px;">
          <label class="field">Filter Servers (city, ISP, country)
            <input type="text" id="st-srv-filter" placeholder="e.g. Auckland, Spark, Wellington, NZ">
          </label>
          <label class="field">Speedtest Server
            <select id="st-srv-sel">
              <option value="">Auto (Nearest / Best Server)</option>
              ${stServersCache.map((s) => `<option value="${LQ.esc(s.id)}" ${stSelectedServerId === s.id ? 'selected' : ''}>${LQ.esc(s.name)} — ${LQ.esc(s.location)} [${LQ.esc(s.distance)}] (#${LQ.esc(s.id)})</option>`).join('')}
            </select>
          </label>
          <label class="field">Or Enter Custom Server ID (optional)
            <input type="text" id="st-srv-custom" value="${LQ.esc(stSelectedServerId)}" placeholder="Auto (leave blank) or e.g. 11327">
          </label>
        </div>
        <form id="st-cfg-form" class="row-gap">
          <label class="inline-check"><input type="checkbox" id="st-auto-en" ${cfg.enabled ? 'checked' : ''}> Automatically run Speedtest.net on schedule</label>
          <select id="st-auto-hrs" style="max-width:190px;">
            ${[[1, 'Every 1 hour'], [3, 'Every 3 hours'], [6, 'Every 6 hours'], [12, 'Every 12 hours'], [24, 'Daily (24 hours)']].map(([h, l]) => `<option value="${h}" ${Number(cfg.intervalHours) === h ? 'selected' : ''}>${l}</option>`).join('')}
          </select>
          <button class="btn btn-sm btn-primary" type="submit">Save Server &amp; Schedule</button>
        </form>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Time</th><th>Download</th><th>Upload</th><th>Ping</th><th>Server &amp; ISP</th><th>Trigger</th><th>Status</th><th></th></tr>
          </thead>
          <tbody>
            ${history.length ? history.map((r) => `
              <tr>
                <td class="small-text muted">${LQ.fmtTime(r.timestamp)}</td>
                <td><strong style="color:var(--primary);">${r.status === 'ok' ? r.download_mbps + ' Mbps' : '-'}</strong></td>
                <td><strong style="color:var(--accent);">${r.status === 'ok' ? r.upload_mbps + ' Mbps' : '-'}</strong></td>
                <td class="mono small-text">${fmtPing(r.ping_ms)}</td>
                <td>
                  <div class="small-text"><strong>${LQ.esc(r.server_name || '-')}</strong>${r.server_location ? ` (${LQ.esc(r.server_location)})` : ''}</div>
                  <div class="small-text muted">${LQ.esc(r.isp || '')}${r.external_ip ? ' &bull; ' + LQ.esc(r.external_ip) : ''}</div>
                  ${r.error ? `<div class="small-text" style="color:var(--danger);">${LQ.esc(r.error)}</div>` : ''}
                </td>
                <td><span class="pill">${LQ.esc(r.trigger)}</span></td>
                <td><span class="pill ${r.status === 'ok' ? 'pill-green' : 'pill-red'}">${LQ.esc(r.status)}</span></td>
                <td><button class="btn btn-xs btn-danger" data-del-st="${r.id}">Delete</button></td>
              </tr>`).join('') : '<tr><td colspan="8" class="muted">No speedtest history yet. Click "Run Speedtest Now" to measure your internet speed.</td></tr>'}
          </tbody>
        </table>
      </div>`;

    drawSpeedtestChart(document.getElementById('st-chart'), history);

    const srvSel = document.getElementById('st-srv-sel');
    const srvCustom = document.getElementById('st-srv-custom');
    const srvFilter = document.getElementById('st-srv-filter');

    function renderServerOptions() {
      if (!srvSel) return;
      const q = serverFilter.trim().toLowerCase();
      const filtered = q
        ? stServersCache.filter((s) => `${s.name} ${s.location} ${s.id}`.toLowerCase().includes(q))
        : stServersCache;
      srvSel.innerHTML = `<option value="">Auto (Nearest / Best Server)</option>` +
        filtered.map((s) => `<option value="${LQ.esc(s.id)}" ${stSelectedServerId === s.id ? 'selected' : ''}>${LQ.esc(s.name)} — ${LQ.esc(s.location)} [${LQ.esc(s.distance)}] (#${LQ.esc(s.id)})</option>`).join('');
    }

    function updateGeoLabel(geo, count) {
      const geoEl = document.getElementById('st-geo-info');
      const parts = [];
      if (geo?.ip) parts.push(`Router IP: ${geo.ip}`);
      if (geo?.countryName || geo?.countryCode) parts.push(geo.countryName || geo.countryCode);
      if (geo?.isp) parts.push(geo.isp);
      const txt = `${parts.length ? parts.join(' • ') + ' • ' : ''}${count} servers loaded (sorted nearest first)`;
      window._stGeoInfo = txt;
      if (geoEl) geoEl.textContent = txt;
    }

    srvFilter.oninput = () => {
      serverFilter = srvFilter.value;
      renderServerOptions();
    };
    srvSel.onchange = () => {
      stSelectedServerId = srvSel.value;
      srvCustom.value = srvSel.value;
    };
    srvCustom.oninput = () => {
      stSelectedServerId = srvCustom.value.trim();
    };

    document.getElementById('st-load-srv').onclick = async (e) => {
      const btn = e.target;
      btn.disabled = true;
      btn.textContent = 'Loading servers...';
      try {
        const res = await LQ.api('GET', '/api/speedtest/servers?refresh=true');
        stServersCache = res.servers || [];
        updateGeoLabel(res.geo, stServersCache.length);
        renderServerOptions();
        LQ.toast(`Loaded ${stServersCache.length} Speedtest.net servers`, 'success');
      } catch (err) {
        LQ.toast(err.message, 'error');
      } finally {
        btn.disabled = false;
        btn.textContent = 'Load / Refresh Speedtest.net Servers';
      }
    };

    if (stServersCache.length === 0) {
      LQ.api('GET', '/api/speedtest/servers').then((res) => {
        if (res.servers?.length && document.getElementById('st-srv-sel')) {
          stServersCache = res.servers;
          updateGeoLabel(res.geo, stServersCache.length);
          renderServerOptions();
        }
      }).catch(() => {});
    }

    document.getElementById('st-run-btn').onclick = async () => {
      const sid = document.getElementById('st-srv-custom').value.trim();
      await LQ.api('POST', '/api/speedtest/run', { serverId: sid });
      LQ.toast(sid ? `Speedtest.net started using server #${sid}...` : 'Speedtest.net started (auto server)...', 'info');
      v.speedtest(el);
    };

    document.getElementById('st-clear-btn').onclick = async () => {
      await LQ.api('DELETE', '/api/speedtest');
      LQ.toast('Speedtest history cleared', 'success');
      v.speedtest(el);
    };

    document.getElementById('st-cfg-form').onsubmit = async (e) => {
      e.preventDefault();
      const sid = document.getElementById('st-srv-custom').value.trim();
      await LQ.api('PATCH', '/api/settings', {
        speedtest: {
          enabled: document.getElementById('st-auto-en').checked,
          intervalHours: Number(document.getElementById('st-auto-hrs').value) || 6,
          serverId: sid
        }
      });
      LQ.toast('Speedtest server & schedule saved', 'success');
    };

    el.querySelectorAll('[data-del-st]').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('DELETE', `/api/speedtest/${b.dataset.delSt}`);
        v.speedtest(el);
      };
    });

    if (st.running) {
      stPollTimer = setInterval(async () => {
        if (LQ.state.route !== 'speedtest' || !document.getElementById('st-run-btn')) {
          clearInterval(stPollTimer);
          stPollTimer = null;
          return;
        }
        try {
          const cur = await LQ.api('GET', '/api/speedtest');
          if (!cur.status?.running) {
            clearInterval(stPollTimer);
            stPollTimer = null;
            LQ.toast('Speedtest.net complete!', 'success');
            if (LQ.state.route === 'speedtest') v.speedtest(el);
          }
        } catch {
          clearInterval(stPollTimer);
          stPollTimer = null;
        }
      }, 2000);
    }
  };
})(window.LQ);
