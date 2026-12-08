'use strict';

(function (LQ) {
  const v = LQ.views;

  let lanFilter = { status: 'all', search: '', type: '', group: '', location: '' };
  let scanPollTimer = null;

  /* ==================== LAN Devices (Network Inventory + DNS Fusion) ==================== */
  v['lan-devices'] = async function (el) {
    if (scanPollTimer) { clearInterval(scanPollTimer); scanPollTimer = null; }

    const data = await LQ.api('GET', '/api/lan/devices');
    const allDevs = data.devices || [];
    const types = data.types || [];
    const groups = data.groups || [];
    const locations = data.locations || [];
    const scan = data.scan || { running: false };

    const filtered = allDevs.filter((d) => {
      if (lanFilter.status === 'online' && !d.online) return false;
      if (lanFilter.status === 'offline' && d.online) return false;
      if (lanFilter.status === 'unexpected' && !d.unexpected) return false;
      if (lanFilter.status === 'missing' && !d.missing) return false;
      if (lanFilter.type && d.type !== lanFilter.type) return false;
      if (lanFilter.group && d.group !== lanFilter.group) return false;
      if (lanFilter.location && d.location !== lanFilter.location) return false;
      if (lanFilter.search) {
        const hay = `${d.display_name} ${d.hostname} ${d.ip} ${d.ipv6} ${d.mac} ${d.vendor} ${d.label} ${d.last_query_domain}`.toLowerCase();
        if (!hay.includes(lanFilter.search.toLowerCase())) return false;
      }
      return true;
    });

    const onlineCount = allDevs.filter((d) => d.online).length;
    const offlineCount = allDevs.length - onlineCount;
    const unexpCount = allDevs.filter((d) => d.unexpected).length;
    const missCount = allDevs.filter((d) => d.missing).length;

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>LAN Devices &amp; Per-Device DNS Activity</h2>
          <div class="page-sub">Live LAN device inventory merged with DNS queries and blocked domains</div>
        </div>
        <div class="row-gap">
          ${scan.running
            ? `<button class="btn btn-sm btn-danger" id="lan-cancel-scan">Cancel Scan (${scan.progress}%)</button>`
            : `<button class="btn btn-sm btn-primary" id="lan-start-scan">Scan Now</button>`}
          <button class="btn btn-sm" id="lan-mark-exp">Mark All Expected</button>
          <a class="btn btn-sm" href="/api/export/devices?format=csv" download>Export CSV</a>
          <a class="btn btn-sm" href="/api/lan/report" download>HTML Report</a>
        </div>
      </div>

      <div id="lan-scan-bar" class="card ${scan.running ? '' : 'hidden'}">
        <div class="row-gap" style="justify-content:space-between;margin-bottom:6px;">
          <strong id="lan-scan-phase">Scanning ${LQ.esc(scan.currentNetwork || 'LAN')}...</strong>
          <span class="small-text muted" id="lan-scan-pct">${scan.progress || 0}% (${scan.foundCount || 0} found)</span>
        </div>
        <div class="progress-bar-bg"><div class="progress-bar-fill" id="lan-scan-fill" style="width:${scan.progress || 0}%;"></div></div>
      </div>

      <div class="card">
        <div class="toolbar">
          <div class="filter-pills">
            <button class="filter-pill ${lanFilter.status === 'all' ? 'active' : ''}" data-lst="all">All (${allDevs.length})</button>
            <button class="filter-pill ${lanFilter.status === 'online' ? 'active' : ''}" data-lst="online">Online (${onlineCount})</button>
            <button class="filter-pill ${lanFilter.status === 'offline' ? 'active' : ''}" data-lst="offline">Offline (${offlineCount})</button>
            <button class="filter-pill ${lanFilter.status === 'unexpected' ? 'active' : ''}" data-lst="unexpected">Unexpected (${unexpCount})</button>
            <button class="filter-pill ${lanFilter.status === 'missing' ? 'active' : ''}" data-lst="missing">Missing (${missCount})</button>
          </div>
          <input type="text" id="lan-search" value="${LQ.esc(lanFilter.search)}" placeholder="Search device, IP, MAC, vendor, or last domain..." style="max-width:290px;">
          <select id="lan-flt-type" style="max-width:140px;">
            <option value="">All Types</option>
            ${types.map((t) => `<option value="${LQ.esc(t)}" ${lanFilter.type === t ? 'selected' : ''}>${LQ.esc(t)}</option>`).join('')}
          </select>
          <select id="lan-flt-grp" style="max-width:140px;">
            <option value="">All Groups</option>
            ${groups.map((g) => `<option value="${LQ.esc(g.name)}" ${lanFilter.group === g.name ? 'selected' : ''}>${LQ.esc(g.name)}</option>`).join('')}
          </select>
          <select id="lan-flt-loc" style="max-width:140px;">
            <option value="">All Locations</option>
            ${locations.map((l) => `<option value="${LQ.esc(l.name)}" ${lanFilter.location === l.name ? 'selected' : ''}>${LQ.esc(l.name)}</option>`).join('')}
          </select>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Status</th>
                <th>Device</th>
                <th>IP / IPv6 &amp; MAC</th>
                <th>Type / Group</th>
                <th>DNS Queries (24h)</th>
                <th>Blocked (24h)</th>
                <th>Last Queried Domain</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              ${filtered.length ? filtered.map((d) => {
                const statusBadge = d.online
                  ? `<span class="pill pill-green"><span class="dot dot-green"></span>Online</span>`
                  : `<span class="pill"><span class="dot dot-muted"></span>Offline</span>`;
                const extraBadge = d.missing
                  ? `<div style="margin-top:4px;"><span class="pill pill-red">Missing</span></div>`
                  : (d.unexpected ? `<div style="margin-top:4px;"><span class="pill pill-amber">Unexpected</span></div>` : '');
                return `
                  <tr class="clickable" data-dev-row="${d.id}">
                    <td>${statusBadge}${extraBadge}</td>
                    <td>
                      <div class="row-gap" style="gap:6px;">
                        <span class="pill pill-blue mono" style="padding:2px 6px;font-size:10.5px;">${LQ.esc(LQ.deviceBadgeIcon(d.type))}</span>
                        <strong>${LQ.esc(d.display_name)}</strong>
                        ${d.label ? `<span class="pill">${LQ.esc(d.label)}</span>` : ''}
                        ${d.bypass_pihole ? `<span class="pill pill-amber" title="Bypassing Pi-hole blocking">${d.custom_dns ? 'Bypass &rarr; ' + LQ.esc(d.custom_dns) : 'Pi-hole Bypass'}</span>` : (d.custom_dns ? `<span class="pill pill-blue" title="Custom upstream DNS">DNS: ${LQ.esc(d.custom_dns)}</span>` : '')}
                        ${d.web_ui ? `<a href="http://${LQ.esc(d.ip)}" target="_blank" rel="noopener noreferrer" class="pill pill-purple" onclick="event.stopPropagation()">WebUI</a>` : ''}
                        ${(d.risks && d.risks.length) ? `<span class="pill pill-red" title="${LQ.esc(d.risks.join('; '))}">${d.risks.length} Risk</span>` : ''}
                      </div>
                      <div class="small-text muted">${LQ.esc(d.vendor || 'Unknown vendor')} &bull; seen ${LQ.fmtRelTime(d.last_seen)}</div>
                    </td>
                    <td>
                      <div class="mono small-text"><strong>${LQ.esc(d.ip)}</strong></div>
                      ${d.ipv6 ? `<div class="mono small-text muted">${LQ.esc(d.ipv6)}</div>` : ''}
                      <div class="mono small-text muted">${LQ.esc(d.mac || 'No MAC')}</div>
                    </td>
                    <td>
                      <div>${LQ.esc(d.type || 'Unclassified')}</div>
                      <div class="small-text muted">${LQ.esc(d.group || '-')} ${d.location ? '/ ' + LQ.esc(d.location) : ''}</div>
                    </td>
                    <td><strong>${LQ.fmtNum(d.total_queries_24h)}</strong></td>
                    <td>
                      <span style="color:${d.blocked_queries_24h > 0 ? 'var(--danger)' : 'var(--muted)'};font-weight:700;">${LQ.fmtNum(d.blocked_queries_24h)}</span>
                      <span class="small-text muted">(${Number(d.block_percent_24h || 0)}%)</span>
                    </td>
                    <td class="mono small-text" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
                      ${d.last_query_domain ? LQ.esc(d.last_query_domain) : '<span class="muted">-</span>'}
                    </td>
                    <td>
                      <button class="btn btn-xs btn-primary" data-inspect-btn="${d.id}" type="button">Inspect</button>
                    </td>
                  </tr>`;
              }).join('') : '<tr><td colspan="8" class="muted">No LAN devices match the current filters. Click "Scan Now" to discover devices.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`;

    el.querySelectorAll('[data-lst]').forEach((b) => {
      b.onclick = () => { lanFilter.status = b.dataset.lst; v['lan-devices'](el); };
    });
    document.getElementById('lan-search').oninput = (e) => {
      lanFilter.search = e.target.value;
      clearTimeout(window._lanSearchDeb);
      window._lanSearchDeb = setTimeout(() => v['lan-devices'](el), 180);
    };
    document.getElementById('lan-flt-type').onchange = (e) => { lanFilter.type = e.target.value; v['lan-devices'](el); };
    document.getElementById('lan-flt-grp').onchange = (e) => { lanFilter.group = e.target.value; v['lan-devices'](el); };
    document.getElementById('lan-flt-loc').onchange = (e) => { lanFilter.location = e.target.value; v['lan-devices'](el); };

    const startScanBtn = document.getElementById('lan-start-scan');
    if (startScanBtn) {
      startScanBtn.onclick = async () => {
        await LQ.api('POST', '/api/lan/scan', {});
        LQ.toast('LAN scan started', 'info');
        v['lan-devices'](el);
      };
    }
    const cancelScanBtn = document.getElementById('lan-cancel-scan');
    if (cancelScanBtn) {
      cancelScanBtn.onclick = async () => {
        await LQ.api('POST', '/api/lan/scan/cancel', {});
        LQ.toast('Cancelling scan...', 'info');
      };
    }

    if (scan.running) {
      scanPollTimer = setInterval(async () => {
        if (LQ.state.route !== 'lan-devices' || !document.getElementById('lan-scan-bar')) {
          clearInterval(scanPollTimer);
          scanPollTimer = null;
          return;
        }
        try {
          const p = await LQ.api('GET', '/api/lan/scan/progress');
          const fill = document.getElementById('lan-scan-fill');
          const pct = document.getElementById('lan-scan-pct');
          const phase = document.getElementById('lan-scan-phase');
          if (fill) fill.style.width = `${p.progress || 0}%`;
          if (pct) pct.textContent = `${p.progress || 0}% (${p.foundCount || 0} found)`;
          if (phase) phase.textContent = `Scanning (${p.phase}): ${p.currentNetwork || ''}`;
          if (!p.running) {
            clearInterval(scanPollTimer);
            scanPollTimer = null;
            LQ.refreshSummary();
            if (LQ.state.route === 'lan-devices') v['lan-devices'](el);
          }
        } catch {
          clearInterval(scanPollTimer);
          scanPollTimer = null;
        }
      }, 900);
    }

    document.getElementById('lan-mark-exp').onclick = async () => {
      await LQ.api('POST', '/api/lan/devices/mark-all-expected', { expected: true });
      LQ.toast('All known devices marked as expected', 'success');
      v['lan-devices'](el);
    };

    el.querySelectorAll('[data-dev-row]').forEach((row) => {
      row.onclick = () => LQ.openDeviceInspector(Number(row.dataset.devRow));
    });
    el.querySelectorAll('[data-inspect-btn]').forEach((btn) => {
      btn.onclick = (e) => {
        e.stopPropagation();
        LQ.openDeviceInspector(Number(btn.dataset.inspectBtn));
      };
    });
  };

  /* ==================== Slide-Over Device Inspector Drawer ==================== */
  LQ.openDeviceInspector = async function (deviceId, tab = null) {
    LQ.state.inspectorDeviceId = deviceId;
    if (tab) LQ.state.inspectorTab = tab;
    const activeTab = LQ.state.inspectorTab || 'details';

    const [dev, { groups: piholeGroups }, { groups: lanGroups }, { locations }, { settings }] = await Promise.all([
      LQ.api('GET', `/api/lan/devices/${deviceId}`),
      LQ.api('GET', '/api/groups'),
      LQ.api('GET', '/api/lan/groups'),
      LQ.api('GET', '/api/lan/locations'),
      LQ.api('GET', '/api/settings')
    ]);

    const drawerRoot = document.getElementById('drawer-root');
    drawerRoot.innerHTML = `
      <div class="drawer-backdrop" id="insp-bg">
        <div class="drawer-panel">
          <div class="drawer-header">
            <div>
              <div class="row-gap">
                <strong>${LQ.esc(dev.display_name)}</strong>
                <span class="pill ${dev.online ? 'pill-green' : ''}">${dev.online ? 'Online' : 'Offline'}</span>
                ${dev.unexpected ? '<span class="pill pill-amber">Unexpected</span>' : ''}
                ${dev.missing ? '<span class="pill pill-red">Missing</span>' : ''}
              </div>
              <div class="small-text muted mono">${LQ.esc(dev.ip)}${dev.mac ? ' &bull; ' + LQ.esc(dev.mac) : ''}${dev.vendor ? ' &bull; ' + LQ.esc(dev.vendor) : ''}</div>
            </div>
            <button class="btn btn-sm btn-ghost" id="insp-close" type="button">Close</button>
          </div>
          <div class="drawer-tabs">
            <button class="drawer-tab ${activeTab === 'details' ? 'active' : ''}" data-itab="details">Details &amp; Rules</button>
            <button class="drawer-tab ${activeTab === 'queries' ? 'active' : ''}" data-itab="queries">DNS Queries (${LQ.fmtNum(dev.total_queries_24h)})</button>
            <button class="drawer-tab ${activeTab === 'blocked' ? 'active' : ''}" data-itab="blocked">Blocked Domains (${LQ.fmtNum(dev.blocked_queries_24h)})</button>
            <button class="drawer-tab ${activeTab === 'top' ? 'active' : ''}" data-itab="top">Top Domains &amp; 24h Activity</button>
          </div>
          <div class="drawer-body" id="insp-body"><div class="muted">Loading...</div></div>
        </div>
      </div>`;

    const closeDrawer = () => { drawerRoot.innerHTML = ''; LQ.state.inspectorDeviceId = null; };
    document.getElementById('insp-close').onclick = closeDrawer;
    document.getElementById('insp-bg').onclick = (e) => { if (e.target.id === 'insp-bg') closeDrawer(); };
    drawerRoot.querySelectorAll('[data-itab]').forEach((b) => {
      b.onclick = () => LQ.openDeviceInspector(deviceId, b.dataset.itab);
    });

    const body = document.getElementById('insp-body');
    const types = ['Phone', 'Computer', 'Printer', 'TV', 'Media Player', 'Router', 'Server', 'IoT', 'Game Console'];

    if (activeTab === 'details') {
      const localSuffix = settings.dns?.localDomain || 'lan';
      const suggestedHost = (dev.custom_hostname || dev.hostname || `device-${dev.ip.split('.').pop()}`).replace(/[^a-zA-Z0-9-]/g, '-').toLowerCase();
      body.innerHTML = `
        <div class="stack-md">
          ${(dev.risks && dev.risks.length) ? `<div class="form-error"><strong>Security Warnings:</strong> ${LQ.esc(dev.risks.join(' | '))}</div>` : ''}
          <form id="insp-edit-form" class="stack-md">
            <div class="form-grid">
              <label class="field">Custom Hostname (preserved across scans)
                <input type="text" id="idv-cname" value="${LQ.esc(dev.custom_hostname)}" placeholder="${LQ.esc(dev.hostname || 'Enter friendly name')}">
              </label>
              <label class="field">Device Type
                <select id="idv-type">
                  <option value="">Auto / Unclassified</option>
                  ${types.map((t) => `<option value="${LQ.esc(t)}" ${dev.type === t ? 'selected' : ''}>${LQ.esc(t)}</option>`).join('')}
                </select>
              </label>
              <label class="field">Label / Tag
                <input type="text" id="idv-label" value="${LQ.esc(dev.label)}" placeholder="e.g. Kids iPad, Living Room">
              </label>
              <label class="field">LAN Group
                <input type="text" id="idv-grp" list="lan-grp-dl" value="${LQ.esc(dev.group)}" placeholder="Home, Homelab, IoT...">
                <datalist id="lan-grp-dl">${lanGroups.map((g) => `<option value="${LQ.esc(g.name)}">`).join('')}</datalist>
              </label>
              <label class="field">Location
                <input type="text" id="idv-loc" list="lan-loc-dl" value="${LQ.esc(dev.location)}" placeholder="Office, Living Room...">
                <datalist id="lan-loc-dl">${locations.map((l) => `<option value="${LQ.esc(l.name)}">`).join('')}</datalist>
              </label>
            </div>
            <label class="field">Notes
              <textarea id="idv-notes" rows="2">${LQ.esc(dev.notes)}</textarea>
            </label>
            <label class="inline-check"><input type="checkbox" id="idv-exp" ${dev.expected ? 'checked' : ''}> Mark as Expected Device (alerts if missing/offline)</label>

            <div class="card" style="margin-bottom:0;background:var(--surface-2);">
              <h4 class="card-title" style="margin-bottom:6px;">Per-Device Custom DNS &amp; Pi-hole Bypass</h4>
              <p class="small-text muted" style="margin-top:0;margin-bottom:10px;">Route this device to a specific DNS resolver (e.g. Google, Cloudflare) and optionally bypass Pi-hole blocking completely.</p>
              <div class="form-grid" style="margin-bottom:10px;">
                <label class="field">DNS Provider Preset
                  <select id="idv-dns-preset">
                    <option value="">Default (LQUID8 Pi-hole Upstreams)</option>
                    <option value="8.8.8.8, 8.8.4.4" ${dev.custom_dns === '8.8.8.8, 8.8.4.4' || dev.custom_dns === '8.8.8.8' ? 'selected' : ''}>Google DNS (8.8.8.8, 8.8.4.4)</option>
                    <option value="1.1.1.1, 1.0.0.1" ${dev.custom_dns === '1.1.1.1, 1.0.0.1' || dev.custom_dns === '1.1.1.1' ? 'selected' : ''}>Cloudflare (1.1.1.1, 1.0.0.1)</option>
                    <option value="1.1.1.3, 1.0.0.3" ${dev.custom_dns === '1.1.1.3, 1.0.0.3' || dev.custom_dns === '1.1.1.3' ? 'selected' : ''}>Cloudflare Family (1.1.1.3)</option>
                    <option value="9.9.9.9, 149.112.112.112" ${dev.custom_dns === '9.9.9.9, 149.112.112.112' || dev.custom_dns === '9.9.9.9' ? 'selected' : ''}>Quad9 (9.9.9.9)</option>
                    <option value="208.67.222.222, 208.67.220.220" ${dev.custom_dns === '208.67.222.222, 208.67.220.220' || dev.custom_dns === '208.67.222.222' ? 'selected' : ''}>OpenDNS (208.67.222.222)</option>
                    <option value="94.140.14.14, 94.140.15.15" ${dev.custom_dns === '94.140.14.14, 94.140.15.15' || dev.custom_dns === '94.140.14.14' ? 'selected' : ''}>AdGuard DNS (94.140.14.14)</option>
                    <option value="__custom__" ${dev.custom_dns && !['8.8.8.8, 8.8.4.4','8.8.8.8','1.1.1.1, 1.0.0.1','1.1.1.1','1.1.1.3, 1.0.0.3','1.1.1.3','9.9.9.9, 149.112.112.112','9.9.9.9','208.67.222.222, 208.67.220.220','208.67.222.222','94.140.14.14, 94.140.15.15','94.140.14.14'].includes(dev.custom_dns) ? 'selected' : ''}>Custom DNS IP...</option>
                  </select>
                </label>
                <label class="field">Custom DNS Server IP(s) (optional)
                  <input type="text" id="idv-custom-dns" value="${LQ.esc(dev.custom_dns || '')}" placeholder="e.g. 8.8.8.8 or 1.1.1.1, 8.8.8.8">
                </label>
              </div>
              <label class="inline-check">
                <input type="checkbox" id="idv-bypass-ph" ${dev.bypass_pihole ? 'checked' : ''}>
                Bypass Pi-hole Blocking for this device (forward directly to selected DNS)
              </label>
            </div>

            <div class="row-gap">
              <button class="btn btn-primary btn-sm" type="submit">Save Device Metadata</button>
              ${dev.mac ? `<button class="btn btn-sm btn-success" type="button" id="idv-wol">Wake Device (WoL)</button>` : ''}
              <button class="btn btn-sm" type="button" id="idv-add-ldns">Add Local DNS (${LQ.esc(suggestedHost)}.${LQ.esc(localSuffix)})</button>
              <button class="btn btn-sm btn-danger" type="button" id="idv-del" style="margin-left:auto;">Delete Device</button>
            </div>
          </form>

          <div class="card" style="margin-bottom:0;">
            <h4 class="card-title" style="margin-bottom:8px;">Pi-hole DNS Blocking Groups</h4>
            <p class="small-text muted" style="margin-top:0;">Assign which Pi-hole rule &amp; blocklist groups apply to this device.</p>
            <div class="row-gap" style="margin-bottom:10px;">
              ${piholeGroups.map((g) => `
                <label class="inline-check">
                  <input type="checkbox" class="idv-ph-grp" value="${g.id}" ${(dev.pihole_groups || [0]).includes(g.id) ? 'checked' : ''}>
                  ${LQ.esc(g.name)}
                </label>`).join('')}
            </div>
            <button class="btn btn-sm btn-primary" id="idv-save-ph" type="button">Apply Pi-hole Groups</button>
          </div>

          <div class="card" style="margin-bottom:0;">
            <h4 class="card-title" style="margin-bottom:8px;">Discovery Details &amp; IP History</h4>
            <div class="small-text muted stack-sm">
              <div>First Seen: <strong>${LQ.fmtTime(dev.first_seen)}</strong> &bull; Last Seen: <strong>${LQ.fmtTime(dev.last_seen)}</strong></div>
              <div>Open Ports: ${(dev.open_ports && dev.open_ports.length) ? dev.open_ports.map((p) => `<code>${p}</code>`).join(' ') : 'Not probed / none detected'}</div>
              <div>Bonjour / mDNS Services: ${(dev.mdns_services && dev.mdns_services.length) ? dev.mdns_services.map((s) => `<span class="pill pill-purple">${LQ.esc(s)}</span>`).join(' ') : 'None announced'}</div>
              <div>Address History: ${(dev.address_history && dev.address_history.length) ? dev.address_history.map((h) => `<code>${LQ.esc(h.ip)}</code> (${LQ.fmtTime(h.changed_at)})`).join(', ') : 'No IP changes recorded'}</div>
            </div>
          </div>
        </div>`;

      const dnsPresetEl = document.getElementById('idv-dns-preset');
      const customDnsEl = document.getElementById('idv-custom-dns');
      const bypassEl = document.getElementById('idv-bypass-ph');
      if (dnsPresetEl && customDnsEl && bypassEl) {
        dnsPresetEl.onchange = () => {
          if (dnsPresetEl.value === '__custom__') {
            customDnsEl.focus();
          } else {
            customDnsEl.value = dnsPresetEl.value;
            if (dnsPresetEl.value) bypassEl.checked = true;
          }
        };
      }

      document.getElementById('insp-edit-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          const typeVal = document.getElementById('idv-type').value;
          await LQ.api('PUT', `/api/lan/devices/${deviceId}`, {
            custom_hostname: document.getElementById('idv-cname').value.trim(),
            type: typeVal,
            custom_type: Boolean(typeVal),
            label: document.getElementById('idv-label').value.trim(),
            group: document.getElementById('idv-grp').value.trim(),
            location: document.getElementById('idv-loc').value.trim(),
            notes: document.getElementById('idv-notes').value,
            expected: document.getElementById('idv-exp').checked,
            custom_dns: document.getElementById('idv-custom-dns').value.trim(),
            bypass_pihole: document.getElementById('idv-bypass-ph').checked
          });
          LQ.toast('Device metadata & DNS saved', 'success');
          LQ.openDeviceInspector(deviceId, 'details');
          if (LQ.state.route === 'lan-devices') v['lan-devices'](document.getElementById('view-container'));
        } catch (err) {
          LQ.toast(err.message, 'error');
        }
      };

      document.getElementById('idv-save-ph').onclick = async () => {
        const gids = [...body.querySelectorAll('.idv-ph-grp:checked')].map((c) => Number(c.value));
        await LQ.api('POST', `/api/lan/devices/${deviceId}/pihole-groups`, { groupIds: gids });
        LQ.toast('Pi-hole groups assigned to device', 'success');
      };

      const wolBtn = document.getElementById('idv-wol');
      if (wolBtn) {
        wolBtn.onclick = async () => {
          try {
            await LQ.api('POST', `/api/lan/devices/${deviceId}/wake`, {});
            LQ.toast(`Wake-on-LAN magic packet sent to ${dev.mac}`, 'success');
          } catch (err) { LQ.toast(err.message, 'error'); }
        };
      }

      document.getElementById('idv-add-ldns').onclick = async () => {
        try {
          await LQ.api('POST', '/api/local-dns', { domain: `${suggestedHost}.${localSuffix}`, ip: dev.ip, comment: 'Added from Device Inspector' });
          LQ.toast(`Local DNS ${suggestedHost}.${localSuffix} -> ${dev.ip} created`, 'success');
        } catch (err) { LQ.toast(err.message, 'error'); }
      };

      document.getElementById('idv-del').onclick = async () => {
        await LQ.api('DELETE', `/api/lan/devices/${deviceId}`);
        LQ.toast('Device deleted', 'success');
        closeDrawer();
        if (LQ.state.route === 'lan-devices') v['lan-devices'](document.getElementById('view-container'));
      };
    } else if (activeTab === 'queries') {
      let dqStatus = 'all';
      let dqSearch = '';
      const loadDeviceQueries = async () => {
        const qs = new URLSearchParams({ status: dqStatus, search: dqSearch, limit: '100' });
        const qData = await LQ.api('GET', `/api/lan/devices/${deviceId}/queries?${qs.toString()}`);
        body.innerHTML = `
          <div class="toolbar">
            <div class="filter-pills">
              <button class="filter-pill ${dqStatus === 'all' ? 'active' : ''}" data-dq="all">All</button>
              <button class="filter-pill ${dqStatus === 'blocked' ? 'active' : ''}" data-dq="blocked">Blocked</button>
              <button class="filter-pill ${dqStatus === 'permitted' ? 'active' : ''}" data-dq="permitted">Permitted</button>
            </div>
            <input type="text" id="dq-srch" value="${LQ.esc(dqSearch)}" placeholder="Filter domain..." style="max-width:220px;">
            <button class="btn btn-sm btn-primary" id="dq-go">Go</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Time</th><th>Type</th><th>Domain</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                ${qData.queries.length ? qData.queries.map((q) => `
                  <tr>
                    <td class="small-text muted">${LQ.esc(new Date(q.timestamp).toLocaleTimeString())}</td>
                    <td><code>${LQ.esc(q.type)}</code></td>
                    <td class="mono small-text">${LQ.esc(q.domain)}</td>
                    <td><span class="pill ${q.blocked ? 'pill-red' : 'pill-green'}">${LQ.esc(q.status)}</span></td>
                    <td>
                      ${q.blocked
                        ? `<button class="btn btn-xs btn-success dq-act" data-t="0" data-d="${LQ.esc(q.domain)}">Allow</button>`
                        : `<button class="btn btn-xs btn-danger dq-act" data-t="1" data-d="${LQ.esc(q.domain)}">Block</button>`}
                    </td>
                  </tr>`).join('') : '<tr><td colspan="5" class="muted">No queries recorded from this device yet.</td></tr>'}
              </tbody>
            </table>
          </div>`;

        body.querySelectorAll('[data-dq]').forEach((b) => { b.onclick = () => { dqStatus = b.dataset.dq; loadDeviceQueries(); }; });
        document.getElementById('dq-go').onclick = () => { dqSearch = document.getElementById('dq-srch').value.trim(); loadDeviceQueries(); };
        body.querySelectorAll('.dq-act').forEach((b) => {
          b.onclick = async () => {
            await LQ.api('POST', '/api/domains', { type: Number(b.dataset.t), domain: b.dataset.d, comment: `Rule for ${dev.display_name}` });
            LQ.toast(`Rule saved for ${b.dataset.d}`, 'success');
            loadDeviceQueries();
          };
        });
      };
      await loadDeviceQueries();
    } else if (activeTab === 'blocked') {
      const { blocked_domains } = await LQ.api('GET', `/api/lan/devices/${deviceId}/blocked-domains?hours=168`);
      body.innerHTML = `
        <p class="small-text muted" style="margin-top:0;">All domains blocked for <strong>${LQ.esc(dev.display_name)}</strong> over the past 7 days, ranked by hit count.</p>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Blocked Domain</th><th>Hits</th><th>Reason / List</th><th>Last Seen</th><th>Action</th></tr></thead>
            <tbody>
              ${blocked_domains.length ? blocked_domains.map((b) => `
                <tr>
                  <td class="mono small-text"><strong>${LQ.esc(b.domain)}</strong></td>
                  <td><span class="pill pill-red">${LQ.fmtNum(b.hits)}</span></td>
                  <td class="small-text">${LQ.esc(b.adlist_name || b.rule_source || b.status)}</td>
                  <td class="small-text muted">${LQ.fmtRelTime(b.last_seen)}</td>
                  <td><button class="btn btn-xs btn-success blk-allow" data-d="${LQ.esc(b.domain)}">Allow</button></td>
                </tr>`).join('') : '<tr><td colspan="5" class="muted">No blocked domains recorded for this device yet.</td></tr>'}
            </tbody>
          </table>
        </div>`;

      body.querySelectorAll('.blk-allow').forEach((btn) => {
        btn.onclick = async () => {
          await LQ.api('POST', '/api/domains', { type: 0, domain: btn.dataset.d, comment: `Unblocked for ${dev.display_name}` });
          LQ.toast(`Added ${btn.dataset.d} to Allowlist`, 'success');
          LQ.openDeviceInspector(deviceId, 'blocked');
        };
      });
    } else if (activeTab === 'top') {
      const { topDomains, hourlyActivity } = await LQ.api('GET', `/api/lan/devices/${deviceId}/top-domains?hours=24`);
      body.innerHTML = `
        <div class="stack-md">
          <div class="card" style="margin-bottom:0;">
            <h4 class="card-title" style="margin-bottom:8px;">24-Hour Query Activity (Hourly)</h4>
            <div class="chart-box"><canvas id="insp-hourly-chart"></canvas></div>
          </div>
          <div class="card" style="margin-bottom:0;">
            <h4 class="card-title" style="margin-bottom:8px;">Top Permitted Domains (24h)</h4>
            <div id="insp-top-bars"></div>
          </div>
        </div>`;
      LQ.drawOvertimeChart(document.getElementById('insp-hourly-chart'), hourlyActivity.map((h) => ({ ...h, cached: 0 })));
      LQ.drawHBarList(document.getElementById('insp-top-bars'), topDomains, 'domain', 'hits', '#0ea5e9');
    }
  };

  /* ==================== Settings: LAN Scanner & Webhooks ==================== */
  v['settings-lan'] = async function (el) {
    const [{ settings }, { webhooks, availableEvents }, { groups }, { locations }] = await Promise.all([
      LQ.api('GET', '/api/settings'),
      LQ.api('GET', '/api/webhooks'),
      LQ.api('GET', '/api/lan/groups'),
      LQ.api('GET', '/api/lan/locations')
    ]);
    const lan = settings.lan || {};

    el.innerHTML = `
      <div class="page-header"><div><h2>LAN Scanner &amp; Webhook Alerts</h2><div class="page-sub">Configure background LAN discovery, device labels/locations, and Discord/Slack/Telegram/ntfy alerts</div></div></div>
      <div class="grid-2">
        <form id="slan-form" class="card stack-md">
          <h3 class="card-title">Scanner Behavior</h3>
          <label class="inline-check"><input type="checkbox" id="slan-cont" ${lan.continuousScan ? 'checked' : ''}> Enable continuous background LAN scanning</label>
          <label class="inline-check"><input type="checkbox" id="slan-svc" ${lan.serviceDetection ? 'checked' : ''}> Probe common ports for Web UI &amp; security risks</label>
          <div class="form-grid">
            <label class="field">Scan Interval (seconds)<input type="number" id="slan-int" min="30" value="${Number(lan.intervalSeconds || 300)}"></label>
            <label class="field">Mark Offline After (minutes)<input type="number" id="slan-off" min="5" value="${Number(lan.offlineMinutes || 60)}"></label>
          </div>
          <div><button class="btn btn-primary btn-sm" type="submit">Save Scanner Settings</button></div>
        </form>

        <div class="card stack-md">
          <h3 class="card-title">LAN Groups &amp; Locations</h3>
          <form id="lgrp-form" class="row-gap">
            <input type="text" id="lgrp-name" placeholder="New LAN Group (e.g. Homelab)" required style="max-width:240px;">
            <button class="btn btn-sm btn-primary" type="submit">Add Group</button>
          </form>
          <div class="row-gap">${groups.map((g) => `<span class="pill pill-blue">${LQ.esc(g.name)} <button class="btn btn-xs btn-ghost" data-del-lg="${LQ.esc(g.name)}">x</button></span>`).join('') || '<span class="muted small-text">No LAN groups defined.</span>'}</div>
          <form id="lloc-form" class="row-gap">
            <input type="text" id="lloc-name" placeholder="New Location (e.g. Office)" required style="max-width:240px;">
            <button class="btn btn-sm btn-primary" type="submit">Add Location</button>
          </form>
          <div class="row-gap">${locations.map((l) => `<span class="pill pill-purple">${LQ.esc(l.name)} <button class="btn btn-xs btn-ghost" data-del-ll="${LQ.esc(l.name)}">x</button></span>`).join('') || '<span class="muted small-text">No locations defined.</span>'}</div>
        </div>
      </div>

      <div class="card stack-md">
        <h3 class="card-title">Webhook Notifications (Discord, Slack, Telegram, ntfy, Home Assistant)</h3>
        <form id="wh-form" class="stack-sm">
          <div class="form-grid">
            <label class="field">Name<input type="text" id="wh-name" required placeholder="Discord Homelab Alerts"></label>
            <label class="field">Webhook URL (automatically masked after saving)<input type="url" id="wh-url" required placeholder="https://discord.com/api/webhooks/..."></label>
          </div>
          <div class="row-gap">
            <span class="small-text muted">Events:</span>
            ${availableEvents.map((ev) => `<label class="inline-check small-text"><input type="checkbox" class="wh-ev" value="${LQ.esc(ev)}" checked> <code>${LQ.esc(ev)}</code></label>`).join('')}
            <button class="btn btn-primary btn-sm" type="submit" style="margin-left:auto;">Add Webhook</button>
          </div>
        </form>

        <div class="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>URL (Masked)</th><th>Events</th><th>Last Result</th><th>Actions</th></tr></thead>
            <tbody>
              ${webhooks.length ? webhooks.map((w) => `
                <tr>
                  <td><strong>${LQ.esc(w.name)}</strong></td>
                  <td class="mono small-text">${LQ.esc(w.url_masked)}</td>
                  <td>${w.events.map((ev) => `<code>${LQ.esc(ev)}</code>`).join(' ')}</td>
                  <td class="small-text">${w.last_result ? `<span class="pill ${w.last_result.success ? 'pill-green' : 'pill-red'}">${w.last_result.success ? 'OK' : 'Failed'} (${w.last_result.status || 0})</span>` : '<span class="muted">Never sent</span>'}</td>
                  <td class="row-gap">
                    <button class="btn btn-xs" data-test-wh="${w.id}">Send Test</button>
                    <button class="btn btn-xs btn-danger" data-del-wh="${w.id}">Delete</button>
                  </td>
                </tr>`).join('') : '<tr><td colspan="5" class="muted">No webhooks configured.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`;

    document.getElementById('slan-form').onsubmit = async (e) => {
      e.preventDefault();
      await LQ.api('PATCH', '/api/settings', {
        lan: {
          continuousScan: document.getElementById('slan-cont').checked,
          serviceDetection: document.getElementById('slan-svc').checked,
          intervalSeconds: Number(document.getElementById('slan-int').value) || 300,
          offlineMinutes: Number(document.getElementById('slan-off').value) || 60
        }
      });
      LQ.toast('LAN scanner settings saved', 'success');
    };

    document.getElementById('lgrp-form').onsubmit = async (e) => {
      e.preventDefault();
      await LQ.api('POST', '/api/lan/groups', { name: document.getElementById('lgrp-name').value.trim() });
      v['settings-lan'](el);
    };
    document.getElementById('lloc-form').onsubmit = async (e) => {
      e.preventDefault();
      await LQ.api('POST', '/api/lan/locations', { name: document.getElementById('lloc-name').value.trim() });
      v['settings-lan'](el);
    };
    el.querySelectorAll('[data-del-lg]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/lan/groups/${encodeURIComponent(b.dataset.delLg)}`); v['settings-lan'](el); };
    });
    el.querySelectorAll('[data-del-ll]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/lan/locations/${encodeURIComponent(b.dataset.delLl)}`); v['settings-lan'](el); };
    });

    document.getElementById('wh-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const events = [...document.querySelectorAll('.wh-ev:checked')].map((c) => c.value);
        await LQ.api('POST', '/api/webhooks', {
          name: document.getElementById('wh-name').value.trim(),
          url: document.getElementById('wh-url').value.trim(),
          events
        });
        LQ.toast('Webhook added', 'success');
        v['settings-lan'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    el.querySelectorAll('[data-test-wh]').forEach((b) => {
      b.onclick = async () => {
        const { result } = await LQ.api('POST', `/api/webhooks/${b.dataset.testWh}/test`, {});
        LQ.toast(result.success ? 'Test webhook delivered!' : `Test failed: ${result.error}`, result.success ? 'success' : 'error');
        v['settings-lan'](el);
      };
    });
    el.querySelectorAll('[data-del-wh]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/webhooks/${b.dataset.delWh}`); v['settings-lan'](el); };
    });
  };
})(window.LQ);
