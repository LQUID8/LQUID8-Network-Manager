'use strict';

(function (LQ) {
  const v = LQ.views;

  /* ==================== Network Diagnostics Toolkit ==================== */
  let tkTab = 'dig';
  v.toolkit = async function (el) {
    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>Network Diagnostics Toolkit</h2>
          <div class="page-sub">Built-in Dig / DNS Lookup, Traceroute, Port Check, WHOIS / RDAP, and CIDR Subnet Calculator</div>
        </div>
      </div>

      <div class="filter-pills" style="margin-bottom:14px;">
        <button class="filter-pill ${tkTab === 'dig' ? 'active' : ''}" data-tk="dig">DNS Lookup (Dig)</button>
        <button class="filter-pill ${tkTab === 'trace' ? 'active' : ''}" data-tk="trace">Traceroute</button>
        <button class="filter-pill ${tkTab === 'ports' ? 'active' : ''}" data-tk="ports">Port Scanner</button>
        <button class="filter-pill ${tkTab === 'whois' ? 'active' : ''}" data-tk="whois">WHOIS / RDAP</button>
        <button class="filter-pill ${tkTab === 'cidr' ? 'active' : ''}" data-tk="cidr">CIDR Subnet Calc</button>
      </div>

      <div class="card stack-md" id="tk-body"></div>`;

    el.querySelectorAll('[data-tk]').forEach((b) => {
      b.onclick = () => { tkTab = b.dataset.tk; v.toolkit(el); };
    });

    const body = document.getElementById('tk-body');
    if (tkTab === 'dig') {
      body.innerHTML = `
        <form id="tk-dig-form" class="form-grid">
          <label class="field">Domain<input type="text" id="tk-dig-dom" required placeholder="example.com"></label>
          <label class="field">Record Type
            <select id="tk-dig-type">
              ${['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'PTR', 'SOA', 'SRV', 'HTTPS', 'DNSKEY'].map((t) => `<option value="${t}">${t}</option>`).join('')}
            </select>
          </label>
          <label class="field">DNS Server<input type="text" id="tk-dig-srv" value="127.0.0.1" placeholder="127.0.0.1 or 1.1.1.1"></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Run Dig</button></div>
        </form>
        <pre class="terminal-log" id="tk-out">Ready.</pre>`;
      document.getElementById('tk-dig-form').onsubmit = async (e) => {
        e.preventDefault();
        const out = document.getElementById('tk-out');
        out.textContent = 'Running dig...';
        try {
          const res = await LQ.api('POST', '/api/toolkit/dig', {
            domain: document.getElementById('tk-dig-dom').value.trim(),
            type: document.getElementById('tk-dig-type').value,
            server: document.getElementById('tk-dig-srv').value.trim()
          });
          out.textContent = `$ ${res.command}\n\n${res.output}`;
        } catch (err) { out.textContent = `Error: ${err.message}`; }
      };
    } else if (tkTab === 'trace') {
      body.innerHTML = `
        <form id="tk-tr-form" class="row-gap">
          <input type="text" id="tk-tr-host" required placeholder="1.1.1.1 or google.com" style="max-width:320px;">
          <button class="btn btn-primary btn-sm" type="submit">Run Traceroute</button>
        </form>
        <pre class="terminal-log" id="tk-out">Ready (up to 20 hops).</pre>`;
      document.getElementById('tk-tr-form').onsubmit = async (e) => {
        e.preventDefault();
        const out = document.getElementById('tk-out');
        out.textContent = 'Tracing route...';
        try {
          const res = await LQ.api('POST', '/api/toolkit/traceroute', { host: document.getElementById('tk-tr-host').value.trim() });
          out.textContent = `$ ${res.command}\n\n${res.output}`;
        } catch (err) { out.textContent = `Error: ${err.message}`; }
      };
    } else if (tkTab === 'ports') {
      body.innerHTML = `
        <form id="tk-pt-form" class="form-grid">
          <label class="field">Target Host / IP<input type="text" id="tk-pt-host" required placeholder="192.168.68.100"></label>
          <label class="field">Ports (comma-separated)<input type="text" id="tk-pt-ports" value="22,53,80,443,3389,8080,8085,9000,9443"></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Check Ports</button></div>
        </form>
        <div id="tk-pt-out" class="muted small-text">Enter a host and ports to probe.</div>`;
      document.getElementById('tk-pt-form').onsubmit = async (e) => {
        e.preventDefault();
        const out = document.getElementById('tk-pt-out');
        out.textContent = 'Probing ports...';
        try {
          const res = await LQ.api('POST', '/api/toolkit/ports', {
            host: document.getElementById('tk-pt-host').value.trim(),
            ports: document.getElementById('tk-pt-ports').value.trim()
          });
          out.innerHTML = `<div class="row-gap">${res.results.map((r) => `
            <span class="pill ${r.open ? 'pill-green' : ''}">Port ${r.port}: ${r.open ? `OPEN (${r.rtt_ms}ms)` : 'Closed'}</span>
          `).join('')}</div>`;
        } catch (err) { out.innerHTML = `<div class="form-error">${LQ.esc(err.message)}</div>`; }
      };
    } else if (tkTab === 'whois') {
      body.innerHTML = `
        <form id="tk-wh-form" class="row-gap">
          <input type="text" id="tk-wh-q" required placeholder="1.1.1.1 or example.com" style="max-width:320px;">
          <button class="btn btn-primary btn-sm" type="submit">Lookup WHOIS / RDAP</button>
        </form>
        <pre class="terminal-log" id="tk-out">Ready.</pre>`;
      document.getElementById('tk-wh-form').onsubmit = async (e) => {
        e.preventDefault();
        const out = document.getElementById('tk-out');
        out.textContent = 'Looking up...';
        try {
          const res = await LQ.api('POST', '/api/toolkit/whois', { query: document.getElementById('tk-wh-q').value.trim() });
          out.textContent = `[${res.source.toUpperCase()}] ${res.query}\n\n${res.output}`;
        } catch (err) { out.textContent = `Error: ${err.message}`; }
      };
    } else if (tkTab === 'cidr') {
      body.innerHTML = `
        <form id="tk-ci-form" class="row-gap">
          <input type="text" id="tk-ci-in" required value="192.168.68.0/22" placeholder="192.168.68.0/22" style="max-width:260px;">
          <button class="btn btn-primary btn-sm" type="submit">Calculate Subnet</button>
        </form>
        <div id="tk-ci-out"></div>`;
      const runCalc = async () => {
        const out = document.getElementById('tk-ci-out');
        try {
          const r = await LQ.api('POST', '/api/toolkit/subnet', { cidr: document.getElementById('tk-ci-in').value.trim() });
          out.innerHTML = `
            <div class="table-wrap">
              <table>
                <tbody>
                  <tr><td><strong>Network CIDR</strong></td><td class="mono">${LQ.esc(r.cidr)}</td><td><strong>Netmask</strong></td><td class="mono">${LQ.esc(r.netmask)}</td></tr>
                  <tr><td><strong>Network Address</strong></td><td class="mono">${LQ.esc(r.network)}</td><td><strong>Broadcast</strong></td><td class="mono">${LQ.esc(r.broadcast)}</td></tr>
                  <tr><td><strong>First Usable IP</strong></td><td class="mono">${LQ.esc(r.firstUsable)}</td><td><strong>Last Usable IP</strong></td><td class="mono">${LQ.esc(r.lastUsable)}</td></tr>
                  <tr><td><strong>Usable Hosts</strong></td><td class="mono">${LQ.fmtNum(r.usableHosts)}</td><td><strong>Wildcard Mask</strong></td><td class="mono">${LQ.esc(r.wildcard)}</td></tr>
                </tbody>
              </table>
            </div>`;
        } catch (err) { out.innerHTML = `<div class="form-error">${LQ.esc(err.message)}</div>`; }
      };
      document.getElementById('tk-ci-form').onsubmit = (e) => { e.preventDefault(); runCalc(); };
      runCalc();
    }
  };

  /* ==================== HTTP / SSL Certificate Monitor ==================== */
  v['ssl-monitor'] = async function (el) {
    const { monitors } = await LQ.api('GET', '/api/monitors/http');
    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>HTTP &amp; SSL Certificate Monitor</h2>
          <div class="page-sub">Track uptime, response time, and TLS certificate expiration for your homelab and web services</div>
        </div>
        <button class="btn btn-sm btn-primary" id="ssl-probe-all">Check All Now</button>
      </div>

      <div class="card">
        <form id="ssl-add-form" class="form-grid">
          <label class="field">Service Name<input type="text" id="ssl-name" required placeholder="Portainer HTTPS"></label>
          <label class="field">URL (http:// or https://)<input type="url" id="ssl-url" required placeholder="https://192.168.68.100:9443"></label>
          <label class="field">Expiry Alert (days)<input type="number" id="ssl-days" min="1" value="14"></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add Monitor</button></div>
        </form>
      </div>

      <div class="table-wrap">
        <table>
          <thead><tr><th>Service</th><th>Status</th><th>Response</th><th>SSL Cert Expiry</th><th>Issuer</th><th>Checked</th><th></th></tr></thead>
          <tbody>
            ${monitors.length ? monitors.map((m) => {
              const stBadge = m.last_ok === null
                ? '<span class="pill">Pending</span>'
                : (m.last_ok ? `<span class="pill pill-green">UP (${m.last_status})</span>` : `<span class="pill pill-red">DOWN (${LQ.esc(m.last_error || m.last_status || 'Err')})</span>`);
              let sslBadge = '<span class="muted">N/A (HTTP)</span>';
              if (m.ssl_days_left !== null && m.ssl_days_left !== undefined) {
                const cls = m.ssl_days_left <= m.alert_days ? 'pill-red' : 'pill-green';
                sslBadge = `<span class="pill ${cls}">${m.ssl_days_left} days left</span>`;
              }
              return `
                <tr>
                  <td><strong>${LQ.esc(m.name)}</strong><div class="mono small-text muted">${LQ.esc(m.url)}</div></td>
                  <td>${stBadge}</td>
                  <td class="mono small-text">${m.last_rtt_ms !== null ? m.last_rtt_ms + ' ms' : '-'}</td>
                  <td>${sslBadge}</td>
                  <td class="small-text muted">${LQ.esc(m.ssl_issuer || '-')}</td>
                  <td class="small-text muted">${m.last_checked ? LQ.fmtRelTime(m.last_checked) : 'Never'}</td>
                  <td><button class="btn btn-xs btn-danger" data-del-ssl="${m.id}">Delete</button></td>
                </tr>`;
            }).join('') : '<tr><td colspan="7" class="muted">No HTTP/SSL monitors configured yet.</td></tr>'}
          </tbody>
        </table>
      </div>`;

    document.getElementById('ssl-probe-all').onclick = async () => {
      await LQ.api('POST', '/api/monitors/http/probe', {});
      LQ.toast('HTTP/SSL checks complete', 'success');
      v['ssl-monitor'](el);
    };
    document.getElementById('ssl-add-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/monitors/http', {
          name: document.getElementById('ssl-name').value.trim(),
          url: document.getElementById('ssl-url').value.trim(),
          alert_days: Number(document.getElementById('ssl-days').value) || 14
        });
        LQ.toast('Monitor added', 'success');
        v['ssl-monitor'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    el.querySelectorAll('[data-del-ssl]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/monitors/http/${b.dataset.delSsl}`); v['ssl-monitor'](el); };
    });
  };

  /* ==================== SNMP Infrastructure & Dynamic DNS (DDNS) ==================== */
  v['snmp-ddns'] = async function (el) {
    const [{ targets: snmpTargets }, { configs: ddnsConfigs }] = await Promise.all([
      LQ.api('GET', '/api/snmp'),
      LQ.api('GET', '/api/ddns')
    ]);

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>SNMP Switch/NAS Poller &amp; Dynamic DNS (DDNS)</h2>
          <div class="page-sub">Monitor router/switch/NAS interface throughput via SNMP and auto-update DuckDNS / Cloudflare DDNS</div>
        </div>
      </div>

      <div class="card stack-md">
        <div class="card-header" style="margin-bottom:0;">
          <h3 class="card-title">SNMP Infrastructure Targets (v1 / v2c)</h3>
          <button class="btn btn-xs btn-primary" id="snmp-poll-btn">Poll All SNMP Now</button>
        </div>
        <form id="snmp-add-form" class="form-grid">
          <label class="field">Name<input type="text" id="sn-name" required placeholder="Synology NAS / Core Switch"></label>
          <label class="field">Host / IP<input type="text" id="sn-host" required placeholder="192.168.68.20"></label>
          <label class="field">Community<input type="text" id="sn-comm" value="public"></label>
          <label class="field">Version<select id="sn-ver"><option value="2c">SNMP v2c</option><option value="1">SNMP v1</option></select></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add SNMP Target</button></div>
        </form>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Target</th><th>SysName</th><th>Throughput (Rx / Tx)</th><th>Interfaces</th><th>Status</th><th></th></tr></thead>
            <tbody>
              ${snmpTargets.length ? snmpTargets.map((t) => `
                <tr>
                  <td><strong>${LQ.esc(t.name)}</strong><div class="mono small-text muted">${LQ.esc(t.host)}:${t.port}</div></td>
                  <td class="small-text">${LQ.esc(t.sys_name || '-')}</td>
                  <td class="mono small-text"><span style="color:var(--primary);">${t.last_in_mbps || 0} Mbps &darr;</span> / <span style="color:var(--accent);">${t.last_out_mbps || 0} Mbps &uarr;</span></td>
                  <td class="small-text">${(t.interfaces || []).slice(0, 4).map((i) => `<code>${LQ.esc(i.name)}:${LQ.esc(i.status)}</code>`).join(' ') || '-'}</td>
                  <td>${t.last_error ? `<span class="pill pill-red" title="${LQ.esc(t.last_error)}">Error</span>` : (t.last_checked ? '<span class="pill pill-green">OK</span>' : '<span class="pill">Pending</span>')}</td>
                  <td><button class="btn btn-xs btn-danger" data-del-sn="${t.id}">Delete</button></td>
                </tr>`).join('') : '<tr><td colspan="6" class="muted">No SNMP targets configured.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card stack-md">
        <div class="card-header" style="margin-bottom:0;">
          <h3 class="card-title">Dynamic DNS (DDNS) Updaters</h3>
          <button class="btn btn-xs btn-primary" id="ddns-run-btn">Sync DDNS Now</button>
        </div>
        <form id="ddns-add-form" class="form-grid">
          <label class="field">Label<input type="text" id="dd-name" required placeholder="Home DuckDNS"></label>
          <label class="field">Provider
            <select id="dd-prov">
              <option value="duckdns">DuckDNS</option>
              <option value="cloudflare">Cloudflare API v4</option>
              <option value="custom">Custom HTTP GET ({{IP}})</option>
            </select>
          </label>
          <label class="field">Hostname<input type="text" id="dd-host" required placeholder="myhome.duckdns.org"></label>
          <label class="field">Token / API Key<input type="password" id="dd-tok" placeholder="Token"></label>
          <label class="field">Zone ID (Cloudflare)<input type="text" id="dd-zone" placeholder="Optional"></label>
          <label class="field">Record ID (Cloudflare)<input type="text" id="dd-rec" placeholder="Optional"></label>
          <label class="field">Custom URL (if Custom)<input type="url" id="dd-url" placeholder="https://example.com/update?ip={{IP}}"></label>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary btn-sm" type="submit">Add DDNS</button></div>
        </form>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Label</th><th>Provider</th><th>Hostname</th><th>Last Public IP</th><th>Status</th><th></th></tr></thead>
            <tbody>
              ${ddnsConfigs.length ? ddnsConfigs.map((c) => `
                <tr>
                  <td><strong>${LQ.esc(c.name)}</strong></td>
                  <td><span class="pill pill-blue">${LQ.esc(c.provider)}</span></td>
                  <td class="mono small-text">${LQ.esc(c.hostname)}</td>
                  <td class="mono small-text">${LQ.esc(c.last_ip || '-')}</td>
                  <td class="small-text">${LQ.esc(c.last_status || 'Pending')}</td>
                  <td><button class="btn btn-xs btn-danger" data-del-dd="${c.id}">Delete</button></td>
                </tr>`).join('') : '<tr><td colspan="6" class="muted">No DDNS updaters configured.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`;

    document.getElementById('snmp-poll-btn').onclick = async () => {
      await LQ.api('POST', '/api/snmp/poll', {});
      LQ.toast('SNMP poll complete', 'success');
      v['snmp-ddns'](el);
    };
    document.getElementById('snmp-add-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/snmp', {
          name: document.getElementById('sn-name').value.trim(),
          host: document.getElementById('sn-host').value.trim(),
          community: document.getElementById('sn-comm').value.trim(),
          version: document.getElementById('sn-ver').value
        });
        LQ.toast('SNMP target added', 'success');
        v['snmp-ddns'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    el.querySelectorAll('[data-del-sn]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/snmp/${b.dataset.delSn}`); v['snmp-ddns'](el); };
    });

    document.getElementById('ddns-run-btn').onclick = async () => {
      try {
        const res = await LQ.api('POST', '/api/ddns/run', {});
        LQ.toast(`DDNS synced (Public IP: ${res.publicIp || 'N/A'})`, 'success');
        v['snmp-ddns'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    document.getElementById('ddns-add-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await LQ.api('POST', '/api/ddns', {
          name: document.getElementById('dd-name').value.trim(),
          provider: document.getElementById('dd-prov').value,
          hostname: document.getElementById('dd-host').value.trim(),
          token_or_key: document.getElementById('dd-tok').value,
          zone_id: document.getElementById('dd-zone').value.trim(),
          record_id: document.getElementById('dd-rec').value.trim(),
          custom_url: document.getElementById('dd-url').value.trim()
        });
        LQ.toast('DDNS config saved', 'success');
        v['snmp-ddns'](el);
      } catch (err) { LQ.toast(err.message, 'error'); }
    };
    el.querySelectorAll('[data-del-dd]').forEach((b) => {
      b.onclick = async () => { await LQ.api('DELETE', `/api/ddns/${b.dataset.delDd}`); v['snmp-ddns'](el); };
    });
  };

  /* ==================== Newly Observed / Threat Domains & Audit Log ==================== */
  let nodSuspiciousOnly = false;
  v['threat-audit'] = async function (el) {
    const [{ domains }, { events }] = await Promise.all([
      LQ.api('GET', `/api/security/observed?suspicious=${nodSuspiciousOnly}&limit=100`),
      LQ.api('GET', '/api/audit?limit=150')
    ]);

    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2>Threat Intelligence &amp; Admin Audit Log</h2>
          <div class="page-sub">Newly observed &amp; high-entropy/DGA-like domains seen on your LAN plus full admin activity trail</div>
        </div>
      </div>

      <div class="card stack-md">
        <div class="card-header" style="margin-bottom:0;">
          <h3 class="card-title">Newly Observed &amp; Suspicious Domains</h3>
          <div class="row-gap">
            <label class="inline-check small-text"><input type="checkbox" id="nod-susp" ${nodSuspiciousOnly ? 'checked' : ''}> Suspicious / High-Entropy Only</label>
            <button class="btn btn-xs btn-danger" id="nod-clr">Clear List</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Domain</th><th>First Queried By</th><th>Entropy</th><th>Flags / Reason</th><th>Hits</th><th>First Seen</th><th>Action</th></tr></thead>
            <tbody>
              ${domains.length ? domains.map((d) => `
                <tr>
                  <td class="mono small-text"><strong>${LQ.esc(d.domain)}</strong></td>
                  <td class="mono small-text">${LQ.esc(d.client_ip)}</td>
                  <td class="mono small-text">${d.entropy}</td>
                  <td>${d.suspicious ? `<span class="pill pill-red">${LQ.esc(d.reason)}</span>` : '<span class="pill">New</span>'}</td>
                  <td>${LQ.fmtNum(d.hits)}</td>
                  <td class="small-text muted">${LQ.fmtRelTime(d.first_seen)}</td>
                  <td><button class="btn btn-xs btn-danger nod-blk" data-dom="${LQ.esc(d.domain)}">Block</button></td>
                </tr>`).join('') : '<tr><td colspan="7" class="muted">No newly observed domains matching this filter yet.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card stack-md">
        <h3 class="card-title" style="margin-bottom:0;">Administrator Audit Log</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>IP</th></tr></thead>
            <tbody>
              ${events.length ? events.map((ev) => `
                <tr>
                  <td class="small-text muted">${LQ.fmtTime(ev.timestamp)}</td>
                  <td><strong>${LQ.esc(ev.actor)}</strong></td>
                  <td><code>${LQ.esc(ev.action)}</code></td>
                  <td class="small-text mono">${LQ.esc(ev.target || ev.details || '-')}</td>
                  <td class="small-text mono muted">${LQ.esc(ev.ip || '-')}</td>
                </tr>`).join('') : '<tr><td colspan="5" class="muted">No audit events recorded yet.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`;

    document.getElementById('nod-susp').onchange = (e) => { nodSuspiciousOnly = e.target.checked; v['threat-audit'](el); };
    document.getElementById('nod-clr').onclick = async () => { await LQ.api('DELETE', '/api/security/observed'); v['threat-audit'](el); };
    el.querySelectorAll('.nod-blk').forEach((b) => {
      b.onclick = async () => {
        await LQ.api('POST', '/api/domains', { type: 1, domain: b.dataset.dom, comment: 'Blocked from Threat Monitor' });
        LQ.toast(`Blocked ${b.dataset.dom}`, 'success');
      };
    });
  };
})(window.LQ);
