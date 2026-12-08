'use strict';

const db = require('./db');

function deviceKey(d) {
  if (d.mac) return 'mac:' + String(d.mac).toLowerCase();
  return 'ip:' + String(d.ip);
}

function changedFields(before, after) {
  const fields = [];
  const cmp = (name, a, b) => {
    if (String(a || '') !== String(b || '')) fields.push(name);
  };
  cmp('ip', before.ip, after.ip);
  cmp('hostname', before.hostname, after.hostname);
  cmp('vendor', before.vendor, after.vendor);
  cmp('type', before.type, after.type);
  cmp('custom_hostname', before.custom_hostname, after.custom_hostname);
  cmp('label', before.label, after.label);
  cmp('group', before.group, after.group);
  cmp('location', before.location, after.location);
  if (Boolean(before.expected) !== Boolean(after.expected)) {
    fields.push('expected');
  }
  return fields;
}

/**
 * Compares two LAN device snapshots (exact LAN Orangutan snapshot.Compare semantics).
 */
function compareSnapshots(beforeDevices, afterDevices) {
  const beforeMap = new Map();
  for (const d of beforeDevices || []) beforeMap.set(deviceKey(d), d);

  const afterMap = new Map();
  for (const d of afterDevices || []) afterMap.set(deviceKey(d), d);

  const added = [];
  const removed = [];
  const changed = [];

  for (const [k, after] of afterMap.entries()) {
    const before = beforeMap.get(k);
    if (!before) {
      added.push(after);
    } else {
      const fields = changedFields(before, after);
      if (fields.length > 0) {
        changed.push({ before, after, fields });
      }
    }
  }

  for (const [k, before] of beforeMap.entries()) {
    if (!afterMap.has(k)) {
      removed.push(before);
    }
  }

  const byIp = (a, b) => String(a.ip).localeCompare(String(b.ip));
  added.sort(byIp);
  removed.sort(byIp);
  changed.sort((a, b) => byIp(a.after, b.after));

  return { added, removed, changed };
}

function createSnapshot(name) {
  const devices = db.listLanDevicesRaw();
  const label = String(name || '').trim() || `Snapshot ${new Date().toISOString().replace('T', ' ').slice(0, 16)}`;
  return db.insertSnapshot({
    name: label,
    created_at: Date.now(),
    devices
  });
}

function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function generateHtmlReport(devices, summary) {
  const nowStr = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const rowsHtml = (devices || []).map((d) => {
    const statusBadge = d.online
      ? '<span class="badge online">Online</span>'
      : '<span class="badge offline">Offline</span>';
    const alertBadge = d.missing
      ? ' <span class="badge warn">Missing</span>'
      : (d.unexpected ? ' <span class="badge warn">Unexpected</span>' : '');
    return `
      <tr>
        <td>${statusBadge}${alertBadge}</td>
        <td><strong>${escHtml(d.display_name)}</strong>${d.label ? ` <span class="tag">${escHtml(d.label)}</span>` : ''}</td>
        <td><code>${escHtml(d.ip)}</code>${d.ipv6 ? `<br><small>${escHtml(d.ipv6)}</small>` : ''}</td>
        <td><code>${escHtml(d.mac || '-')}</code></td>
        <td>${escHtml(d.vendor || '-')}</td>
        <td>${escHtml(d.type || '-')}</td>
        <td>${escHtml(d.group || '-')} / ${escHtml(d.location || '-')}</td>
        <td>${Number(d.total_queries_24h || 0).toLocaleString()}</td>
        <td>${Number(d.blocked_queries_24h || 0).toLocaleString()} (${Number(d.block_percent_24h || 0)}%)</td>
        <td><code>${escHtml(d.last_query_domain || '-')}</code></td>
      </tr>
    `;
  }).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LQUID8 Network Manager — LAN & DNS Report</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b111b; color: #e6edf7; margin: 24px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  .meta { color: #8ea0b8; margin-bottom: 20px; font-size: 13px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .card { background: #121a27; border: 1px solid #26354d; border-radius: 10px; padding: 14px; }
  .card .lbl { color: #8ea0b8; font-size: 12px; text-transform: uppercase; }
  .card .val { font-size: 22px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; background: #121a27; border: 1px solid #26354d; border-radius: 10px; overflow: hidden; font-size: 13px; }
  th, td { padding: 10px 12px; border-bottom: 1px solid #26354d; text-align: left; }
  th { background: #182234; color: #8ea0b8; font-size: 11px; text-transform: uppercase; }
  code { background: rgba(255,255,255,0.06); padding: 2px 5px; border-radius: 4px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
  .online { background: rgba(34,197,94,0.16); color: #4ade80; }
  .offline { background: rgba(142,160,184,0.16); color: #94a3b8; }
  .warn { background: rgba(245,158,11,0.18); color: #fbbf24; }
  .tag { background: rgba(14,165,233,0.18); color: #38bdf8; padding: 1px 6px; border-radius: 4px; font-size: 11px; }
</style>
</head>
<body>
  <h1>LQUID8 Network Manager — Network Inventory &amp; DNS Report</h1>
  <div class="meta">Generated ${escHtml(nowStr)}</div>
  <div class="cards">
    <div class="card"><div class="lbl">LAN Devices</div><div class="val">${Number(summary?.lan?.total_devices || devices.length)} (${Number(summary?.lan?.online_devices || 0)} online)</div></div>
    <div class="card"><div class="lbl">DNS Queries (24h)</div><div class="val">${Number(summary?.total_queries || 0).toLocaleString()}</div></div>
    <div class="card"><div class="lbl">Blocked Queries (24h)</div><div class="val">${Number(summary?.blocked_queries || 0).toLocaleString()} (${Number(summary?.percent_blocked || 0)}%)</div></div>
    <div class="card"><div class="lbl">Blocklist Domains</div><div class="val">${Number(summary?.domains_being_blocked || 0).toLocaleString()}</div></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Status</th><th>Device</th><th>IP Address</th><th>MAC</th><th>Vendor</th><th>Type</th><th>Group / Location</th><th>Queries (24h)</th><th>Blocked (24h)</th><th>Last Query</th>
      </tr>
    </thead>
    <tbody>${rowsHtml}</tbody>
  </table>
</body>
</html>`;
}

module.exports = {
  compareSnapshots,
  createSnapshot,
  generateHtmlReport
};
