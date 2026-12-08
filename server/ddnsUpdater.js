'use strict';

const db = require('./db');

let ddnsTimer = null;

async function getPublicIp() {
  const endpoints = [
    async () => {
      const r = await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(6000) });
      if (!r.ok) throw new Error(`ipify HTTP ${r.status}`);
      const d = await r.json();
      return String(d.ip || '').trim();
    },
    async () => {
      const r = await fetch('https://ifconfig.me/ip', { signal: AbortSignal.timeout(6000) });
      if (!r.ok) throw new Error(`ifconfig.me HTTP ${r.status}`);
      return (await r.text()).trim();
    }
  ];

  for (const fn of endpoints) {
    try {
      const ip = await fn();
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) return ip;
    } catch { /* try next */ }
  }
  throw new Error('Unable to detect public IPv4 address');
}

async function updateSingleDdns(cfg, publicIp) {
  try {
    if (cfg.provider === 'duckdns') {
      const sub = cfg.hostname.replace(/\.duckdns\.org$/i, '');
      const url = `https://www.duckdns.org/update?domains=${encodeURIComponent(sub)}&token=${encodeURIComponent(cfg.token_or_key)}&ip=${encodeURIComponent(publicIp)}`;
      const resp = await fetch(url, { signal: AbortSignal.timeout(10000) });
      const text = (await resp.text()).trim();
      const ok = resp.ok && text.toUpperCase().startsWith('OK');
      return db.updateDdnsStatus(cfg.id, {
        last_ip: ok ? publicIp : cfg.last_ip,
        last_status: ok ? `OK (${text})` : `Error: ${text || resp.status}`
      });
    }

    if (cfg.provider === 'cloudflare') {
      if (!cfg.zone_id || !cfg.record_id) throw new Error('Cloudflare Zone ID and Record ID are required');
      const url = `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(cfg.zone_id)}/dns_records/${encodeURIComponent(cfg.record_id)}`;
      const resp = await fetch(url, {
        method: 'PATCH',
        headers: {
          'Authorization': `Bearer ${cfg.token_or_key}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ type: 'A', name: cfg.hostname, content: publicIp, ttl: 120 }),
        signal: AbortSignal.timeout(10000)
      });
      const json = await resp.json();
      const ok = resp.ok && json.success;
      return db.updateDdnsStatus(cfg.id, {
        last_ip: ok ? publicIp : cfg.last_ip,
        last_status: ok ? 'OK (Cloudflare updated)' : `Error: ${json.errors?.[0]?.message || resp.status}`
      });
    }

    if (cfg.provider === 'custom') {
      if (!cfg.custom_url) throw new Error('Custom DDNS URL is required');
      const finalUrl = cfg.custom_url
        .replace(/\{\{IP\}\}/g, encodeURIComponent(publicIp))
        .replace(/\{\{HOST\}\}/g, encodeURIComponent(cfg.hostname));
      const resp = await fetch(finalUrl, { signal: AbortSignal.timeout(10000) });
      const text = (await resp.text()).trim().slice(0, 80);
      return db.updateDdnsStatus(cfg.id, {
        last_ip: resp.ok ? publicIp : cfg.last_ip,
        last_status: resp.ok ? `OK (${resp.status} ${text})` : `Error: HTTP ${resp.status}`
      });
    }

    throw new Error(`Unsupported DDNS provider "${cfg.provider}"`);
  } catch (err) {
    return db.updateDdnsStatus(cfg.id, {
      last_ip: cfg.last_ip,
      last_status: `Error: ${err.message}`
    });
  }
}

async function runAllDdnsUpdates({ force = false } = {}) {
  const configs = db.listDdnsConfigs().filter((c) => c.enabled);
  if (configs.length === 0) return { publicIp: null, updated: [] };
  const publicIp = await getPublicIp();
  const results = [];
  for (const cfg of configs) {
    if (!force && cfg.last_ip === publicIp && String(cfg.last_status || '').startsWith('OK')) {
      results.push(cfg);
      continue;
    }
    results.push(await updateSingleDdns(cfg, publicIp));
  }
  return { publicIp, updated: results };
}

function startDdnsScheduler() {
  stopDdnsScheduler();
  ddnsTimer = setInterval(() => {
    runAllDdnsUpdates({ force: false }).catch(() => {});
  }, 15 * 60 * 1000);
  if (ddnsTimer.unref) ddnsTimer.unref();
}

function stopDdnsScheduler() {
  if (ddnsTimer) {
    clearInterval(ddnsTimer);
    ddnsTimer = null;
  }
}

module.exports = {
  getPublicIp,
  updateSingleDdns,
  runAllDdnsUpdates,
  startDdnsScheduler,
  stopDdnsScheduler
};
