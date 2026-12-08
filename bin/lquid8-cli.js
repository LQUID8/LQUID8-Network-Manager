#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const jwt = require('jsonwebtoken');

const PORT = Number(process.env.PORT || 8080);
const BASE_URL = process.env.LQUID8_URL || `http://127.0.0.1:${PORT}`;
const CONFIG_DIR = process.env.CONFIG_DIR || '/config';

function getAuthHeader() {
  if (process.env.LQUID8_TOKEN) {
    return `Bearer ${process.env.LQUID8_TOKEN}`;
  }
  const secretPath = path.join(CONFIG_DIR, 'jwt.secret');
  const localSecretPath = path.join(process.cwd(), 'config', 'jwt.secret');
  const chosen = fs.existsSync(secretPath) ? secretPath : (fs.existsSync(localSecretPath) ? localSecretPath : null);
  if (chosen) {
    const secret = fs.readFileSync(chosen, 'utf8').trim();
    if (secret) {
      const tok = jwt.sign({ sub: 0, username: 'lquid8-cli', role: 'admin' }, secret, { expiresIn: '5m' });
      return `Bearer ${tok}`;
    }
  }
  return '';
}

async function api(method, endpoint, body = null) {
  const headers = { 'Content-Type': 'application/json' };
  const auth = getAuthHeader();
  if (auth) headers.Authorization = auth;

  const resp = await fetch(`${BASE_URL}${endpoint}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(60000)
  });

  const text = await resp.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  if (!resp.ok) {
    throw new Error(json?.error || `HTTP ${resp.status}`);
  }
  return json;
}

function usage() {
  console.log(`LQUID8 Network Manager CLI

Usage:
  lquid8 status [--json]            Show DNS blocking & LAN device summary
  lquid8 enable                     Enable DNS blocking
  lquid8 disable [seconds]          Pause DNS blocking indefinitely or for N seconds
  lquid8 gravity                    Update all enabled blocklists / Gravity DB
  lquid8 query <domain>             Search blocklists & rules for <domain>
  lquid8 allow <domain>             Add <domain> to Exact Allowlist
  lquid8 deny <domain>              Add <domain> to Exact Denylist
  lquid8 scan                       Trigger an immediate LAN Orangutan network scan
  lquid8 devices [--json]           List discovered LAN devices & DNS activity
  lquid8 snapshots [--json]         List saved LAN snapshots
`);
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];
  const jsonFlag = args.includes('--json');

  if (!cmd || cmd === '-h' || cmd === '--help') {
    usage();
    return;
  }

  switch (cmd) {
    case 'status': {
      const data = await api('GET', '/api/stats/summary');
      if (jsonFlag) {
        console.log(JSON.stringify(data, null, 2));
      } else {
        const blk = data.blocking?.enabled ? 'ACTIVE' : `PAUSED (${data.blocking?.remainingSeconds || 'indefinite'}s)`;
        console.log(`LQUID8 Network Manager`);
        console.log(`  DNS Blocking : ${blk}`);
        console.log(`  Blocklist    : ${Number(data.domains_being_blocked || 0).toLocaleString()} domains`);
        console.log(`  24h Queries  : ${Number(data.total_queries || 0).toLocaleString()} (${Number(data.blocked_queries || 0).toLocaleString()} blocked, ${data.percent_blocked}%)`);
        console.log(`  LAN Devices  : ${data.lan?.online_devices || 0} online / ${data.lan?.total_devices || 0} total`);
      }
      break;
    }
    case 'enable': {
      await api('POST', '/api/blocking', { enabled: true });
      console.log('DNS blocking enabled.');
      break;
    }
    case 'disable': {
      const sec = args[1] && !args[1].startsWith('-') ? Number(args[1]) : null;
      await api('POST', '/api/blocking', { enabled: false, timerSeconds: sec });
      console.log(sec ? `DNS blocking paused for ${sec} seconds.` : 'DNS blocking paused indefinitely.');
      break;
    }
    case 'gravity': {
      const res = await api('POST', '/api/gravity/update', { force: true });
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case 'query': {
      const domain = args[1];
      if (!domain) throw new Error('Domain required: lquid8 query <domain>');
      const res = await api('GET', `/api/search?domain=${encodeURIComponent(domain)}`);
      if (jsonFlag) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(`Matches for "${res.domain}": ${res.matchCount}`);
        for (const m of res.matches) {
          console.log(`  [${m.action}] ${m.source} -> ${m.pattern} (${m.comment || 'no comment'})`);
        }
      }
      break;
    }
    case 'allow':
    case 'deny': {
      const domain = args[1];
      if (!domain) throw new Error(`Domain required: lquid8 ${cmd} <domain>`);
      const type = cmd === 'allow' ? 0 : 1;
      const res = await api('POST', '/api/domains', { type, domain, comment: 'Added via CLI' });
      console.log(`Added "${res.domain}" to ${cmd === 'allow' ? 'Allowlist' : 'Denylist'}.`);
      break;
    }
    case 'scan': {
      const res = await api('POST', '/api/lan/scan', { sync: true });
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case 'devices': {
      const res = await api('GET', '/api/lan/devices');
      if (jsonFlag) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        for (const d of res.devices || []) {
          const st = d.online ? 'ON ' : 'OFF';
          console.log(`[${st}] ${d.ip.padEnd(15)} ${(d.mac || '-').padEnd(18)} ${(d.display_name || '-').slice(0, 24).padEnd(25)} Q24h:${String(d.total_queries_24h).padStart(5)} Blk:${String(d.blocked_queries_24h).padStart(4)} (${d.type || 'Unknown'})`);
        }
      }
      break;
    }
    case 'snapshots': {
      const res = await api('GET', '/api/lan/snapshots');
      if (jsonFlag) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        for (const s of res.snapshots || []) {
          console.log(`${s.id}  ${new Date(s.created_at).toISOString()}  ${s.device_count} devices  ${s.name}`);
        }
      }
      break;
    }
    default:
      usage();
      process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
