'use strict';

const db = require('./db');

const EVENT_NEW = 'device.new';
const EVENT_UNEXPECTED = 'device.unexpected';
const EVENT_MISSING = 'device.missing';
const EVENT_MOVED = 'device.moved';
const EVENT_TEST = 'test';

const ALL_EVENTS = [EVENT_NEW, EVENT_UNEXPECTED, EVENT_MISSING, EVENT_MOVED];

function normalizeEvents(events) {
  if (!Array.isArray(events)) throw new Error('Events must be an array');
  const wanted = new Set();
  for (const raw of events) {
    let e = String(raw || '').trim().toLowerCase();
    if (!e) continue;
    if (!e.startsWith('device.')) e = 'device.' + e;
    if (!ALL_EVENTS.includes(e)) {
      throw new Error(`Unknown webhook event "${raw}". Choose from: ${ALL_EVENTS.join(', ')}`);
    }
    wanted.add(e);
  }
  const ordered = ALL_EVENTS.filter((e) => wanted.has(e));
  if (ordered.length === 0) {
    throw new Error('Select at least one webhook event');
  }
  return ordered;
}

function maskWebhookUrl(rawUrl) {
  if (!rawUrl) return '';
  try {
    const u = new URL(rawUrl);
    const parts = u.pathname.split('/');
    // Discord: /api/webhooks/<id>/<token>
    if (/discord(app)?\.com$/i.test(u.hostname) && parts.length >= 5) {
      parts[parts.length - 1] = '••••••••';
    } else if (/hooks\.slack\.com$/i.test(u.hostname) && parts.length >= 4) {
      parts[parts.length - 1] = '••••••••';
    } else if (/api\.telegram\.org$/i.test(u.hostname) && parts.length >= 2 && parts[1].startsWith('bot')) {
      parts[1] = 'bot••••••••';
    } else if (parts.length > 2) {
      const last = parts[parts.length - 1];
      if (last.length > 8) {
        parts[parts.length - 1] = last.slice(0, 4) + '••••';
      }
    }
    u.pathname = parts.join('/');
    if (u.search) u.search = '?••••';
    return u.toString();
  } catch {
    return '••••';
  }
}

function sanitizeWebhookForApi(w) {
  return {
    id: w.id,
    name: w.name,
    url_masked: maskWebhookUrl(w.url),
    events: w.events,
    enabled: w.enabled,
    last_result: w.last_result
  };
}

function isOnlineAt(device, atMs, offlineMs) {
  return (atMs - Number(device.last_seen || 0)) < offlineMs;
}

function detectDeviceChanges(beforeDevices, afterDevices, beforeAt, afterAt, offlineMinutes = 60) {
  if (!beforeDevices || beforeDevices.length === 0) {
    return [];
  }
  const offlineMs = (Number(offlineMinutes) || 60) * 60 * 1000;
  const beforeByIp = new Map();
  const beforeByMac = new Map();
  for (const d of beforeDevices) {
    beforeByIp.set(d.ip, d);
    if (d.mac) beforeByMac.set(d.mac.toLowerCase(), d);
  }

  const changes = [];
  for (const cur of afterDevices) {
    if (!cur.ip) continue;
    let prior = beforeByIp.get(cur.ip) || null;
    if (!prior && cur.mac) {
      const movedFrom = beforeByMac.get(cur.mac.toLowerCase());
      if (movedFrom && movedFrom.ip !== cur.ip) {
        prior = movedFrom;
        changes.push({
          event: EVENT_MOVED,
          device: cur,
          previous_ip: movedFrom.ip,
          time: afterAt
        });
      }
    }

    if (!prior) {
      changes.push({
        event: EVENT_NEW,
        device: cur,
        previous_ip: '',
        time: afterAt
      });
    }

    if (!cur.expected && isOnlineAt(cur, afterAt, offlineMs) && (!prior || !isOnlineAt(prior, beforeAt, offlineMs))) {
      changes.push({
        event: EVENT_UNEXPECTED,
        device: cur,
        previous_ip: '',
        time: afterAt
      });
    }
  }
  return changes;
}

function detectMissingDevices(devices, sinceMs, nowMs, offlineMinutes = 60) {
  if (!sinceMs || sinceMs <= 0) return [];
  const offlineMs = (Number(offlineMinutes) || 60) * 60 * 1000;
  const changes = [];
  for (const d of devices) {
    if (!d.expected || !d.last_seen) continue;
    const crossed = Number(d.last_seen) + offlineMs;
    if (crossed > sinceMs && crossed <= nowMs) {
      changes.push({
        event: EVENT_MISSING,
        device: d,
        previous_ip: '',
        time: nowMs
      });
    }
  }
  return changes;
}

function describeChange(change) {
  const name = change.device.custom_hostname || change.device.hostname || change.device.ip;
  switch (change.event) {
    case EVENT_NEW:
      return {
        title: `New Device Discovered: ${name}`,
        summary: `${name} (${change.device.ip}${change.device.mac ? ` / ${change.device.mac}` : ''}) joined the network.`,
        color: 0x0ea5e9
      };
    case EVENT_UNEXPECTED:
      return {
        title: `Unexpected Device Online: ${name}`,
        summary: `Unmarked device ${name} (${change.device.ip}) is active on the network.`,
        color: 0xf59e0b
      };
    case EVENT_MISSING:
      return {
        title: `Expected Device Offline: ${name}`,
        summary: `Expected device ${name} (${change.device.ip}) has gone offline.`,
        color: 0xef4444
      };
    case EVENT_MOVED:
      return {
        title: `Device Changed IP: ${name}`,
        summary: `${name} moved from ${change.previous_ip} to ${change.device.ip}.`,
        color: 0x8b5cf6
      };
    default:
      return {
        title: `LQUID8 Network Manager Test Alert`,
        summary: `Webhook delivery test from LQUID8 Network Manager succeeded.`,
        color: 0x22c55e
      };
  }
}

function formatWebhookRequest(url, change) {
  const { title, summary, color } = describeChange(change);
  const lower = String(url || '').toLowerCase();
  const dev = change.device || {};
  const tsIso = new Date(change.time || Date.now()).toISOString();

  if (lower.includes('discord.com/api/webhooks/') || lower.includes('discordapp.com/api/webhooks/')) {
    return {
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'LQUID8 Network Manager',
        embeds: [{
          title,
          description: summary,
          color,
          timestamp: tsIso,
          fields: [
            { name: 'Event', value: change.event, inline: true },
            { name: 'IP', value: dev.ip || '-', inline: true },
            { name: 'MAC', value: dev.mac || '-', inline: true },
            { name: 'Vendor', value: dev.vendor || '-', inline: true }
          ]
        }]
      })
    };
  }

  if (lower.includes('hooks.slack.com/')) {
    return {
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: `*${title}*\n${summary} (MAC: ${dev.mac || '-'}, Vendor: ${dev.vendor || '-'})`
      })
    };
  }

  if (lower.includes('api.telegram.org/')) {
    return {
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: `<b>${title}</b>\n${summary}\nIP: <code>${dev.ip || '-'}</code> | MAC: <code>${dev.mac || '-'}</code>`,
        parse_mode: 'HTML'
      })
    };
  }

  if (lower.includes('ntfy.sh/') || lower.includes('/ntfy')) {
    return {
      headers: {
        'Content-Type': 'text/plain',
        'Title': title,
        'Tags': change.event === EVENT_MISSING ? 'warning' : 'satellite'
      },
      body: summary
    };
  }

  // Generic JSON / Home Assistant
  return {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      app: 'LQUID8 Network Manager',
      event: change.event,
      timestamp: tsIso,
      title,
      summary,
      previous_ip: change.previous_ip || undefined,
      device: dev
    })
  };
}

async function deliverWebhook(webhook, change) {
  const req = formatWebhookRequest(webhook.url, change);
  let result;
  try {
    const resp = await fetch(webhook.url, {
      method: 'POST',
      headers: req.headers,
      body: req.body,
      signal: AbortSignal.timeout(10000)
    });
    result = {
      time: Date.now(),
      event: change.event,
      success: resp.ok,
      status: resp.status,
      error: resp.ok ? '' : `HTTP ${resp.status} ${resp.statusText}`
    };
  } catch (err) {
    result = {
      time: Date.now(),
      event: change.event,
      success: false,
      status: 0,
      error: err.message || 'Delivery failed'
    };
  }
  db.updateWebhook(webhook.id, { last_result: result });
  return result;
}

async function deliverChanges(changes) {
  if (!Array.isArray(changes) || changes.length === 0) return [];
  const hooks = db.listWebhooks().filter((w) => w.enabled);
  if (hooks.length === 0) return [];

  const results = [];
  for (const change of changes) {
    for (const hook of hooks) {
      if (hook.events.includes(change.event)) {
        const res = await deliverWebhook(hook, change);
        results.push({ webhookId: hook.id, event: change.event, ...res });
      }
    }
  }
  return results;
}

async function testWebhook(webhook) {
  const sampleChange = {
    event: EVENT_TEST,
    time: Date.now(),
    previous_ip: '',
    device: {
      ip: '192.168.1.50',
      mac: 'AA:BB:CC:DD:EE:FF',
      hostname: 'test-device',
      vendor: 'LQUID8 Probe'
    }
  };
  return deliverWebhook(webhook, sampleChange);
}

module.exports = {
  EVENT_NEW,
  EVENT_UNEXPECTED,
  EVENT_MISSING,
  EVENT_MOVED,
  EVENT_TEST,
  ALL_EVENTS,
  normalizeEvents,
  maskWebhookUrl,
  sanitizeWebhookForApi,
  detectDeviceChanges,
  detectMissingDevices,
  formatWebhookRequest,
  deliverWebhook,
  deliverChanges,
  testWebhook
};
