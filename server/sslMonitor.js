'use strict';

const http = require('node:http');
const https = require('node:https');
const db = require('./db');
const webhooks = require('./webhooks');
const notificationHub = require('./notificationHub');

let sslTimer = null;

function checkHttpSslTarget(monitor) {
  return new Promise((resolve) => {
    const start = Date.now();
    let parsed;
    try {
      parsed = new URL(monitor.url);
    } catch (err) {
      return resolve({
        status: null,
        ok: false,
        rtt_ms: null,
        ssl_valid_to: null,
        ssl_days_left: null,
        ssl_issuer: '',
        error: err.message,
        checked_at: Date.now()
      });
    }

    const client = parsed.protocol === 'https:' ? https : http;
    let sslInfo = { validTo: null, daysLeft: null, issuer: '' };
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const req = client.request(
      parsed,
      {
        method: 'GET',
        timeout: 8000,
        rejectUnauthorized: false // Allow inspecting self-signed homelab certs
      },
      (res) => {
        if (parsed.protocol === 'https:' && res.socket && typeof res.socket.getPeerCertificate === 'function') {
          try {
            const cert = res.socket.getPeerCertificate();
            if (cert && cert.valid_to) {
              const validToMs = Date.parse(cert.valid_to);
              if (Number.isFinite(validToMs)) {
                sslInfo.validTo = validToMs;
                sslInfo.daysLeft = Math.floor((validToMs - Date.now()) / 86400000);
              }
              sslInfo.issuer = cert.issuer?.O || cert.issuer?.CN || '';
            }
          } catch { /* ignore */ }
        }
        res.resume();
        const rtt = Date.now() - start;
        const ok = res.statusCode >= 200 && res.statusCode < 400;
        finish({
          status: res.statusCode,
          ok,
          rtt_ms: rtt,
          ssl_valid_to: sslInfo.validTo,
          ssl_days_left: sslInfo.daysLeft,
          ssl_issuer: sslInfo.issuer,
          error: ok ? '' : `HTTP ${res.statusCode}`,
          checked_at: Date.now()
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error('Request timed out'));
    });

    req.on('error', (err) => {
      finish({
        status: null,
        ok: false,
        rtt_ms: Date.now() - start,
        ssl_valid_to: null,
        ssl_days_left: null,
        ssl_issuer: '',
        error: err.message || 'Connection failed',
        checked_at: Date.now()
      });
    });

    req.end();
  });
}

async function probeAllMonitors() {
  const monitors = db.listHttpMonitors().filter((m) => m.enabled);
  const results = [];
  for (const m of monitors) {
    const prevOk = m.last_ok;
    const res = await checkHttpSslTarget(m);
    const updated = db.updateHttpMonitorResult(m.id, res);
    results.push(updated);

    if (prevOk !== null && prevOk !== res.ok) {
      notificationHub.emitNotification({
        event_type: 'ssl_alert',
        severity: res.ok ? 'info' : 'error',
        title: `HTTP Monitor ${res.ok ? 'Recovered' : 'Down'}: ${m.name}`,
        message: `${m.name} (${m.url}) is now ${res.ok ? `UP (${res.status})` : `DOWN (${res.error})`}.`,
        meta: { url: m.url, ok: res.ok }
      });
      db.addDiagnostic(
        res.ok ? 'INFO' : 'WARNING',
        'HTTP_MONITOR',
        `${m.name} (${m.url}) is now ${res.ok ? `UP (${res.status})` : `DOWN (${res.error})`}`
      );
      await webhooks.deliverChanges([{
        event: res.ok ? 'device.unexpected' : 'device.missing',
        time: Date.now(),
        previous_ip: '',
        device: { ip: m.url, hostname: m.name, vendor: 'HTTP/SSL Monitor' }
      }]).catch(() => {});
    } else if (res.ssl_days_left !== null && res.ssl_days_left <= Number(m.alert_days || 14)) {
      notificationHub.emitNotification({
        event_type: 'ssl_alert',
        severity: 'warning',
        title: `SSL Expiring Soon: ${m.name}`,
        message: `SSL certificate for ${m.name} (${m.url}) expires in ${res.ssl_days_left} days.`,
        meta: { url: m.url, daysLeft: res.ssl_days_left }
      });
      db.addDiagnostic(
        'WARNING',
        'SSL_EXPIRY',
        `SSL certificate for ${m.name} (${m.url}) expires in ${res.ssl_days_left} days`
      );
    }
  }
  return results;
}

function startSslMonitor() {
  stopSslMonitor();
  sslTimer = setInterval(() => {
    probeAllMonitors().catch(() => {});
  }, 5 * 60 * 1000);
  if (sslTimer.unref) sslTimer.unref();
}

function stopSslMonitor() {
  if (sslTimer) {
    clearInterval(sslTimer);
    sslTimer = null;
  }
}

module.exports = {
  checkHttpSslTarget,
  probeAllMonitors,
  startSslMonitor,
  stopSslMonitor
};
