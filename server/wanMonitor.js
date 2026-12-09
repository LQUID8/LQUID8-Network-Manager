'use strict';

const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const db = require('./db');
const notificationHub = require('./notificationHub');

const execFileAsync = promisify(execFile);

let lastKnownPublicIp = '';
let ipTimer = null;

async function captureQuickTraceroute(host = '1.1.1.1') {
  try {
    const { stdout } = await execFileAsync('traceroute', ['-n', '-w', '1', '-q', '1', '-m', '12', host], { timeout: 12000 });
    return String(stdout || '').trim().slice(0, 3000);
  } catch (err) {
    return String(err.stdout || err.message || '').trim().slice(0, 1500);
  }
}

async function fetchCurrentPublicIp() {
  for (const url of ['https://api.ipify.org', 'https://icanhazip.com']) {
    try {
      const resp = await fetch(url, { signal: AbortSignal.timeout(4000) });
      if (resp.ok) {
        const ip = (await resp.text()).trim();
        if (/^[0-9a-fA-F.:]+$/.test(ip)) return ip;
      }
    } catch { /* try next */ }
  }
  return '';
}

async function handleWanProbeResult({ host, alive }) {
  try {
    const open = db.getOpenWanOutage();
    if (!alive && !open) {
      // Secondary verification against 8.8.8.8 so a single host blip doesn't look like full WAN outage
      let secondaryUp = false;
      try {
        await execFileAsync('ping', ['-c', '1', '-W', '1', '8.8.8.8'], { timeout: 3000 });
        secondaryUp = true;
      } catch { secondaryUp = false; }

      if (!secondaryUp) {
        const trace = await captureQuickTraceroute(host || '1.1.1.1');
        const created = db.openWanIncident({
          target_host: host || '1.1.1.1',
          kind: 'outage',
          summary: `Internet / WAN unreachable (${host} & 8.8.8.8 failed ping)`,
          traceroute: trace,
          public_ip: lastKnownPublicIp
        });
        notificationHub.emitNotification({
          event_type: 'wan_incident',
          severity: 'error',
          title: 'WAN / Internet Outage Detected',
          message: `Internet connectivity lost (verified via ${host} and 8.8.8.8). Traceroute captured.`,
          meta: { incidentId: created?.id, host }
        });
      }
    } else if (alive && open) {
      const closed = db.closeWanIncident(
        open.id,
        Date.now(),
        `Internet / WAN restored after ${Math.max(1, Math.round((Date.now() - Number(open.started_at)) / 1000))}s`
      );
      notificationHub.emitNotification({
        event_type: 'wan_incident',
        severity: 'info',
        title: 'WAN / Internet Restored',
        message: `Internet connectivity recovered after ${closed?.duration_sec || 1}s outage.`,
        meta: { incidentId: closed?.id, durationSec: closed?.duration_sec }
      });
    }
  } catch { /* ignore */ }
}

async function checkPublicIpChange() {
  const ip = await fetchCurrentPublicIp();
  if (!ip) return { ip: lastKnownPublicIp, changed: false };
  if (lastKnownPublicIp && lastKnownPublicIp !== ip) {
    const prev = lastKnownPublicIp;
    lastKnownPublicIp = ip;
    db.openWanIncident({
      target_host: 'WAN Public IP',
      kind: 'ip_change',
      summary: `Public WAN IP changed: ${prev} -> ${ip}`,
      public_ip: ip,
      ended_at: Date.now()
    });
    notificationHub.emitNotification({
      event_type: 'wan_incident',
      severity: 'info',
      title: 'Public WAN IP Changed',
      message: `Your ISP assigned a new public IP: ${ip} (previously ${prev}).`,
      meta: { previousIp: prev, publicIp: ip }
    });
    return { ip, previousIp: prev, changed: true };
  }
  lastKnownPublicIp = ip;
  return { ip, changed: false };
}

function startWanMonitor() {
  stopWanMonitor();
  const boot = setTimeout(() => { checkPublicIpChange().catch(() => {}); }, 8000);
  if (boot.unref) boot.unref();
  ipTimer = setInterval(() => { checkPublicIpChange().catch(() => {}); }, 15 * 60 * 1000);
  if (ipTimer.unref) ipTimer.unref();
}

function stopWanMonitor() {
  if (ipTimer) {
    clearInterval(ipTimer);
    ipTimer = null;
  }
}

module.exports = {
  handleWanProbeResult,
  checkPublicIpChange,
  getLastKnownPublicIp: () => lastKnownPublicIp,
  startWanMonitor,
  stopWanMonitor
};
