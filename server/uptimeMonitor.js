'use strict';

const EventEmitter = require('node:events');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const db = require('./db');
const networkTools = require('./networkTools');
const webhooks = require('./webhooks');
const notificationHub = require('./notificationHub');

const execFileAsync = promisify(execFile);

const uptimeEvents = new EventEmitter();
uptimeEvents.setMaxListeners(50);

let pollTimer = null;
let liveWatchTimer = null;
let liveWatcherCount = 0;
let isPolling = false;

/**
 * Parses Linux/BusyBox/iputils `ping` stdout for avg RTT (ms) and packet loss %.
 */
function parsePingOutput(stdout) {
  const text = String(stdout || '');
  const lossMatch = text.match(/(\d+(?:\.\d+)?)%\s*packet loss/i);
  const packetLoss = lossMatch ? Number(lossMatch[1]) : 100;

  // Matches both iputils `rtt min/avg/max/mdev = 1.1/2.2/3.3/0.1 ms`
  // and BusyBox `round-trip min/avg/max = 1.1/2.2/3.3 ms`
  const rttMatch = text.match(/=\s*[\d.]+\/([\d.]+)\/[\d.]+(?:\/[\d.]+)?\s*ms/i);
  const avgRtt = rttMatch ? Number(Number(rttMatch[1]).toFixed(2)) : null;

  const alive = packetLoss < 100 && avgRtt !== null;
  return { alive, rtt_ms: avgRtt, packet_loss: packetLoss };
}

async function pingHost(host) {
  const cleanHost = String(host || '').trim();
  if (!/^[a-zA-Z0-9.:_-]+$/.test(cleanHost)) {
    return { alive: false, rtt_ms: null, packet_loss: 100 };
  }
  try {
    const { stdout } = await execFileAsync('ping', ['-c', '2', '-W', '1', cleanHost], { timeout: 5000 });
    return parsePingOutput(stdout);
  } catch (err) {
    if (err.stdout) {
      return parsePingOutput(err.stdout);
    }
    return { alive: false, rtt_ms: null, packet_loss: 100 };
  }
}

function seedDefaultTargets() {
  const existing = db.listUptimeTargets();
  if (existing.length > 0) return;

  try {
    db.createUptimeTarget({ name: 'WAN — Cloudflare DNS', host: '1.1.1.1', kind: 'wan', enabled: true });
  } catch { /* ignore */ }

  const gw = networkTools.detectDefaultGateway();
  if (gw) {
    try {
      db.createUptimeTarget({ name: 'LAN Default Gateway (Router)', host: gw, kind: 'lan', enabled: true });
    } catch { /* ignore */ }
  }
}

async function probeAllTargets() {
  if (isPolling) return [];
  isPolling = true;
  const results = [];
  try {
    seedDefaultTargets();
    const targets = db.listUptimeTargets().filter((t) => t.enabled);
    const probeResults = await Promise.all(targets.map(async (target) => ({
      target,
      res: await pingHost(target.host)
    })));

    for (const { target, res } of probeResults) {
      const prevAlive = target.last_alive;
      db.recordUptimeSample(target.id, res);
      results.push({ id: target.id, name: target.name, host: target.host, ...res });

      // Notify on Up <-> Down transition via diagnostics + webhooks
      if (prevAlive !== null && prevAlive !== res.alive) {
        const eventName = res.alive ? 'device.unexpected' : 'device.missing';
        notificationHub.emitNotification({
          event_type: 'uptime_alert',
          severity: res.alive ? 'info' : 'error',
          title: `${target.name} is ${res.alive ? 'UP' : 'DOWN'}`,
          message: `${target.name} (${target.host}) is now ${res.alive ? `UP (${res.rtt_ms}ms)` : 'DOWN (100% packet loss)'}.`,
          meta: { host: target.host, alive: res.alive, rtt_ms: res.rtt_ms }
        });
        db.addDiagnostic(
          res.alive ? 'INFO' : 'WARNING',
          'UPTIME',
          `Target ${target.name} (${target.host}) is now ${res.alive ? `UP (${res.rtt_ms}ms)` : 'DOWN (100% loss)'}`
        );
        await webhooks.deliverChanges([{
          event: eventName,
          time: Date.now(),
          previous_ip: '',
          device: {
            ip: target.host,
            hostname: target.name,
            vendor: target.kind.toUpperCase() + ' Uptime Monitor'
          }
        }]).catch(() => {});
      }
    }

    const settings = db.getSettings();
    db.pruneOldUptimeSamples(settings.uptime?.retentionDays || 7);
    uptimeEvents.emit('update', results);
  } finally {
    isPolling = false;
  }
  return results;
}

function startUptimeMonitor() {
  stopUptimeMonitor();
  seedDefaultTargets();
  // Initial probe after 5s
  const boot = setTimeout(() => {
    const s = db.getSettings();
    if (s.uptime?.enabled !== false) probeAllTargets().catch(() => {});
  }, 5000);
  if (boot.unref) boot.unref();

  const scheduleNext = () => {
    const s = db.getSettings();
    const intervalSec = Math.max(15, Number(s.uptime?.intervalSeconds || 60));
    pollTimer = setTimeout(async () => {
      try {
        const cur = db.getSettings();
        if (cur.uptime?.enabled !== false) {
          await probeAllTargets();
        }
      } catch { /* ignore */ }
      scheduleNext();
    }, intervalSec * 1000);
    if (pollTimer.unref) pollTimer.unref();
  };
  scheduleNext();
}

function stopUptimeMonitor() {
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  if (liveWatchTimer) {
    clearInterval(liveWatchTimer);
    liveWatchTimer = null;
  }
}

function addLiveWatcher(listener) {
  uptimeEvents.on('update', listener);
  liveWatcherCount++;
  if (!liveWatchTimer) {
    liveWatchTimer = setInterval(() => {
      if (liveWatcherCount <= 0) {
        clearInterval(liveWatchTimer);
        liveWatchTimer = null;
        return;
      }
      probeAllTargets().catch(() => {});
    }, 5000);
    if (liveWatchTimer.unref) liveWatchTimer.unref();
  }
}

function removeLiveWatcher(listener) {
  uptimeEvents.off('update', listener);
  liveWatcherCount = Math.max(0, liveWatcherCount - 1);
  if (liveWatcherCount === 0 && liveWatchTimer) {
    clearInterval(liveWatchTimer);
    liveWatchTimer = null;
  }
}

module.exports = {
  parsePingOutput,
  pingHost,
  seedDefaultTargets,
  probeAllTargets,
  startUptimeMonitor,
  stopUptimeMonitor,
  addLiveWatcher,
  removeLiveWatcher
};
