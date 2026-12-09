'use strict';

const EventEmitter = require('node:events');
const net = require('node:net');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const db = require('./db');
const networkTools = require('./networkTools');
const webhooks = require('./webhooks');
const notificationHub = require('./notificationHub');
const wanMonitor = require('./wanMonitor');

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

function tcpPingHost(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const cleanHost = String(host || '').trim();
    const portNum = Number(port);
    if (!cleanHost || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return resolve({ alive: false, rtt_ms: null, packet_loss: 100 });
    }
    const start = process.hrtime.bigint();
    const sock = net.createConnection({ host: cleanHost, port: portNum });
    let finished = false;
    const done = (res) => {
      if (finished) return;
      finished = true;
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(res);
    };
    sock.setTimeout(timeoutMs);
    sock.on('connect', () => {
      const ms = Number(process.hrtime.bigint() - start) / 1e6;
      done({ alive: true, rtt_ms: Number(ms.toFixed(2)), packet_loss: 0 });
    });
    sock.on('timeout', () => done({ alive: false, rtt_ms: null, packet_loss: 100 }));
    sock.on('error', () => done({ alive: false, rtt_ms: null, packet_loss: 100 }));
  });
}

async function probeTarget(target) {
  if (target?.probe_type === 'tcp' && target?.port) {
    return tcpPingHost(target.host, target.port);
  }
  return pingHost(target?.host);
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
      res: await probeTarget(target)
    })));

    for (const { target, res } of probeResults) {
      const prevAlive = target.last_alive;
      db.recordUptimeSample(target.id, res);
      results.push({ id: target.id, name: target.name, host: target.host, probe_type: target.probe_type, port: target.port, ...res });

      if (target.kind === 'wan' && target.probe_type !== 'tcp') {
        await wanMonitor.handleWanProbeResult({ host: target.host, alive: res.alive });
      }

      // Notify on Up <-> Down transition via diagnostics + webhooks
      if (prevAlive !== null && prevAlive !== res.alive) {
        const eventName = res.alive ? 'device.unexpected' : 'device.missing';
        const endpointLabel = target.probe_type === 'tcp' && target.port ? `${target.host}:${target.port} (TCP)` : target.host;
        notificationHub.emitNotification({
          event_type: 'uptime_alert',
          severity: res.alive ? 'info' : 'error',
          title: `${target.name} is ${res.alive ? 'UP' : 'DOWN'}`,
          message: `${target.name} (${endpointLabel}) is now ${res.alive ? `UP (${res.rtt_ms}ms)` : 'DOWN (unreachable)'}.`,
          meta: { host: target.host, port: target.port || null, probe_type: target.probe_type, alive: res.alive, rtt_ms: res.rtt_ms }
        });
        db.addDiagnostic(
          res.alive ? 'INFO' : 'WARNING',
          'UPTIME',
          `Target ${target.name} (${endpointLabel}) is now ${res.alive ? `UP (${res.rtt_ms}ms)` : 'DOWN (100% loss)'}`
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
  tcpPingHost,
  probeTarget,
  seedDefaultTargets,
  probeAllTargets,
  startUptimeMonitor,
  stopUptimeMonitor,
  addLiveWatcher,
  removeLiveWatcher
};
