'use strict';

const EventEmitter = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const db = require('./db');
const notificationHub = require('./notificationHub');

const execFileAsync = promisify(execFile);

const hostEvents = new EventEmitter();
hostEvents.setMaxListeners(50);

const SAMPLE_INTERVAL_MS = 3000;
const MAX_HISTORY = 60;
const DISK_WARN_PCT = 85;
const TEMP_WARN_C = 85;

let timer = null;
let prevCpu = null;
let prevNet = null;
let lastDiskAlertAt = 0;
let lastTempAlertAt = 0;
const history = [];

function readCpuTimes() {
  try {
    const line = fs.readFileSync('/proc/stat', 'utf8').split('\n')[0];
    const parts = line.trim().split(/\s+/).slice(1).map(Number);
    if (parts.length < 4) return null;
    const idle = (parts[3] || 0) + (parts[4] || 0);
    const total = parts.reduce((a, b) => a + (Number.isFinite(b) ? b : 0), 0);
    return { idle, total };
  } catch {
    return null;
  }
}

function readMemoryStats() {
  try {
    const text = fs.readFileSync('/proc/meminfo', 'utf8');
    const getKb = (key) => {
      const m = text.match(new RegExp(`^${key}:\\s+(\\d+)\\s+kB`, 'm'));
      return m ? Number(m[1]) : 0;
    };
    const totalKb = getKb('MemTotal');
    const availKb = getKb('MemAvailable') || (getKb('MemFree') + getKb('Buffers') + getKb('Cached'));
    const usedKb = Math.max(0, totalKb - availKb);
    const totalGb = Number((totalKb / 1024 / 1024).toFixed(2));
    const usedGb = Number((usedKb / 1024 / 1024).toFixed(2));
    const pct = totalKb > 0 ? Number(((usedKb / totalKb) * 100).toFixed(1)) : 0;
    return { totalGb, usedGb, ramPct: pct };
  } catch {
    const total = os.totalmem();
    const used = total - os.freemem();
    return {
      totalGb: Number((total / 1073741824).toFixed(2)),
      usedGb: Number((used / 1073741824).toFixed(2)),
      ramPct: total > 0 ? Number(((used / total) * 100).toFixed(1)) : 0
    };
  }
}

function readCpuTempC() {
  const candidates = [];
  try {
    if (fs.existsSync('/sys/class/thermal')) {
      for (const entry of fs.readdirSync('/sys/class/thermal')) {
        if (!entry.startsWith('thermal_zone')) continue;
        try {
          const type = fs.readFileSync(`/sys/class/thermal/${entry}/type`, 'utf8').trim().toLowerCase();
          const raw = Number(fs.readFileSync(`/sys/class/thermal/${entry}/temp`, 'utf8').trim());
          const c = raw > 1000 ? raw / 1000 : raw;
          if (Number.isFinite(c) && c > 5 && c < 115) {
            const prio = /x86_pkg|k10temp|coretemp|cpu/i.test(type) ? 2 : 1;
            candidates.push({ prio, c: Number(c.toFixed(1)), type });
          }
        } catch { /* ignore */ }
      }
    }
    if (fs.existsSync('/sys/class/hwmon')) {
      for (const entry of fs.readdirSync('/sys/class/hwmon')) {
        try {
          const name = fs.existsSync(`/sys/class/hwmon/${entry}/name`)
            ? fs.readFileSync(`/sys/class/hwmon/${entry}/name`, 'utf8').trim().toLowerCase()
            : '';
          const files = fs.readdirSync(`/sys/class/hwmon/${entry}`).filter((f) => /^temp\d+_input$/.test(f));
          for (const f of files) {
            const raw = Number(fs.readFileSync(`/sys/class/hwmon/${entry}/${f}`, 'utf8').trim());
            const c = raw > 1000 ? raw / 1000 : raw;
            if (Number.isFinite(c) && c > 5 && c < 115) {
              const prio = /coretemp|k10temp|zenpower|cpu/i.test(name) ? 3 : 1;
              candidates.push({ prio, c: Number(c.toFixed(1)), type: name || f });
            }
          }
        } catch { /* ignore */ }
      }
    }
  } catch { /* ignore */ }

  if (candidates.length === 0) return null;
  candidates.sort((a, b) => (b.prio - a.prio) || (b.c - a.c));
  return candidates[0].c;
}

function readNetCounters() {
  try {
    const lines = fs.readFileSync('/proc/net/dev', 'utf8').split('\n').slice(2);
    const ifaces = [];
    for (const line of lines) {
      const m = line.match(/^\s*([^:]+):\s*(.+)$/);
      if (!m) continue;
      const iface = m[1].trim();
      if (/^(lo|docker\d*|veth|br-|virbr|tun|tap)/i.test(iface)) continue;
      const cols = m[2].trim().split(/\s+/).map(Number);
      if (cols.length < 10) continue;
      ifaces.push({ iface, rxBytes: cols[0] || 0, txBytes: cols[8] || 0 });
    }
    if (ifaces.length === 0) return null;
    // Prefer interface with highest cumulative traffic (active Ethernet/Wi-Fi)
    ifaces.sort((a, b) => (b.rxBytes + b.txBytes) - (a.rxBytes + a.txBytes));
    return { ...ifaces[0], ts: Date.now() };
  } catch {
    return null;
  }
}

async function readDiskStats() {
  const targetPath = fs.existsSync('/data') ? '/data' : '/';
  try {
    const { stdout } = await execFileAsync('df', ['-kP', targetPath], { timeout: 2500 });
    const lines = String(stdout || '').trim().split('\n');
    const last = lines[lines.length - 1] || '';
    const cols = last.trim().split(/\s+/);
    if (cols.length >= 6) {
      const totalKb = Number(cols[1]) || 0;
      const usedKb = Number(cols[2]) || 0;
      const availKb = Number(cols[3]) || 0;
      const pctStr = String(cols[4] || '0').replace('%', '');
      const diskPct = Number(pctStr) || (totalKb > 0 ? Math.round((usedKb / totalKb) * 100) : 0);
      return {
        mount: cols[5] || targetPath,
        totalGb: Number((totalKb / 1024 / 1024).toFixed(1)),
        usedGb: Number((usedKb / 1024 / 1024).toFixed(1)),
        availGb: Number((availKb / 1024 / 1024).toFixed(1)),
        diskPct
      };
    }
  } catch { /* ignore */ }
  return { mount: targetPath, totalGb: 0, usedGb: 0, availGb: 0, diskPct: 0 };
}

async function collectSample() {
  const now = Date.now();
  const cpuNow = readCpuTimes();
  let cpuPct = 0;
  if (cpuNow && prevCpu) {
    const totalDelta = cpuNow.total - prevCpu.total;
    const idleDelta = cpuNow.idle - prevCpu.idle;
    if (totalDelta > 0) {
      cpuPct = Number((Math.max(0, Math.min(100, ((totalDelta - idleDelta) / totalDelta) * 100))).toFixed(1));
    }
  }
  prevCpu = cpuNow;

  const netNow = readNetCounters();
  let rxMbps = 0;
  let txMbps = 0;
  let iface = netNow?.iface || 'eth0';
  if (netNow && prevNet && netNow.iface === prevNet.iface) {
    const dtSec = Math.max(0.2, (netNow.ts - prevNet.ts) / 1000);
    const dRx = Math.max(0, netNow.rxBytes - prevNet.rxBytes);
    const dTx = Math.max(0, netNow.txBytes - prevNet.txBytes);
    rxMbps = Number(((dRx * 8) / dtSec / 1e6).toFixed(2));
    txMbps = Number(((dTx * 8) / dtSec / 1e6).toFixed(2));
  }
  prevNet = netNow;

  const mem = readMemoryStats();
  const tempC = readCpuTempC();
  const disk = await readDiskStats();
  const loadAvg = os.loadavg().map((n) => Number(n.toFixed(2)));

  const sample = {
    ts: now,
    hostname: os.hostname(),
    uptimeSec: Math.floor(os.uptime()),
    cpuPct,
    load1m: loadAvg[0] || 0,
    load5m: loadAvg[1] || 0,
    ramPct: mem.ramPct,
    ramUsedGb: mem.usedGb,
    ramTotalGb: mem.totalGb,
    diskPct: disk.diskPct,
    diskUsedGb: disk.usedGb,
    diskTotalGb: disk.totalGb,
    diskAvailGb: disk.availGb,
    diskMount: disk.mount,
    tempC,
    iface,
    rxMbps,
    txMbps
  };

  history.push(sample);
  if (history.length > MAX_HISTORY) history.shift();

  // Low-disk alert (cooldown 6 hours)
  if (disk.diskPct >= DISK_WARN_PCT && (now - lastDiskAlertAt) > 6 * 3600 * 1000) {
    lastDiskAlertAt = now;
    notificationHub.emitNotification({
      event_type: 'host_alert',
      severity: disk.diskPct >= 95 ? 'error' : 'warning',
      title: `Low Disk Space (${disk.diskPct}% used)`,
      message: `Server disk ${disk.mount} is ${disk.diskPct}% full (${disk.availGb} GB free of ${disk.totalGb} GB).`,
      meta: { diskPct: disk.diskPct, availGb: disk.availGb }
    });
    db.addDiagnostic('WARNING', 'HOST_DISK', `Disk ${disk.mount} at ${disk.diskPct}% (${disk.availGb} GB free)`);
  }

  // High CPU temp alert (cooldown 30 mins)
  if (tempC !== null && tempC >= TEMP_WARN_C && (now - lastTempAlertAt) > 30 * 60 * 1000) {
    lastTempAlertAt = now;
    notificationHub.emitNotification({
      event_type: 'host_alert',
      severity: 'warning',
      title: `High Server CPU Temp (${tempC}°C)`,
      message: `Server ${sample.hostname} CPU temperature reached ${tempC}°C.`,
      meta: { tempC }
    });
  }

  hostEvents.emit('sample', { current: sample, history: history.slice() });
  return sample;
}

function getLatestHostTelemetry() {
  return {
    current: history[history.length - 1] || null,
    history: history.slice(),
    diskWarnPct: DISK_WARN_PCT
  };
}

function onHostSample(fn) {
  hostEvents.on('sample', fn);
}

function offHostSample(fn) {
  hostEvents.off('sample', fn);
}

function startHostMonitor() {
  stopHostMonitor();
  collectSample().catch(() => {});
  timer = setInterval(() => {
    collectSample().catch(() => {});
  }, SAMPLE_INTERVAL_MS);
  if (timer.unref) timer.unref();
}

function stopHostMonitor() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

module.exports = {
  collectSample,
  getLatestHostTelemetry,
  onHostSample,
  offHostSample,
  startHostMonitor,
  stopHostMonitor
};
