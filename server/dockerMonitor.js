'use strict';

const fs = require('node:fs');
const http = require('node:http');
const db = require('./db');
const notificationHub = require('./notificationHub');

const DOCKER_SOCK = '/var/run/docker.sock';
let timer = null;
const lastContainerStates = new Map();

function dockerRequest(apiPath, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      socketPath: DOCKER_SOCK,
      path: apiPath,
      method: 'GET'
    }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        if (res.statusCode >= 400) {
          return reject(new Error(`Docker API HTTP ${res.statusCode}`));
        }
        try {
          resolve(JSON.parse(body || 'null'));
        } catch (err) {
          reject(err);
        }
      });
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error('Docker socket timeout'));
    });
    req.on('error', reject);
    req.end();
  });
}

function calcCpuPercent(stats) {
  try {
    const cpuDelta = (stats?.cpu_stats?.cpu_usage?.total_usage || 0) - (stats?.precpu_stats?.cpu_usage?.total_usage || 0);
    const sysDelta = (stats?.cpu_stats?.system_cpu_usage || 0) - (stats?.precpu_stats?.system_cpu_usage || 0);
    const cpus = stats?.cpu_stats?.online_cpus || stats?.cpu_stats?.cpu_usage?.percpu_usage?.length || 1;
    if (sysDelta > 0 && cpuDelta >= 0) {
      return Number(((cpuDelta / sysDelta) * cpus * 100).toFixed(1));
    }
  } catch { /* ignore */ }
  return 0;
}

async function listContainers({ withStats = true } = {}) {
  if (!fs.existsSync(DOCKER_SOCK)) {
    return {
      available: false,
      reason: 'Docker socket (/var/run/docker.sock) is not mounted into the container.',
      containers: []
    };
  }

  try {
    const raw = await dockerRequest('/containers/json?all=1', 3500);
    const list = Array.isArray(raw) ? raw : [];

    const enriched = await Promise.all(list.map(async (c) => {
      const name = String((c.Names && c.Names[0]) || c.Id || '').replace(/^\/+/, '');
      const state = String(c.State || 'unknown').toLowerCase();
      const status = String(c.Status || '');
      let health = '';
      if (/healthy/i.test(status)) {
        health = /\bunhealthy\b/i.test(status) ? 'unhealthy' : 'healthy';
      }

      let cpuPct = null;
      let memMb = null;
      let memLimitMb = null;
      if (withStats && state === 'running') {
        try {
          const st = await dockerRequest(`/containers/${encodeURIComponent(c.Id)}/stats?stream=false`, 2500);
          cpuPct = calcCpuPercent(st);
          const usage = Number(st?.memory_stats?.usage || 0);
          const cache = Number(st?.memory_stats?.stats?.cache || st?.memory_stats?.stats?.inactive_file || 0);
          memMb = Math.max(0, Math.round((usage - cache) / 1024 / 1024));
          memLimitMb = Math.round(Number(st?.memory_stats?.limit || 0) / 1024 / 1024);
        } catch { /* ignore single container stat error */ }
      }

      return {
        id: String(c.Id || '').slice(0, 12),
        name,
        image: String(c.Image || ''),
        state,
        status,
        health,
        cpu_percent: cpuPct,
        mem_mb: memMb,
        mem_limit_mb: memLimitMb,
        created: Number(c.Created || 0) * 1000
      };
    }));

    enriched.sort((a, b) => {
      if (a.state === 'running' && b.state !== 'running') return -1;
      if (a.state !== 'running' && b.state === 'running') return 1;
      return a.name.localeCompare(b.name);
    });

    return { available: true, reason: '', containers: enriched, checkedAt: Date.now() };
  } catch (err) {
    return { available: false, reason: err.message || 'Unable to query Docker socket', containers: [] };
  }
}

async function checkDockerHealthTick() {
  const res = await listContainers({ withStats: false });
  if (!res.available) return;
  for (const c of res.containers) {
    const prev = lastContainerStates.get(c.name);
    const curKey = `${c.state}|${c.health}`;
    if (prev) {
      const [prevState, prevHealth] = prev.split('|');
      if (prevState === 'running' && c.state !== 'running') {
        notificationHub.emitNotification({
          event_type: 'container_alert',
          severity: 'error',
          title: `Docker Container Stopped: ${c.name}`,
          message: `Container ${c.name} (${c.image}) changed from running to ${c.state} (${c.status}).`,
          meta: { container: c.name, state: c.state }
        });
        db.addDiagnostic('WARNING', 'DOCKER', `Container ${c.name} is ${c.state} (${c.status})`);
      } else if (prevHealth !== 'unhealthy' && c.health === 'unhealthy') {
        notificationHub.emitNotification({
          event_type: 'container_alert',
          severity: 'warning',
          title: `Container Unhealthy: ${c.name}`,
          message: `Container ${c.name} reported unhealthy status (${c.status}).`,
          meta: { container: c.name, health: c.health }
        });
      }
    }
    lastContainerStates.set(c.name, curKey);
  }
}

function startDockerMonitor() {
  stopDockerMonitor();
  const boot = setTimeout(() => { checkDockerHealthTick().catch(() => {}); }, 6000);
  if (boot.unref) boot.unref();
  timer = setInterval(() => { checkDockerHealthTick().catch(() => {}); }, 30000);
  if (timer.unref) timer.unref();
}

function stopDockerMonitor() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

module.exports = {
  listContainers,
  checkDockerHealthTick,
  startDockerMonitor,
  stopDockerMonitor
};
