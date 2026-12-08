'use strict';

const net = require('node:net');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const db = require('./db');

const execFileAsync = promisify(execFile);

let currentTest = null;
let serverCache = { fetchedAt: 0, servers: [], rawById: new Map(), geo: null };

function haversineKm(lat1, lon1, lat2, lon2) {
  if (![lat1, lon1, lat2, lon2].every((v) => Number.isFinite(Number(v)))) return null;
  const toRad = (deg) => (Number(deg) * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(Number(lat2) - Number(lat1));
  const dLon = toRad(Number(lon2) - Number(lon1));
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) *
    Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function countryCodeToName(code) {
  if (!code || typeof code !== 'string') return '';
  try {
    const dn = new Intl.DisplayNames(['en'], { type: 'region' });
    return dn.of(code.toUpperCase()) || '';
  } catch {
    return '';
  }
}

async function fetchRouterSpeedtestGeo() {
  try {
    const resp = await fetch('https://www.speedtest.net/speedtest-config.php', {
      signal: AbortSignal.timeout(8000),
      headers: { 'User-Agent': 'Mozilla/5.0 LQUID8-Network-Manager' }
    });
    if (!resp.ok) return null;
    const xml = await resp.text();
    const m = xml.match(/<client\s+([^>]+)\/>/i);
    if (!m) return null;
    const attrs = {};
    for (const am of m[1].matchAll(/([a-zA-Z0-9_]+)="([^"]*)"/g)) {
      attrs[am[1]] = am[2];
    }
    const countryCode = attrs.country || '';
    return {
      ip: attrs.ip || '',
      isp: attrs.isp || '',
      countryCode,
      countryName: countryCodeToName(countryCode),
      lat: attrs.lat ? Number(attrs.lat) : null,
      lon: attrs.lon ? Number(attrs.lon) : null
    };
  } catch {
    return null;
  }
}

async function fetchOoklaServers(queryParams) {
  const qs = new URLSearchParams({ engine: 'js', limit: '100', ...queryParams });
  const resp = await fetch(`https://www.speedtest.net/api/js/servers?${qs.toString()}`, {
    signal: AbortSignal.timeout(10000),
    headers: { 'User-Agent': 'Mozilla/5.0 LQUID8-Network-Manager' }
  });
  if (!resp.ok) throw new Error(`Speedtest API HTTP ${resp.status}`);
  const arr = await resp.json();
  return Array.isArray(arr) ? arr : [];
}

function normalizeOoklaServer(s, geo) {
  const km = geo && geo.lat !== null && geo.lon !== null
    ? haversineKm(geo.lat, geo.lon, s.lat, s.lon)
    : null;
  const distKm = km !== null && Number.isFinite(km) ? Number(km.toFixed(2)) : (Number.isFinite(Number(s.distance)) ? Number(Number(s.distance).toFixed(2)) : 99999);
  return {
    id: String(s.id),
    name: String(s.sponsor || s.name || '').trim(),
    location: [s.name, s.country].filter(Boolean).join(', '),
    country: String(s.country || '').trim(),
    distanceKm: distKm,
    distance: `${distKm.toFixed(2)} km`
  };
}

function parseServerList(stdout) {
  const servers = [];
  for (const line of String(stdout || '').split(/\r?\n/)) {
    const m = line.match(/^\s*(\d+)\)\s+(.+?)\s+\(([^)]+)\)\s+\[([\d.]+\s*km)\]\s*$/);
    if (m) {
      const kmMatch = m[4].match(/[\d.]+/);
      servers.push({
        id: m[1],
        name: m[2].trim(),
        location: m[3].trim(),
        distanceKm: kmMatch ? Number(kmMatch[0]) : 99999,
        distance: m[4].trim()
      });
    }
  }
  return servers;
}

async function listSpeedtestServers({ refresh = false, search = '' } = {}) {
  const cleanSearch = String(search || '').trim();
  if (!cleanSearch && !refresh && serverCache.servers.length > 0 && (Date.now() - serverCache.fetchedAt) < 15 * 60 * 1000) {
    return serverCache.servers;
  }

  let geo = await fetchRouterSpeedtestGeo();
  const byId = new Map();
  const rawById = new Map();

  try {
    const queries = [{ limit: '100' }];
    if (geo?.countryName) {
      queries.push({ search: geo.countryName, limit: '100' });
    }
    if (cleanSearch) {
      queries.push({ search: cleanSearch, limit: '100' });
    }

    const results = await Promise.allSettled(queries.map((q) => fetchOoklaServers(q)));
    for (const res of results) {
      if (res.status !== 'fulfilled') continue;
      for (const raw of res.value) {
        if (!raw || !raw.id) continue;
        const sid = String(raw.id);
        if (!rawById.has(sid)) rawById.set(sid, raw);
        const norm = normalizeOoklaServer(raw, geo);
        if (!byId.has(norm.id)) byId.set(norm.id, norm);
      }
    }
  } catch { /* fallback below */ }

  if (byId.size === 0) {
    const { stdout } = await execFileAsync('speedtest-cli', ['--list'], { timeout: 25000, maxBuffer: 2 * 1024 * 1024 });
    for (const s of parseServerList(stdout)) {
      byId.set(s.id, s);
    }
  }

  const servers = Array.from(byId.values()).sort((a, b) => {
    const da = Number.isFinite(a.distanceKm) ? a.distanceKm : 99999;
    const dbDist = Number.isFinite(b.distanceKm) ? b.distanceKm : 99999;
    if (da !== dbDist) return da - dbDist;
    return a.name.localeCompare(b.name);
  });

  if (!cleanSearch) {
    serverCache = { fetchedAt: Date.now(), servers, rawById, geo };
  }
  return servers;
}

function getLastSpeedtestGeo() {
  return serverCache.geo;
}

function measureTcpPingMs(hostPort, timeoutMs = 2500) {
  return new Promise((resolve) => {
    if (!hostPort) return resolve(null);
    const [host, portStr] = String(hostPort).split(':');
    const port = Number(portStr) || 8080;
    const start = process.hrtime.bigint();
    const sock = net.createConnection({ host, port });
    let done = false;
    const finish = (val) => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(val);
    };
    sock.setTimeout(timeoutMs);
    sock.on('connect', () => {
      const ms = Number(process.hrtime.bigint() - start) / 1e6;
      finish(Number(ms.toFixed(2)));
    });
    sock.on('timeout', () => finish(null));
    sock.on('error', () => finish(null));
  });
}

function parseSpeedtestJson(stdout) {
  const data = JSON.parse(String(stdout || '{}'));
  const downloadMbps = Number((Number(data.download || 0) / 1e6).toFixed(2));
  const uploadMbps = Number((Number(data.upload || 0) / 1e6).toFixed(2));
  const rawPing = data.ping !== undefined && data.ping !== null ? Number(data.ping) : null;
  // speedtest-cli reports 1800000 or 3600000 ms as a timeout sentinel
  const pingMs = rawPing !== null && Number.isFinite(rawPing) && rawPing > 0 && rawPing < 60000
    ? Number(rawPing.toFixed(2))
    : null;

  return {
    timestamp: data.timestamp ? Date.parse(data.timestamp) || Date.now() : Date.now(),
    download_mbps: downloadMbps,
    upload_mbps: uploadMbps,
    ping_ms: pingMs,
    isp: data.client?.isp || '',
    external_ip: data.client?.ip || '',
    server_name: data.server?.sponsor || data.server?.name || '',
    server_location: [data.server?.name, data.server?.country].filter(Boolean).join(', '),
    server_id: data.server?.id ? String(data.server.id) : '',
    _serverHost: data.server?.host || ''
  };
}

function getSpeedtestStatus() {
  if (!currentTest) {
    return { running: false, startedAt: null, lastError: '' };
  }
  return {
    running: currentTest.running,
    startedAt: currentTest.startedAt,
    lastError: currentTest.lastError || ''
  };
}

function getCandidateBaseUrls(rawServer) {
  const candidates = [];
  if (rawServer?.https_functional && rawServer?.host) {
    candidates.push(`https://${rawServer.host}/speedtest`);
  }
  if (rawServer?.url) {
    try {
      const u = new URL(rawServer.url);
      const dir = u.pathname.replace(/\/[^/]*$/, '');
      candidates.push(`${u.protocol}//${u.host}${dir}`);
    } catch { /* ignore */ }
  }
  if (rawServer?.host) {
    candidates.push(`http://${rawServer.host}/speedtest`);
  }
  return [...new Set(candidates)];
}

async function resolveWorkingBaseUrl(rawServer) {
  const candidates = getCandidateBaseUrls(rawServer);
  for (const base of candidates) {
    try {
      const t0 = performance.now();
      const resp = await fetch(`${base}/latency.txt?x=${Date.now()}`, {
        signal: AbortSignal.timeout(4000),
        headers: { 'User-Agent': 'Mozilla/5.0 LQUID8-Network-Manager' }
      });
      if (resp.ok) {
        const firstRtt = performance.now() - t0;
        return { base, firstRtt };
      }
    } catch { /* try next candidate */ }
  }
  return null;
}

async function findRawServerById(serverId) {
  if (serverCache.rawById.size === 0) {
    await listSpeedtestServers({ refresh: true });
  }
  if (serverId && serverCache.rawById.has(serverId)) {
    return serverCache.rawById.get(serverId);
  }
  if (serverId) {
    try {
      const list = await fetchOoklaServers({ search: serverId, limit: '25' });
      const exact = list.find((s) => String(s.id) === String(serverId));
      if (exact) return exact;
    } catch { /* ignore */ }
  }
  // Auto-select nearest server from regional cache
  for (const s of serverCache.servers) {
    const raw = serverCache.rawById.get(s.id);
    if (raw) return raw;
  }
  return null;
}

async function runNodeOoklaSpeedtest(cleanServerId) {
  const rawServer = await findRawServerById(cleanServerId);
  if (!rawServer) throw new Error(cleanServerId ? `Speedtest server #${cleanServerId} not found` : 'No Speedtest servers available');

  const geo = serverCache.geo || await fetchRouterSpeedtestGeo();
  const resolved = await resolveWorkingBaseUrl(rawServer);
  if (!resolved) throw new Error(`Unable to reach Speedtest server #${rawServer.id} (${rawServer.sponsor || rawServer.name})`);

  const { base, firstRtt } = resolved;

  // 1. Measure latency (best of 4 probes)
  let minPing = firstRtt;
  for (let i = 0; i < 3; i++) {
    try {
      const t0 = performance.now();
      const resp = await fetch(`${base}/latency.txt?x=${Date.now()}_${i}`, {
        signal: AbortSignal.timeout(3500),
        headers: { 'User-Agent': 'Mozilla/5.0 LQUID8-Network-Manager' }
      });
      if (resp.ok) {
        await resp.text();
        const rtt = performance.now() - t0;
        if (rtt < minPing) minPing = rtt;
      }
    } catch { /* ignore single probe failure */ }
  }
  const pingMs = Number(minPing.toFixed(2));

  // 2. Measure download (4 parallel streams for 6 seconds)
  const dlDurationMs = 6000;
  const dlAc = new AbortController();
  const dlTimer = setTimeout(() => dlAc.abort(), dlDurationMs);
  let dlBytes = 0;
  const dlStart = performance.now();
  const dlWorker = async (wid) => {
    let seq = 0;
    while (!dlAc.signal.aborted) {
      try {
        const resp = await fetch(`${base}/random4000x4000.jpg?x=${Date.now()}_${wid}_${seq++}`, {
          signal: dlAc.signal,
          headers: { 'User-Agent': 'Mozilla/5.0 LQUID8-Network-Manager' }
        });
        if (!resp.ok || !resp.body) break;
        const reader = resp.body.getReader();
        while (!dlAc.signal.aborted) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) dlBytes += value.byteLength;
        }
      } catch {
        if (dlAc.signal.aborted) break;
      }
    }
  };
  await Promise.all([dlWorker(0), dlWorker(1), dlWorker(2), dlWorker(3)]);
  clearTimeout(dlTimer);
  const dlSec = Math.max(0.5, (performance.now() - dlStart) / 1000);
  const downloadMbps = Number(((dlBytes * 8) / dlSec / 1e6).toFixed(2));

  // 3. Measure upload (4 parallel streams of 512 KB chunks for 6 seconds)
  const ulDurationMs = 6000;
  const ulAc = new AbortController();
  const ulTimer = setTimeout(() => ulAc.abort(), ulDurationMs);
  const ulChunk = Buffer.alloc(512 * 1024, 65);
  let ulBytes = 0;
  const ulStart = performance.now();
  const ulWorker = async (wid) => {
    let seq = 0;
    while (!ulAc.signal.aborted) {
      try {
        const resp = await fetch(`${base}/upload.php?x=${Date.now()}_${wid}_${seq++}`, {
          method: 'POST',
          body: ulChunk,
          signal: ulAc.signal,
          headers: {
            'Content-Type': 'application/octet-stream',
            'User-Agent': 'Mozilla/5.0 LQUID8-Network-Manager'
          }
        });
        if (resp.ok) {
          await resp.text();
          ulBytes += ulChunk.byteLength;
        }
      } catch {
        if (ulAc.signal.aborted) break;
      }
    }
  };
  await Promise.all([ulWorker(0), ulWorker(1), ulWorker(2), ulWorker(3)]);
  clearTimeout(ulTimer);
  const ulSec = Math.max(0.5, (performance.now() - ulStart) / 1000);
  const uploadMbps = Number(((ulBytes * 8) / ulSec / 1e6).toFixed(2));

  return {
    timestamp: Date.now(),
    download_mbps: downloadMbps,
    upload_mbps: uploadMbps,
    ping_ms: pingMs,
    isp: geo?.isp || '',
    external_ip: geo?.ip || '',
    server_name: String(rawServer.sponsor || rawServer.name || '').trim(),
    server_location: [rawServer.name, rawServer.country].filter(Boolean).join(', '),
    server_id: String(rawServer.id)
  };
}

async function runSpeedtest({ trigger = 'manual', serverId = null } = {}) {
  if (currentTest && currentTest.running) {
    return currentTest.promise;
  }

  const settings = db.getSettings();
  const rawSid = serverId !== null && serverId !== undefined ? String(serverId).trim() : String(settings.speedtest?.serverId || '').trim();
  const cleanServerId = /^\d+$/.test(rawSid) ? rawSid : '';

  const state = {
    running: true,
    startedAt: Date.now(),
    lastError: '',
    promise: null
  };
  currentTest = state;

  state.promise = (async () => {
    try {
      let parsed = null;
      try {
        parsed = await runNodeOoklaSpeedtest(cleanServerId);
      } catch (nativeErr) {
        if (cleanServerId) throw nativeErr;
        let stdout = '';
        try {
          const res = await execFileAsync('speedtest-cli', ['--json', '--secure'], { timeout: 120000, maxBuffer: 2 * 1024 * 1024 });
          stdout = res.stdout;
        } catch (err) {
          if (err.code === 'ENOENT') throw nativeErr;
          const res2 = await execFileAsync('speedtest-cli', ['--json'], { timeout: 120000, maxBuffer: 2 * 1024 * 1024 });
          stdout = res2.stdout;
        }
        parsed = parseSpeedtestJson(stdout);
        const serverHost = parsed._serverHost;
        delete parsed._serverHost;
        if (parsed.ping_ms === null && serverHost) {
          parsed.ping_ms = await measureTcpPingMs(serverHost);
        }
      }
      const saved = db.recordSpeedtest({
        ...parsed,
        trigger,
        status: 'ok',
        error: ''
      });
      db.patchSettings({ speedtest: { lastRun: Date.now() } });
      state.running = false;
      return saved;
    } catch (err) {
      state.running = false;
      state.lastError = err.message || 'Speedtest failed';
      db.addDiagnostic('WARNING', 'SPEEDTEST', `Speedtest.net failed: ${state.lastError}`);
      const savedErr = db.recordSpeedtest({
        timestamp: Date.now(),
        download_mbps: 0,
        upload_mbps: 0,
        ping_ms: null,
        server_id: cleanServerId,
        trigger,
        status: 'error',
        error: state.lastError
      });
      db.patchSettings({ speedtest: { lastRun: Date.now() } });
      return savedErr;
    }
  })();

  return state.promise;
}

module.exports = {
  parseServerList,
  listSpeedtestServers,
  getLastSpeedtestGeo,
  parseSpeedtestJson,
  getSpeedtestStatus,
  runSpeedtest
};
