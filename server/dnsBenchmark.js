'use strict';

const dgram = require('node:dgram');
const crypto = require('node:crypto');
const dnsPacket = require('dns-packet');
const db = require('./db');

const BENCHMARK_RESOLVERS = [
  { id: 'unbound', name: 'Local Unbound (Recursive)', host: '127.0.0.1', port: 5335, kind: 'local' },
  { id: 'cloudflare', name: 'Cloudflare', host: '1.1.1.1', port: 53, kind: 'public' },
  { id: 'cloudflare2', name: 'Cloudflare Secondary', host: '1.0.0.1', port: 53, kind: 'public' },
  { id: 'google', name: 'Google Public DNS', host: '8.8.8.8', port: 53, kind: 'public' },
  { id: 'quad9', name: 'Quad9 Security', host: '9.9.9.9', port: 53, kind: 'public' },
  { id: 'opendns', name: 'OpenDNS', host: '208.67.222.222', port: 53, kind: 'public' },
  { id: 'adguard', name: 'AdGuard DNS', host: '94.140.14.14', port: 53, kind: 'public' }
];

let timer = null;
let lastRun = null;
const historyById = new Map();

function probeUdpDns(host, port = 53, domain = 'cloudflare.com', timeoutMs = 2500) {
  return new Promise((resolve) => {
    const sock = dgram.createSocket(host.includes(':') ? 'udp6' : 'udp4');
    const id = crypto.randomInt(1, 65535);
    let done = false;
    const finish = (res) => {
      if (done) return;
      done = true;
      try { sock.close(); } catch { /* ignore */ }
      resolve(res);
    };

    let buf;
    try {
      buf = dnsPacket.encode({
        type: 'query',
        id,
        flags: dnsPacket.RECURSION_DESIRED,
        questions: [{ type: 'A', name: domain }]
      });
    } catch (err) {
      return finish({ ok: false, rtt_ms: null, error: err.message });
    }

    const start = process.hrtime.bigint();
    const to = setTimeout(() => finish({ ok: false, rtt_ms: null, error: 'Timeout' }), timeoutMs);

    sock.on('error', (err) => {
      clearTimeout(to);
      finish({ ok: false, rtt_ms: null, error: err.message });
    });

    sock.on('message', (msg) => {
      clearTimeout(to);
      const rtt = Number((Number(process.hrtime.bigint() - start) / 1e6).toFixed(2));
      try {
        const decoded = dnsPacket.decode(msg);
        if (decoded.id === id) {
          return finish({ ok: true, rtt_ms: rtt, rcode: decoded.rcode || 'NOERROR' });
        }
      } catch { /* ignore */ }
      finish({ ok: true, rtt_ms: rtt, rcode: 'NOERROR' });
    });

    sock.send(buf, Number(port) || 53, host);
  });
}

async function runBenchmark() {
  const settings = db.getSettings();
  const resolvers = BENCHMARK_RESOLVERS.map((r) => (
    r.id === 'unbound' ? { ...r, port: Number(settings.dns?.unboundPort || 5335) } : r
  ));

  const results = await Promise.all(resolvers.map(async (r) => {
    // Run 2 quick queries (cached or root) and take the faster one to reflect true network RTT
    const p1 = await probeUdpDns(r.host, r.port, 'example.com');
    const p2 = await probeUdpDns(r.host, r.port, 'cloudflare.com');
    const okProbes = [p1, p2].filter((p) => p.ok && p.rtt_ms !== null);
    const ok = okProbes.length > 0;
    const rttMs = ok ? Math.min(...okProbes.map((p) => p.rtt_ms)) : null;

    const hist = historyById.get(r.id) || [];
    hist.push({ ts: Date.now(), ok, rtt_ms: rttMs });
    if (hist.length > 24) hist.shift();
    historyById.set(r.id, hist);

    const okHist = hist.filter((h) => h.ok && h.rtt_ms !== null);
    const avgRtt = okHist.length
      ? Number((okHist.reduce((acc, h) => acc + h.rtt_ms, 0) / okHist.length).toFixed(2))
      : null;

    return {
      ...r,
      ok,
      rtt_ms: rttMs,
      avg_rtt_ms: avgRtt,
      error: ok ? '' : (p1.error || p2.error || 'Unreachable')
    };
  }));

  results.sort((a, b) => {
    if (a.ok !== b.ok) return a.ok ? -1 : 1;
    return (a.rtt_ms ?? 99999) - (b.rtt_ms ?? 99999);
  });

  lastRun = {
    checkedAt: Date.now(),
    fastest: results.find((r) => r.ok) || null,
    results
  };
  return lastRun;
}

function getLatestBenchmark() {
  return lastRun;
}

function startDnsBenchmark() {
  stopDnsBenchmark();
  const boot = setTimeout(() => { runBenchmark().catch(() => {}); }, 7000);
  if (boot.unref) boot.unref();
  timer = setInterval(() => { runBenchmark().catch(() => {}); }, 5 * 60 * 1000);
  if (timer.unref) timer.unref();
}

function stopDnsBenchmark() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

module.exports = {
  probeUdpDns,
  runBenchmark,
  getLatestBenchmark,
  startDnsBenchmark,
  stopDnsBenchmark
};
