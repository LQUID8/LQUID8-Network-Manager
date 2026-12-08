'use strict';

const net = require('node:net');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const SAFE_HOST_RE = /^[a-zA-Z0-9.:_-]{1,253}$/;
const ALLOWED_DNS_TYPES = new Set(['A', 'AAAA', 'ANY', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT', 'DNSKEY', 'DS', 'HTTPS', 'CAA']);

function validateHost(host) {
  const clean = String(host || '').trim();
  if (!SAFE_HOST_RE.test(clean) || clean.startsWith('-')) {
    throw new Error('Invalid host or IP address');
  }
  return clean;
}

async function runDig({ domain, type = 'A', server = '127.0.0.1' }) {
  const cleanDom = validateHost(domain);
  const cleanType = String(type || 'A').trim().toUpperCase();
  if (!ALLOWED_DNS_TYPES.has(cleanType)) {
    throw new Error(`Unsupported DNS record type "${type}"`);
  }
  const cleanSrv = validateHost(server || '127.0.0.1');
  const port = Number(process.env.DNS_PORT || 53);
  const args = [`@${cleanSrv}`];
  if (cleanSrv === '127.0.0.1' && port !== 53) {
    args.push('-p', String(port));
  }
  args.push(cleanDom, cleanType, '+dnssec', '+stats');

  const { stdout, stderr } = await execFileAsync('dig', args, { timeout: 10000, maxBuffer: 1024 * 1024 });
  return { command: `dig ${args.join(' ')}`, output: stdout || stderr };
}

async function runTraceroute(host) {
  const cleanHost = validateHost(host);
  const { stdout, stderr } = await execFileAsync('traceroute', ['-n', '-m', '20', '-w', '2', cleanHost], {
    timeout: 30000,
    maxBuffer: 1024 * 1024
  });
  return { command: `traceroute -n -m 20 -w 2 ${cleanHost}`, output: stdout || stderr };
}

function checkPort(host, port, timeoutMs = 800) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    const start = Date.now();
    let done = false;
    const finish = (open) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve({ port, open, rtt_ms: open ? (Date.now() - start) : null });
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
    sock.connect(port, host);
  });
}

async function runPortCheck({ host, ports = '22,53,80,443,3389,8080,8085,9000' }) {
  const cleanHost = validateHost(host);
  const portList = String(ports || '')
    .split(/[\s,]+/)
    .map(Number)
    .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
    .slice(0, 32);
  if (portList.length === 0) throw new Error('Provide at least one valid port (1–65535)');

  const results = await Promise.all(portList.map((p) => checkPort(cleanHost, p)));
  return { host: cleanHost, results };
}

async function runWhois(query) {
  const clean = validateHost(query);
  try {
    const { stdout, stderr } = await execFileAsync('whois', [clean], { timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
    return { source: 'whois', query: clean, output: stdout || stderr };
  } catch (err) {
    // Fallback to RDAP JSON over HTTPS if port 43 is blocked
    const endpoint = net.isIP(clean)
      ? `https://rdap.org/ip/${encodeURIComponent(clean)}`
      : `https://rdap.org/domain/${encodeURIComponent(clean)}`;
    const resp = await fetch(endpoint, { signal: AbortSignal.timeout(10000) });
    if (!resp.ok) throw err;
    const json = await resp.json();
    return { source: 'rdap', query: clean, output: JSON.stringify(json, null, 2) };
  }
}

function intToIp(num) {
  return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
}

function calcSubnet(cidr) {
  const clean = String(cidr || '').trim();
  const m = clean.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/);
  if (!m) throw new Error('CIDR must be in IPv4/prefix format, e.g. 192.168.68.0/22');
  const parts = m[1].split('.').map(Number);
  const prefix = Number(m[2]);
  if (parts.some((p) => p < 0 || p > 255) || prefix < 0 || prefix > 32) {
    throw new Error('Invalid IPv4 address or prefix length');
  }
  const ipInt = (((parts[0] << 24) >>> 0) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  const maskInt = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const wildcardInt = (~maskInt) >>> 0;
  const netInt = (ipInt & maskInt) >>> 0;
  const bcastInt = (netInt | wildcardInt) >>> 0;
  const totalHosts = prefix === 32 ? 1 : (prefix === 31 ? 2 : Math.max(0, Math.pow(2, 32 - prefix) - 2));
  const firstUsable = prefix >= 31 ? netInt : (netInt + 1) >>> 0;
  const lastUsable = prefix >= 31 ? bcastInt : (bcastInt - 1) >>> 0;

  return {
    cidr: `${intToIp(netInt)}/${prefix}`,
    network: intToIp(netInt),
    broadcast: intToIp(bcastInt),
    netmask: intToIp(maskInt),
    wildcard: intToIp(wildcardInt),
    firstUsable: intToIp(firstUsable),
    lastUsable: intToIp(lastUsable),
    usableHosts: totalHosts,
    totalAddresses: Math.pow(2, 32 - prefix)
  };
}

module.exports = {
  runDig,
  runTraceroute,
  runPortCheck,
  runWhois,
  calcSubnet
};
