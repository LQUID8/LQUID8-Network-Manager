'use strict';

const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const http = require('node:http');
const dns = require('node:dns');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const db = require('./db');
const webhooks = require('./webhooks');
const notificationHub = require('./notificationHub');

const execFileAsync = promisify(execFile);

const KNOWN_TYPES = [
  'Phone',
  'Computer',
  'Printer',
  'TV',
  'Media Player',
  'Router',
  'Server',
  'IoT',
  'Game Console'
];

const FALLBACK_OUI = {
  '000C29': 'VMware',
  '005056': 'VMware',
  '080027': 'Oracle VirtualBox',
  '525400': 'QEMU / KVM',
  '00155D': 'Microsoft Hyper-V',
  'B827EB': 'Raspberry Pi Foundation',
  'DCA632': 'Raspberry Pi Trading',
  'E45F01': 'Raspberry Pi Trading',
  '2CCF67': 'Raspberry Pi Trading',
  'D83ADD': 'Raspberry Pi Trading',
  '001132': 'Synology',
  '00089B': 'QNAP Systems',
  'F09FC2': 'Ubiquiti Networks',
  '788A20': 'Ubiquiti Networks',
  '245A4C': 'Ubiquiti Networks',
  '7483C2': 'Ubiquiti Networks',
  '18E829': 'Ubiquiti Networks',
  'FC4DD4': 'Ubiquiti Networks',
  'E063DA': 'Ubiquiti Networks',
  'B4FBE4': 'Ubiquiti Networks',
  'AC8BA9': 'Ubiquiti Networks',
  '68D79A': 'Ubiquiti Networks',
  '001B63': 'Apple',
  '3C15C2': 'Apple',
  'F45C89': 'Apple',
  'A483E7': 'Apple',
  'DC2B2A': 'Apple',
  'ACBC32': 'Apple',
  '88665A': 'Apple',
  '28CFE9': 'Apple',
  'F01898': 'Apple',
  '3C5AB4': 'Google',
  '546009': 'Google',
  'F4F5D8': 'Google',
  '94EB2C': 'Google',
  'D4F547': 'Google',
  'E848B8': 'TP-Link',
  '50C7BF': 'TP-Link',
  'B0BE76': 'TP-Link',
  '68FF7B': 'TP-Link',
  'C006C3': 'TP-Link',
  '98DA64': 'TP-Link',
  '240AC4': 'Espressif',
  '30AEA4': 'Espressif',
  '7C9EBD': 'Espressif',
  'A4CF12': 'Espressif',
  'CC50E3': 'Espressif',
  '949F3E': 'Sonos',
  'B8E937': 'Sonos',
  '5CAAFD': 'Sonos',
  '48A6B8': 'Sonos',
  '001788': 'Philips Lighting (Signify)',
  'ECB5FA': 'Philips Lighting (Signify)',
  '001E06': 'WIZnet',
  '7085C2': 'ASRock',
  '18C04D': 'Giga-Byte',
  'D43D7E': 'Micro-Star',
  '04D4C4': 'ASUSTek',
  '2CF05D': 'Micro-Star',
  '1C697A': 'EliteGroup',
  'A8A159': 'ASRock',
  '107B44': 'ASUSTek',
  '38D547': 'ASUSTek',
  'B06EBF': 'ASUSTek',
  '001D7D': 'Giga-Byte',
  'C86000': 'ASUSTek',
  '002590': 'Super Micro',
  '0C9D92': 'ASUSTek',
  'E454E8': 'Dell',
  'F8B156': 'Dell',
  'D4BE9E': 'Dell',
  'B8AC6F': 'Dell',
  '3C7C3F': 'ASUSTek',
  '001A79': 'Intel',
  'D43B04': 'Intel',
  '8086F2': 'Intel',
  'B49691': 'Intel',
  'E8B1FC': 'Intel',
  '0024D7': 'Intel',
  '989096': 'Dell',
  'D89EF3': 'Dell',
  '3417EB': 'Dell',
  'C482E1': 'TP-Link',
  '74FECE': 'Samsung Electronics',
  '002637': 'Samsung Electronics',
  '8425DB': 'Samsung Electronics',
  '382DD1': 'Samsung Electronics',
  '98398E': 'Samsung Electronics',
  'BC4486': 'Samsung Electronics',
  '48E1E9': 'Chengdu Meross (Smart Home)',
  'C44F33': 'Espressif',
  '044BFF': 'Xiaomi',
  '64B473': 'Xiaomi',
  '7C1DD9': 'Xiaomi',
  '7811DC': 'Xiaomi',
  '00904C': 'Epigram / Broadcom',
  'CC2D83': 'LG Electronics',
  'A823FE': 'LG Electronics',
  '001E75': 'LG Electronics',
  'C49880': 'Netgear',
  '20E52A': 'Netgear',
  'B07FB9': 'Netgear',
  '4C5E0C': 'MikroTik',
  '64D154': 'MikroTik',
  'D4CA6D': 'MikroTik',
  'E48D8C': 'MikroTik',
  '000E58': 'Sonos',
  '70B3D5': 'IEEE Registration Authority',
  'AC67B2': 'Espressif',
  'B8F009': 'Espressif',
  '0017F2': 'Apple',
  '58EF68': 'Belkin',
  'EC1A59': 'Belkin',
  '40B034': 'HP',
  '3CD92B': 'HP',
  'B4B52F': 'HP',
  '10E7C6': 'HP',
  '001599': 'Samsung Printer',
  '0026AB': 'Seiko Epson',
  '001E8F': 'Canon',
  '000085': 'Canon',
  '001B11': 'D-Link',
  'F07D68': 'D-Link',
  '000D4B': 'Roku',
  'B0A737': 'Roku',
  'D83134': 'Roku',
  '001D6A': 'Sony',
  '00D9D1': 'Sony Interactive Entertainment',
  '280DFC': 'Sony Interactive Entertainment',
  '98B6E9': 'Nintendo',
  '7CBB8A': 'Nintendo',
  '58BDA3': 'Nintendo',
  '002248': 'Microsoft',
  '7C1E52': 'Microsoft',
  '985FD3': 'Microsoft',
  '44650D': 'Amazon',
  'F0272D': 'Amazon',
  '74C246': 'Amazon',
  'FC65DE': 'Amazon'
};

let ouiMap = null;

function loadOuiMap() {
  if (ouiMap) return ouiMap;
  ouiMap = new Map(Object.entries(FALLBACK_OUI));

  const candidates = [
    '/usr/share/nmap/nmap-mac-prefixes',
    '/usr/local/share/nmap/nmap-mac-prefixes'
  ];

  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    try {
      const content = fs.readFileSync(file, 'utf8');
      for (const line of content.split(/\r?\n/)) {
        if (!line || line.startsWith('#')) continue;
        const spaceIdx = line.indexOf(' ');
        if (spaceIdx === 6) {
          const prefix = line.slice(0, 6).toUpperCase();
          const vendor = line.slice(7).trim();
          if (vendor && !ouiMap.has(prefix)) {
            ouiMap.set(prefix, vendor);
          }
        }
      }
      break;
    } catch {
      // ignore read errors
    }
  }
  return ouiMap;
}

function normalizeMac(mac) {
  const hex = String(mac || '').replace(/[^a-fA-F0-9]/g, '').toUpperCase();
  if (hex.length !== 12) return String(mac || '').trim().toUpperCase();
  return hex.match(/.{2}/g).join(':');
}

function lookupVendor(mac) {
  const hex = String(mac || '').replace(/[^a-fA-F0-9]/g, '').toUpperCase();
  if (hex.length < 6) return '';
  return loadOuiMap().get(hex.slice(0, 6)) || '';
}

function classifyDevice(vendor, hostname, openPorts = []) {
  const h = String(hostname || '').toLowerCase();
  const v = String(vendor || '').toLowerCase();
  const ports = new Set(openPorts || []);

  // 1. Hostname rules
  if (/(iphone|ipad|android|pixel|galaxy|oneplus|phone)/i.test(h)) return 'Phone';
  if (/(printer|laserjet|officejet|epson|brother|canon|deskjet|mfp)/i.test(h)) return 'Printer';
  if (/(bravia|lgwebos|tizen|samsungtv|smarttv|\btv\b)/i.test(h)) return 'TV';
  if (/(roku|chromecast|appletv|apple-tv|firetv|shield|kodi|sonos|homepod|echo)/i.test(h)) return 'Media Player';
  if (/(playstation|ps4|ps5|xbox|nintendo|switch)/i.test(h)) return 'Game Console';
  if (/(router|gateway|unifi|udm|usg|pfsense|opnsense|openwrt|mikrotik|fritz|edgerouter|omada|ap-|uap-)/i.test(h)) return 'Router';
  if (/(nas|synology|qnap|truenas|proxmox|esxi|unraid|server|pihole|lquid8|docker|homelab|pi)/i.test(h)) return 'Server';
  if (/(esp|tasmota|shelly|hue|camera|cam|nvr|doorbell|thermostat|nest|ring|wyze|reolink|hikvision|dahua|tapo|kasa|meross|zigbee|zwave|iot)/i.test(h)) return 'IoT';
  if (/(macbook|imac|desktop|laptop|thinkpad|pc|workstation|win-|ubuntu|fedora|arch)/i.test(h)) return 'Computer';

  // 2. Definitive ports
  if (ports.has(62078)) return 'Phone';
  if (ports.has(9100) || ports.has(631) || ports.has(515)) return 'Printer';
  if (ports.has(554) || ports.has(1883) || ports.has(8883)) return 'IoT';

  // 3. Vendor hints
  if (/(ubiquiti|mikrotik|netgear|cisco|aruba|tp-link|asus|d-link)/i.test(v)) return 'Router';
  if (/(synology|qnap|super micro|raspberry pi|vmware|qemu|oracle virtualbox)/i.test(v)) return 'Server';
  if (/(sonos|roku)/i.test(v)) return 'Media Player';
  if (/(nintendo|sony interactive)/i.test(v)) return 'Game Console';
  if (/(espressif|philips lighting|signify|meross|wiznet|tuya|hikvision|dahua|reolink)/i.test(v)) return 'IoT';
  if (/(canon|seiko epson|brother|lexmark)/i.test(v)) return 'Printer';
  if (/(apple|dell|hp|lenovo|intel|asustek|asrock|micro-star|giga-byte|microsoft)/i.test(v)) return 'Computer';

  // 4. Secondary ports
  if (ports.has(3389)) return 'Computer';
  if (ports.has(22) && (ports.has(80) || ports.has(443) || ports.has(8000) || ports.has(8080) || ports.has(9000))) return 'Server';

  return '';
}

function ipIntToStr(num) {
  return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
}

function computeCidr(ip, netmask) {
  const ipParts = ip.split('.').map(Number);
  const maskParts = netmask.split('.').map(Number);
  const ipInt = (((ipParts[0] << 24) >>> 0) | (ipParts[1] << 16) | (ipParts[2] << 8) | ipParts[3]) >>> 0;
  const maskInt = (((maskParts[0] << 24) >>> 0) | (maskParts[1] << 16) | (maskParts[2] << 8) | maskParts[3]) >>> 0;
  let prefix = 0;
  for (let i = 31; i >= 0; i--) {
    if ((maskInt & (1 << i)) !== 0) prefix++;
    else break;
  }
  // Cap huge subnets (like /16 or /8) to /24 around host IP for fast auto-scans
  if (prefix < 22) {
    prefix = 24;
    const net24 = (ipInt & 0xffffff00) >>> 0;
    return `${ipIntToStr(net24)}/24`;
  }
  const netInt = (ipInt & maskInt) >>> 0;
  return `${ipIntToStr(netInt)}/${prefix}`;
}

function detectLocalNetworks() {
  const ifs = os.networkInterfaces();
  const seen = new Set();
  const out = [];

  for (const [name, addrs] of Object.entries(ifs)) {
    if (!addrs) continue;
    if (/^(lo|docker\d*|br-|veth|cni|flannel|cali|virbr|tailscale)/i.test(name)) continue;
    for (const a of addrs) {
      if (a.internal || a.family !== 'IPv4' || !a.netmask) continue;
      const cidr = computeCidr(a.address, a.netmask);
      if (!seen.has(cidr)) {
        seen.add(cidr);
        out.push({ interface: name, ip: a.address, cidr });
      }
    }
  }
  return out;
}

function parseProcNetArp(text) {
  const results = [];
  const lines = String(text || '').split(/\r?\n/);
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 4) continue;
    const ip = cols[0];
    const mac = normalizeMac(cols[3]);
    if (!ip || !mac || mac === '00:00:00:00:00:00') continue;
    results.push({ ip, mac, iface: cols[5] || '', source: 'arp' });
  }
  return results;
}

function parseIpNeighJson(jsonText) {
  let rows;
  try {
    rows = JSON.parse(String(jsonText || '[]'));
  } catch {
    return [];
  }
  if (!Array.isArray(rows)) return [];
  const results = [];
  for (const row of rows) {
    const ip = String(row.dst || '').trim();
    const mac = row.lladdr ? normalizeMac(row.lladdr) : '';
    const state = Array.isArray(row.state) ? row.state : [];
    if (!ip || !mac || mac === '00:00:00:00:00:00') continue;
    if (state.includes('FAILED') || state.includes('INCOMPLETE')) continue;
    if (/^fe80:/i.test(ip)) continue; // Skip link-local IPv6
    results.push({ ip, mac, iface: row.dev || '', source: 'neigh' });
  }
  return results;
}

function parseNmapXml(xmlText) {
  const results = [];
  const hostBlocks = String(xmlText || '').match(/<host\b[\s\S]*?<\/host>/g) || [];
  for (const block of hostBlocks) {
    if (!/<status\b[^>]*state="up"/.test(block)) continue;
    let ip = '';
    let ipv6 = '';
    let mac = '';
    let vendor = '';

    const addrMatches = block.matchAll(/<address\b([^>]+)\/>/g);
    for (const m of addrMatches) {
      const attrs = m[1];
      const addrType = attrs.match(/addrtype="([^"]+)"/)?.[1] || '';
      const addr = attrs.match(/addr="([^"]+)"/)?.[1] || '';
      const vend = attrs.match(/vendor="([^"]+)"/)?.[1] || '';
      if (addrType === 'ipv4') ip = addr;
      else if (addrType === 'ipv6' && !/^fe80:/i.test(addr)) ipv6 = addr;
      else if (addrType === 'mac') {
        mac = normalizeMac(addr);
        if (vend) vendor = vend;
      }
    }

    const hostname = block.match(/<hostname\b[^>]*name="([^"]+)"/)?.[1] || '';
    const srttRaw = block.match(/<times\b[^>]*srtt="(\d+)"/)?.[1];
    const responseTime = srttRaw ? Number((Number(srttRaw) / 1000).toFixed(2)) : null;

    if (ip) {
      results.push({ ip, ipv6, mac, vendor, hostname, response_time: responseTime, source: 'nmap' });
    }
  }
  return results;
}

const PROBE_PORTS = [21, 22, 23, 53, 80, 139, 443, 445, 631, 3389, 5000, 8000, 8080, 8443, 9000, 9100, 62078];
const WEB_PORTS = new Set([80, 443, 5000, 8000, 8080, 8443, 9000]);

function probeSinglePort(ip, port, timeoutMs = 350) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let done = false;
    const finish = (open) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve(open);
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
    sock.connect(port, ip);
  });
}

async function probeDevicePorts(ip) {
  const checks = await Promise.all(PROBE_PORTS.map(async (p) => ((await probeSinglePort(ip, p)) ? p : null)));
  const openPorts = checks.filter((p) => p !== null);
  const webUi = openPorts.some((p) => WEB_PORTS.has(p));
  const risks = [];
  if (openPorts.includes(23)) risks.push('Telnet (23) exposed — unencrypted remote shell');
  if (openPorts.includes(21)) risks.push('FTP (21) exposed — unencrypted file transfer');
  if (openPorts.includes(139)) risks.push('Legacy NetBIOS (139) exposed');
  if (openPorts.includes(3389)) risks.push('RDP (3389) exposed on LAN');
  return { openPorts, webUi, risks };
}

async function reverseHostname(ip) {
  try {
    const names = await Promise.race([
      dns.promises.reverse(ip),
      new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 400))
    ]);
    return Array.isArray(names) && names[0] ? names[0].replace(/\.+$/, '') : '';
  } catch {
    return '';
  }
}

const VALID_CIDR_RE = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/;

let scanProgress = {
  running: false,
  phase: 'idle',
  currentNetwork: '',
  progress: 0,
  foundCount: 0,
  startedAt: null,
  finishedAt: null,
  error: ''
};
let scanAbortController = null;
let continuousTimer = null;
let missingCheckTimer = null;
const dnsSightingThrottle = new Map();

function getScanProgress() {
  return { ...scanProgress };
}

function cancelScan() {
  if (scanAbortController) {
    scanAbortController.abort();
    return true;
  }
  return false;
}

async function startScan({ networks = null, serviceDetection = null } = {}) {
  if (scanProgress.running) {
    return { started: false, reason: 'Scan already in progress', progress: getScanProgress() };
  }

  const settings = db.getSettings();
  const useServiceProbe = serviceDetection !== null ? Boolean(serviceDetection) : Boolean(settings.lan?.serviceDetection);

  let targetCidrs = Array.isArray(networks) && networks.length > 0
    ? networks.map((s) => String(s).trim()).filter((s) => VALID_CIDR_RE.test(s))
    : (Array.isArray(settings.lan?.networks) && settings.lan.networks.length > 0
      ? settings.lan.networks.map((s) => String(s).trim()).filter((s) => VALID_CIDR_RE.test(s))
      : detectLocalNetworks().map((n) => n.cidr));

  scanAbortController = new AbortController();
  const signal = scanAbortController.signal;

  const beforeAt = Date.now();
  const beforeDevices = db.listLanDevicesRaw();

  scanProgress = {
    running: true,
    phase: 'discovering',
    currentNetwork: targetCidrs[0] || '',
    progress: 5,
    foundCount: 0,
    startedAt: beforeAt,
    finishedAt: null,
    error: ''
  };

  try {
    const discoveredByKey = new Map(); // ip -> info
    const ipv6ByMac = new Map();

    const mergeRecord = (rec) => {
      if (!rec.ip) return;
      if (rec.ip.includes(':')) {
        if (rec.mac) ipv6ByMac.set(rec.mac.toUpperCase(), rec.ip);
        return;
      }
      const existing = discoveredByKey.get(rec.ip) || {};
      discoveredByKey.set(rec.ip, {
        ip: rec.ip,
        ipv6: rec.ipv6 || existing.ipv6 || '',
        mac: rec.mac || existing.mac || '',
        vendor: rec.vendor || existing.vendor || '',
        hostname: rec.hostname || existing.hostname || '',
        response_time: rec.response_time !== undefined && rec.response_time !== null ? rec.response_time : (existing.response_time ?? null),
        source: rec.source || existing.source || 'scan'
      });
    };

    // Phase 1: nmap sweep per network
    for (let i = 0; i < targetCidrs.length; i++) {
      if (signal.aborted) throw new Error('Scan cancelled');
      const cidr = targetCidrs[i];
      scanProgress.currentNetwork = cidr;
      scanProgress.progress = Math.round(10 + (i / Math.max(1, targetCidrs.length)) * 45);
      try {
        const { stdout } = await execFileAsync(
          'nmap',
          ['-sn', '-PR', '-T4', '--max-rtt-timeout', '250ms', '--max-retries', '1', '-oX', '-', cidr],
          { signal, timeout: 45000, maxBuffer: 8 * 1024 * 1024 }
        );
        for (const host of parseNmapXml(stdout)) {
          mergeRecord(host);
        }
      } catch (err) {
        if (signal.aborted) throw new Error('Scan cancelled');
        // Fallback smoothly if nmap binary isn't installed in dev environment
        if (err.code !== 'ENOENT') {
          db.addDiagnostic('INFO', 'LAN_SCAN', `nmap scan on ${cidr}: ${err.message}`);
        }
      }
      scanProgress.foundCount = discoveredByKey.size;
    }

    // Phase 2: /proc/net/arp + ip -j neigh show (IPv4 & IPv6)
    scanProgress.phase = 'arp_neigh';
    scanProgress.progress = 60;
    try {
      if (fs.existsSync('/proc/net/arp')) {
        const arpText = fs.readFileSync('/proc/net/arp', 'utf8');
        for (const item of parseProcNetArp(arpText)) mergeRecord(item);
      }
    } catch { /* ignore */ }

    try {
      const { stdout } = await execFileAsync('ip', ['-j', 'neigh', 'show'], { signal, timeout: 5000 });
      for (const item of parseIpNeighJson(stdout)) mergeRecord(item);
    } catch { /* ignore */ }

    // Attach host's own active LAN NICs so the host running LQUID8 shows up
    for (const nic of detectLocalNetworks()) {
      const ifs = os.networkInterfaces()[nic.interface] || [];
      const v4 = ifs.find((a) => a.family === 'IPv4' && a.address === nic.ip);
      const v6 = ifs.find((a) => a.family === 'IPv6' && !a.internal && !a.address.startsWith('fe80:'));
      mergeRecord({
        ip: nic.ip,
        ipv6: v6 ? v6.address : '',
        mac: v4?.mac ? normalizeMac(v4.mac) : '',
        hostname: os.hostname(),
        source: 'local-host'
      });
    }

    // Attach dual-stack IPv6 by MAC & fill OUI vendor
    for (const rec of discoveredByKey.values()) {
      if (rec.mac) {
        rec.mac = normalizeMac(rec.mac);
        if (!rec.ipv6 && ipv6ByMac.has(rec.mac)) {
          rec.ipv6 = ipv6ByMac.get(rec.mac);
        }
        if (!rec.vendor) {
          rec.vendor = lookupVendor(rec.mac);
        }
      }
    }

    // Phase 3: Reverse PTR + optional service/port probe
    const items = [...discoveredByKey.values()];
    scanProgress.phase = useServiceProbe ? 'service_probe' : 'enriching';
    for (let i = 0; i < items.length; i++) {
      if (signal.aborted) throw new Error('Scan cancelled');
      const rec = items[i];
      if (!rec.hostname) {
        rec.hostname = await reverseHostname(rec.ip);
      }
      if (useServiceProbe) {
        const probe = await probeDevicePorts(rec.ip);
        rec.open_ports = probe.openPorts;
        rec.web_ui = probe.webUi;
        rec.risks = probe.risks;
      }
      rec.type = classifyDevice(rec.vendor, rec.hostname, rec.open_ports || []);
      rec.last_seen = Date.now();
      db.upsertLanDevice(rec);
      scanProgress.progress = Math.round(65 + ((i + 1) / Math.max(1, items.length)) * 30);
    }

    const afterAt = Date.now();
    const afterDevices = db.listLanDevicesRaw();
    const changes = webhooks.detectDeviceChanges(
      beforeDevices,
      afterDevices,
      beforeAt,
      afterAt,
      settings.lan?.offlineMinutes || 60
    );
    notificationHub.emitFromDeviceChanges(changes);
    await webhooks.deliverChanges(changes);

    scanProgress.running = false;
    scanProgress.phase = 'complete';
    scanProgress.progress = 100;
    scanProgress.foundCount = items.length;
    scanProgress.finishedAt = afterAt;
    scanAbortController = null;
    return {
      started: true,
      discovered: items.length,
      eventsTriggered: changes.length,
      progress: getScanProgress()
    };
  } catch (err) {
    scanProgress.running = false;
    scanProgress.phase = 'error';
    scanProgress.error = err.message;
    scanProgress.finishedAt = Date.now();
    scanAbortController = null;
    return { started: false, error: err.message, progress: getScanProgress() };
  }
}

/**
 * Passively records/updates a device when it sends a DNS query, enriching with ARP MAC if present.
 */
function recordDnsSighting(clientIp) {
  if (!clientIp || clientIp === '127.0.0.1' || clientIp === '::1') return;
  const now = Date.now();
  const last = dnsSightingThrottle.get(clientIp) || 0;
  if (now - last < 30000) return;
  dnsSightingThrottle.set(clientIp, now);

  let mac = '';
  let vendor = '';
  try {
    if (fs.existsSync('/proc/net/arp')) {
      const entries = parseProcNetArp(fs.readFileSync('/proc/net/arp', 'utf8'));
      const hit = entries.find((e) => e.ip === clientIp);
      if (hit) {
        mac = hit.mac;
        vendor = lookupVendor(mac);
      }
    }
  } catch { /* ignore */ }

  try {
    const existing = db.getLanDeviceByIp(clientIp);
    const type = existing?.custom_type ? existing.type : classifyDevice(vendor || existing?.vendor || '', existing?.hostname || '', existing?.open_ports || []);
    db.upsertLanDevice({
      ip: clientIp,
      mac,
      vendor,
      type,
      last_seen: now,
      source: 'dns'
    });
  } catch { /* ignore */ }
}

/**
 * Returns LAN devices enriched with online/unexpected/missing status,
 * 24h DNS query metrics (IPv4 + IPv6 combined), and assigned Pi-hole groups.
 */
function listEnrichedDevices() {
  const settings = db.getSettings();
  const offlineMs = (Number(settings.lan?.offlineMinutes || 60)) * 60 * 1000;
  const recentMs = 5 * 60 * 1000;
  const now = Date.now();

  const devices = db.listLanDevicesRaw();
  const metricsMap = db.getDeviceDnsMetrics24h();
  const piholeClients = db.listClients();

  const findClientGroups = (dev) => {
    const ips = [dev.ip, dev.ipv6].filter(Boolean).map((s) => s.toLowerCase());
    const mac = (dev.mac || '').toLowerCase();
    const groups = new Set();
    let matched = false;
    for (const c of piholeClients) {
      const idLower = c.ip.toLowerCase();
      if (ips.includes(idLower) || (mac && idLower === mac)) {
        matched = true;
        for (const g of c.groups || []) groups.add(g);
      }
    }
    return matched ? [...groups] : [0];
  };

  return devices.map((d) => {
    const online = (now - Number(d.last_seen || 0)) < offlineMs;
    const recent = (now - Number(d.last_seen || 0)) < recentMs;
    const unexpected = !d.expected && online;
    const missing = d.expected && !online;

    const m4 = metricsMap.get(d.ip);
    const m6 = d.ipv6 ? metricsMap.get(d.ipv6) : null;
    const totalQ = (m4?.total_queries_24h || 0) + (m6?.total_queries_24h || 0);
    const blockedQ = (m4?.blocked_queries_24h || 0) + (m6?.blocked_queries_24h || 0);
    const latest = (m6 && (!m4 || m6.last_query_at > m4.last_query_at)) ? m6 : m4;

    return {
      ...d,
      online,
      recent,
      unexpected,
      missing,
      total_queries_24h: totalQ,
      blocked_queries_24h: blockedQ,
      block_percent_24h: totalQ > 0 ? Number(((blockedQ / totalQ) * 100).toFixed(1)) : 0,
      last_query_domain: latest?.last_query_domain || '',
      last_query_status: latest?.last_query_status || '',
      last_query_at: latest?.last_query_at || 0,
      pihole_groups: findClientGroups(d)
    };
  });
}

function queryTailscaleSocket(socketPath = '/var/run/tailscale/tailscaled.sock') {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(socketPath)) {
      const err = new Error('Tailscale socket not found');
      err.code = 'ENOENT';
      reject(err);
      return;
    }
    const req = http.request(
      {
        socketPath,
        path: '/localapi/v0/status',
        method: 'GET',
        headers: { Host: 'local-tailscaled.sock' },
        timeout: 3500
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode && res.statusCode >= 400) {
            const err = new Error(`Tailscale LocalAPI HTTP ${res.statusCode}`);
            err.statusCode = res.statusCode;
            reject(err);
            return;
          }
          try {
            resolve(JSON.parse(body));
          } catch (parseErr) {
            reject(parseErr);
          }
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('Tailscale LocalAPI timeout'));
    });
    req.on('error', reject);
    req.end();
  });
}

function mapTailscaleNode(node, isSelf = false) {
  const ips = Array.isArray(node?.TailscaleIPs) ? node.TailscaleIPs : [];
  const ipv4 = ips.find((i) => !i.includes(':')) || ips[0] || '';
  const ipv6 = ips.find((i) => i.includes(':')) || '';
  const curAddr = String(node?.CurAddr || '').trim();
  const relay = String(node?.Relay || '').trim();
  const online = Boolean(node?.Online);
  const active = Boolean(node?.Active);
  let connection = 'Offline';
  if (online) {
    if (curAddr) connection = `Direct (${curAddr})`;
    else if (relay) connection = `DERP (${relay.toUpperCase()})`;
    else if (isSelf) connection = relay ? `Local (${relay.toUpperCase()})` : 'Local';
    else connection = 'Idle';
  }
  const rxBytes = Number(node?.RxBytes || 0);
  const txBytes = Number(node?.TxBytes || 0);
  return {
    id: node?.ID || '',
    hostname: node?.HostName || '',
    dns_name: (node?.DNSName || '').replace(/\.$/, ''),
    ip: ipv4,
    ipv6,
    os: node?.OS || '',
    online,
    active,
    connection,
    relay: relay ? relay.toUpperCase() : '',
    cur_addr: curAddr,
    rx_mb: Math.round((rxBytes / (1024 * 1024)) * 100) / 100,
    tx_mb: Math.round((txBytes / (1024 * 1024)) * 100) / 100,
    last_seen: node?.LastSeen || null,
    exit_node: Boolean(node?.ExitNode),
    exit_node_option: Boolean(node?.ExitNodeOption),
    is_self: isSelf
  };
}

async function getTailscaleStatus() {
  try {
    let data;
    let source = 'socket';
    try {
      data = await queryTailscaleSocket('/var/run/tailscale/tailscaled.sock');
    } catch {
      source = 'cli';
      const { stdout } = await execFileAsync('tailscale', ['status', '--json'], { timeout: 4000 });
      data = JSON.parse(stdout);
    }
    const self = data.Self ? mapTailscaleNode(data.Self, true) : null;
    const peersObj = data.Peer || {};
    const peers = Object.values(peersObj)
      .map((p) => mapTailscaleNode(p, false))
      .sort((a, b) => Number(b.online) - Number(a.online) || a.hostname.localeCompare(b.hostname));

    const onlinePeers = peers.filter((p) => p.online).length;

    return {
      installed: true,
      running: true,
      source,
      connected: data.BackendState === 'Running',
      backend_state: data.BackendState || 'Unknown',
      version: data.Version || '',
      tailnet_name: data.CurrentTailnet?.Name || '',
      magic_dns_suffix: data.MagicDNSSuffix || '',
      self_ip: self?.ip || '',
      self_hostname: self?.hostname || '',
      self,
      peer_count: peers.length,
      online_peers: onlinePeers,
      peers
    };
  } catch (err) {
    return {
      installed: err.code !== 'ENOENT',
      running: false,
      source: 'none',
      connected: false,
      backend_state: err.code === 'ENOENT' ? 'NotInstalled' : 'NotRunning',
      version: '',
      tailnet_name: '',
      magic_dns_suffix: '',
      self_ip: '',
      self_hostname: '',
      self: null,
      peer_count: 0,
      online_peers: 0,
      peers: []
    };
  }
}

async function syncTailscalePeers() {
  const ts = await getTailscaleStatus();
  if (!ts.connected) return { synced: 0, status: ts };
  let count = 0;
  for (const p of ts.peers) {
    if (!p.ip) continue;
    db.upsertLanDevice({
      ip: p.ip,
      ipv6: p.ipv6,
      hostname: p.hostname || p.dns_name,
      vendor: `Tailscale (${p.os || 'Peer'})`,
      type: classifyDevice('', p.hostname, []),
      group: 'Tailscale',
      last_seen: p.online ? Date.now() : (Date.now() - 2 * 3600 * 1000),
      source: 'tailscale'
    });
    count++;
  }
  return { synced: count, status: ts };
}

async function checkMissingDevicesAndAlert() {
  const settings = db.getSettings();
  const now = Date.now();
  const since = Number(settings.lan?.missingCheckedAt || 0);
  const devices = db.listLanDevicesRaw();
  const changes = webhooks.detectMissingDevices(devices, since, now, settings.lan?.offlineMinutes || 60);
  db.patchSettings({ lan: { missingCheckedAt: now } });
  if (changes.length > 0) {
    notificationHub.emitFromDeviceChanges(changes);
    await webhooks.deliverChanges(changes);
  }
  return changes;
}

function startBackgroundTimers() {
  stopBackgroundTimers();

  const scheduleNextScan = () => {
    const settings = db.getSettings();
    const intervalSec = Math.max(30, Number(settings.lan?.intervalSeconds || 300));
    continuousTimer = setTimeout(async () => {
      try {
        const cur = db.getSettings();
        if (cur.lan?.continuousScan && cur.ui?.setupCompleted) {
          await startScan();
        }
      } catch { /* ignore */ }
      scheduleNextScan();
    }, intervalSec * 1000);
    if (continuousTimer.unref) continuousTimer.unref();
  };
  scheduleNextScan();

  missingCheckTimer = setInterval(() => {
    checkMissingDevicesAndAlert().catch(() => {});
  }, 60 * 1000);
  if (missingCheckTimer.unref) missingCheckTimer.unref();
}

function stopBackgroundTimers() {
  if (continuousTimer) {
    clearTimeout(continuousTimer);
    continuousTimer = null;
  }
  if (missingCheckTimer) {
    clearInterval(missingCheckTimer);
    missingCheckTimer = null;
  }
}

module.exports = {
  KNOWN_TYPES,
  normalizeMac,
  lookupVendor,
  classifyDevice,
  detectLocalNetworks,
  parseProcNetArp,
  parseIpNeighJson,
  parseNmapXml,
  startScan,
  cancelScan,
  getScanProgress,
  recordDnsSighting,
  listEnrichedDevices,
  getTailscaleStatus,
  syncTailscalePeers,
  checkMissingDevicesAndAlert,
  startBackgroundTimers,
  stopBackgroundTimers
};
