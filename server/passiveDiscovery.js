'use strict';

const dgram = require('node:dgram');
const fs = require('node:fs');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const dnsPacket = require('dns-packet');
const db = require('./db');
const lanScanner = require('./lanScanner');
const webhooks = require('./webhooks');
const notificationHub = require('./notificationHub');

const execFileAsync = promisify(execFile);

const MDNS_ADDR = '224.0.0.251';
const MDNS_PORT = 5353;

const FRIENDLY_MDNS_SERVICES = {
  '_airplay._tcp.local': 'AirPlay',
  '_raop._tcp.local': 'AirPlay Audio',
  '_googlecast._tcp.local': 'Chromecast',
  '_ipp._tcp.local': 'IPP Printer',
  '_ipps._tcp.local': 'IPPS Printer',
  '_printer._tcp.local': 'Printer',
  '_http._tcp.local': 'HTTP Web',
  '_https._tcp.local': 'HTTPS Web',
  '_hap._tcp.local': 'HomeKit',
  '_homekit._tcp.local': 'HomeKit',
  '_smb._tcp.local': 'SMB File Share',
  '_ssh._tcp.local': 'SSH',
  '_sftp-ssh._tcp.local': 'SFTP',
  '_spotify-connect._tcp.local': 'Spotify Connect',
  '_sonos._tcp.local': 'Sonos',
  '_esphomelib._tcp.local': 'ESPHome IoT',
  '_matter._tcp.local': 'Matter IoT',
  '_onvif._tcp.local': 'ONVIF Camera'
};

let mdnsSocket = null;
let dhcpSocket = null;
let arpWatchTimer = null;
let ssdpTimer = null;
let mdnsRunning = false;
let dhcpSnooperRunning = false;
let mdnsPacketCount = 0;

function cleanHostnameDisplay(raw) {
  let s = String(raw || '').trim();
  s = s.replace(/\.(local|lan)\.?$/i, '').trim();
  return s;
}

function isGibberishHostname(raw) {
  const s = cleanHostnameDisplay(raw);
  if (!s) return true;
  if (s.startsWith('_')) return true; // _adb, _dosvc, _airplay
  // Pure UUID (8-4-4-4-12) or hex-heavy UUID
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return true;
  // android_<hex> or chromecast-hd-<hex> or sbg-<random>
  if (/^android[_-][0-9a-z]{6,}$/i.test(s)) return true;
  if (/^chromecast[-_a-z0-9]*-[0-9a-f]{12,}$/i.test(s)) return true;
  // Long raw hex string (MAC/UUID without dashes)
  if (/^[0-9a-f]{12,}$/i.test(s)) return true;
  return false;
}

function parseTxtKv(txtData) {
  const out = {};
  const parts = Array.isArray(txtData) ? txtData : [txtData];
  for (const p of parts) {
    const str = Buffer.isBuffer(p) ? p.toString('utf8') : String(p || '');
    const eq = str.indexOf('=');
    if (eq > 0) {
      out[str.slice(0, eq).trim().toLowerCase()] = str.slice(eq + 1).trim();
    }
  }
  return out;
}

function extractMdnsInfo(packet) {
  const services = new Set();
  let friendlyName = '';
  let hostname = '';
  const allRecords = [
    ...(packet.answers || []),
    ...(packet.additionals || [])
  ];

  for (const rec of allRecords) {
    const name = String(rec.name || '').toLowerCase().replace(/\.+$/, '');
    if (rec.type === 'TXT' && rec.data) {
      const kv = parseTxtKv(rec.data);
      // Google Cast, AirPlay, Printers put human-readable device name in `fn` or `ty`
      const cand = kv.fn || kv.ty || kv.n || '';
      if (cand && cand.length >= 2 && cand.length <= 64 && !isGibberishHostname(cand)) {
        friendlyName = cand;
      }
    } else if (rec.type === 'PTR' && typeof rec.data === 'string') {
      const ptrTarget = rec.data.replace(/\.+$/, '');
      if (FRIENDLY_MDNS_SERVICES[name]) {
        services.add(FRIENDLY_MDNS_SERVICES[name]);
      } else if (name.includes('._tcp.local') || name.includes('._udp.local')) {
        services.add(name.replace(/\.local$/, ''));
      }
      const dotIdx = ptrTarget.indexOf('._');
      if (dotIdx > 0 && !hostname) {
        const inst = ptrTarget.slice(0, dotIdx).replace(/\\ /g, ' ').trim();
        // Strip trailing Chromecast/AirPlay UUID suffix like "Living Room TV-f057991e..."
        const stripped = inst.replace(/-[0-9a-f]{16,}$/i, '').trim();
        if (stripped.length >= 2 && stripped.length <= 48 && !isGibberishHostname(stripped)) {
          hostname = stripped;
        }
      }
    } else if (rec.type === 'A' && name.endsWith('.local')) {
      const bare = cleanHostnameDisplay(name);
      if (bare && !bare.includes('.') && !isGibberishHostname(bare) && !hostname) {
        hostname = bare;
      }
    } else if (rec.type === 'SRV' && rec.data?.target) {
      const tgt = cleanHostnameDisplay(rec.data.target);
      if (tgt && !tgt.includes('.') && !isGibberishHostname(tgt) && !hostname) {
        hostname = tgt;
      }
    }
  }
  return { services: [...services], hostname: friendlyName || hostname };
}

function startMdnsListener() {
  stopMdnsListener();
  const settings = db.getSettings();
  if (settings.lan?.passiveMdns === false) return;

  try {
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    sock.on('error', () => {
      mdnsRunning = false;
    });
    sock.on('message', (msg, rinfo) => {
      mdnsPacketCount++;
      const ip = rinfo.address;
      if (!ip || ip === '127.0.0.1') return;
      try {
        const pkt = dnsPacket.decode(msg);
        const info = extractMdnsInfo(pkt);
        if (info.services.length > 0 || info.hostname) {
          const existing = db.getLanDeviceByIp(ip);
          if (!existing) {
            const created = db.upsertLanDevice({
              ip,
              hostname: info.hostname,
              type: lanScanner.classifyDevice('', info.hostname, []),
              last_seen: Date.now(),
              source: 'mdns'
            });
            notificationHub.emitFromDeviceChanges([{ event: 'device.new', device: created || { ip, hostname: info.hostname } }]);
          }
          db.mergeDeviceMdnsServices(ip, info.services, info.hostname);
        }
      } catch {
        // Ignore malformed multicast packet
      }
    });
    sock.bind(MDNS_PORT, () => {
      try {
        sock.addMembership(MDNS_ADDR);
        mdnsRunning = true;
      } catch {
        mdnsRunning = false;
      }
    });
    mdnsSocket = sock;
  } catch {
    mdnsRunning = false;
  }
}

function stopMdnsListener() {
  mdnsRunning = false;
  if (mdnsSocket) {
    try { mdnsSocket.close(); } catch { /* ignore */ }
    mdnsSocket = null;
  }
}

/**
 * Lightweight 15-second ARP/Neighbor watcher so new/moved LAN devices are caught immediately
 * without waiting for the periodic full nmap sweep.
 */
async function runArpWatchTick() {
  const beforeAt = Date.now();
  const beforeDevices = db.listLanDevicesRaw();
  const discovered = new Map();

  try {
    if (fs.existsSync('/proc/net/arp')) {
      for (const item of lanScanner.parseProcNetArp(fs.readFileSync('/proc/net/arp', 'utf8'))) {
        discovered.set(item.ip, item);
      }
    }
  } catch { /* ignore */ }

  try {
    const { stdout } = await execFileAsync('ip', ['-j', 'neigh', 'show'], { timeout: 3000 });
    for (const item of lanScanner.parseIpNeighJson(stdout)) {
      if (!item.ip.includes(':')) {
        discovered.set(item.ip, item);
      }
    }
  } catch { /* ignore */ }

  if (discovered.size === 0) return;

  const settings = db.getSettings();
  const offlineThresholdMs = Math.max(2, Number(settings.lan?.offlineMinutes || 60)) * 60 * 1000;
  let anyNewOrMoved = false;
  const reconnectedEvents = [];
  for (const item of discovered.values()) {
    const existingByMac = item.mac ? db.getLanDeviceByMac(item.mac) : null;
    const existingByIp = db.getLanDeviceByIp(item.ip);
    const existing = existingByMac || existingByIp;
    if (!existingByMac && !existingByIp) {
      anyNewOrMoved = true;
    } else if (existingByMac && existingByMac.ip !== item.ip) {
      anyNewOrMoved = true;
    }

    const wasOffline = existing && existing.last_seen && (beforeAt - Number(existing.last_seen)) > offlineThresholdMs;
    const vendor = lanScanner.lookupVendor(item.mac);
    const saved = db.upsertLanDevice({
      ip: item.ip,
      mac: item.mac,
      vendor,
      type: lanScanner.classifyDevice(vendor, existingByIp?.hostname || '', existingByIp?.open_ports || []),
      last_seen: Date.now(),
      source: 'arp-watch'
    });
    if (wasOffline && saved) {
      reconnectedEvents.push({ event: 'device.connected', device: saved });
    }
  }

  if (reconnectedEvents.length > 0) {
    notificationHub.emitFromDeviceChanges(reconnectedEvents);
  }

  if (anyNewOrMoved && beforeDevices.length > 0) {
    const afterAt = Date.now();
    const afterDevices = db.listLanDevicesRaw();
    const changes = webhooks.detectDeviceChanges(beforeDevices, afterDevices, beforeAt, afterAt, settings.lan?.offlineMinutes || 60);
    if (changes.length > 0) {
      notificationHub.emitFromDeviceChanges(changes);
      await webhooks.deliverChanges(changes).catch(() => {});
    }
  }
}

function parseDhcpOption12(msg) {
  // BOOTP/DHCP minimum packet is 240 bytes with magic cookie 0x63825363 at offset 236
  if (!Buffer.isBuffer(msg) || msg.length < 244) return null;
  if (msg[0] !== 1) return null; // BOOTREQUEST from client only
  if (msg[236] !== 0x63 || msg[237] !== 0x82 || msg[238] !== 0x53 || msg[239] !== 0x63) return null;

  const macBytes = msg.subarray(28, 34);
  const mac = [...macBytes].map((b) => b.toString(16).padStart(2, '0')).join(':').toUpperCase();
  if (mac === '00:00:00:00:00:00') return null;

  const ciaddr = `${msg[12]}.${msg[13]}.${msg[14]}.${msg[15]}`;
  let requestedIp = ciaddr !== '0.0.0.0' ? ciaddr : '';
  let hostname = '';

  let off = 240;
  while (off < msg.length) {
    const code = msg[off++];
    if (code === 255) break;
    if (code === 0) continue;
    if (off >= msg.length) break;
    const len = msg[off++];
    if (off + len > msg.length) break;
    const val = msg.subarray(off, off + len);
    if (code === 12) {
      hostname = val.toString('utf8').replace(/[\x00-\x1f]/g, '').trim();
    } else if (code === 50 && len === 4) {
      requestedIp = `${val[0]}.${val[1]}.${val[2]}.${val[3]}`;
    }
    off += len;
  }

  if (!hostname || isGibberishHostname(hostname)) return null;
  return { mac, ip: requestedIp, hostname };
}

function startDhcpSnooper() {
  stopDhcpSnooper();
  try {
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    sock.on('error', () => { dhcpSnooperRunning = false; });
    sock.on('message', (msg) => {
      try {
        const info = parseDhcpOption12(msg);
        if (!info) return;
        const existing = db.getLanDeviceByMac(info.mac) || (info.ip ? db.getLanDeviceByIp(info.ip) : null);
        if (existing) {
          db.upsertLanDevice({
            ip: info.ip || existing.ip,
            mac: info.mac,
            hostname: info.hostname,
            last_seen: Date.now(),
            source: 'dhcp-snoop'
          });
        } else if (info.ip) {
          const vendor = lanScanner.lookupVendor(info.mac);
          const created = db.upsertLanDevice({
            ip: info.ip,
            mac: info.mac,
            hostname: info.hostname,
            vendor,
            type: lanScanner.classifyDevice(vendor, info.hostname, []),
            last_seen: Date.now(),
            source: 'dhcp-snoop'
          });
          notificationHub.emitFromDeviceChanges([{ event: 'device.new', device: created || info }]);
        }
      } catch { /* ignore */ }
    });
    sock.bind(67, () => {
      try { sock.setBroadcast(true); } catch { /* ignore */ }
      dhcpSnooperRunning = true;
    });
    dhcpSocket = sock;
  } catch {
    dhcpSnooperRunning = false;
  }
}

function stopDhcpSnooper() {
  dhcpSnooperRunning = false;
  if (dhcpSocket) {
    try { dhcpSocket.close(); } catch { /* ignore */ }
    dhcpSocket = null;
  }
}

async function discoverSsdpFriendlyNames() {
  const locations = new Map();
  await new Promise((resolve) => {
    let sock;
    try {
      sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      sock.on('error', () => {});
      sock.on('message', (msg, rinfo) => {
        const txt = msg.toString('utf8');
        const m = txt.match(/LOCATION:\s*(\S+)/i);
        if (m && rinfo.address && !locations.has(rinfo.address)) {
          locations.set(rinfo.address, m[1].trim());
        }
      });
      sock.bind(() => {
        const q = Buffer.from(
          'M-SEARCH * HTTP/1.1\r\n' +
          'HOST: 239.255.255.250:1900\r\n' +
          'MAN: "ssdp:discover"\r\n' +
          'MX: 2\r\n' +
          'ST: ssdp:all\r\n\r\n'
        );
        try { sock.send(q, 1900, '239.255.255.250'); } catch { /* ignore */ }
        setTimeout(() => {
          try { sock.close(); } catch { /* ignore */ }
          resolve();
        }, 2500);
      });
    } catch {
      resolve();
    }
  });

  const found = [];
  for (const [ip, url] of locations.entries()) {
    try {
      const resp = await fetch(url, { signal: AbortSignal.timeout(2000) });
      if (!resp.ok) continue;
      const xml = await resp.text();
      const friendlyName = xml.match(/<friendlyName>([^<]+)<\/friendlyName>/i)?.[1]?.trim() || '';
      const modelName = xml.match(/<modelName>([^<]+)<\/modelName>/i)?.[1]?.trim() || '';
      if (friendlyName && !isGibberishHostname(friendlyName)) {
        const existing = db.getLanDeviceByIp(ip);
        if (existing) {
          db.upsertLanDevice({
            ip,
            mac: existing.mac,
            hostname: friendlyName,
            type: existing.custom_type ? existing.type : lanScanner.classifyDevice(existing.vendor, `${friendlyName} ${modelName}`, existing.open_ports),
            last_seen: Date.now(),
            source: 'ssdp'
          });
        }
        found.push({ ip, friendlyName, modelName });
      }
    } catch { /* ignore */ }
  }
  return found;
}

function queryNetbiosName(ip, timeoutMs = 800) {
  return new Promise((resolve) => {
    let sock;
    let done = false;
    const finish = (val) => {
      if (done) return;
      done = true;
      try { sock?.close(); } catch { /* ignore */ }
      resolve(val);
    };
    try {
      sock = dgram.createSocket('udp4');
      // Standard NBSTAT wildcard query packet
      const pkt = Buffer.from([
        0xa2, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x43, 0x4b, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21, 0x00, 0x01
      ]);
      const timer = setTimeout(() => finish(''), timeoutMs);
      sock.on('error', () => { clearTimeout(timer); finish(''); });
      sock.on('message', (msg) => {
        clearTimeout(timer);
        if (msg.length < 57) return finish('');
        const numNames = msg[56];
        let off = 57;
        for (let i = 0; i < numNames && off + 18 <= msg.length; i++) {
          const name = msg.subarray(off, off + 15).toString('ascii').trim();
          const suffix = msg[off + 15];
          const flags = msg.readUInt16BE(off + 16);
          const isGroup = (flags & 0x8000) !== 0;
          if (!isGroup && (suffix === 0x00 || suffix === 0x20) && name && !isGibberishHostname(name)) {
            return finish(name);
          }
          off += 18;
        }
        finish('');
      });
      sock.send(pkt, 137, ip);
    } catch {
      finish('');
    }
  });
}

function startPassiveDiscovery() {
  startMdnsListener();
  startDhcpSnooper();
  stopArpWatch();
  const settings = db.getSettings();
  const sec = Math.max(10, Number(settings.lan?.arpWatchSeconds || 15));
  arpWatchTimer = setInterval(() => {
    runArpWatchTick().catch(() => {});
  }, sec * 1000);
  if (arpWatchTimer.unref) arpWatchTimer.unref();

  // Discover SSDP/UPnP friendly names on startup and every 5 minutes
  const bootSsdp = setTimeout(() => { discoverSsdpFriendlyNames().catch(() => {}); }, 3000);
  if (bootSsdp.unref) bootSsdp.unref();
  if (ssdpTimer) clearInterval(ssdpTimer);
  ssdpTimer = setInterval(() => { discoverSsdpFriendlyNames().catch(() => {}); }, 5 * 60 * 1000);
  if (ssdpTimer.unref) ssdpTimer.unref();
}

function stopArpWatch() {
  if (arpWatchTimer) {
    clearInterval(arpWatchTimer);
    arpWatchTimer = null;
  }
}

function stopPassiveDiscovery() {
  stopMdnsListener();
  stopDhcpSnooper();
  stopArpWatch();
  if (ssdpTimer) {
    clearInterval(ssdpTimer);
    ssdpTimer = null;
  }
}

function getPassiveStatus() {
  return {
    mdnsRunning,
    dhcpSnooperRunning,
    mdnsPacketsSeen: mdnsPacketCount,
    arpWatchActive: Boolean(arpWatchTimer)
  };
}

module.exports = {
  cleanHostnameDisplay,
  isGibberishHostname,
  extractMdnsInfo,
  discoverSsdpFriendlyNames,
  queryNetbiosName,
  startPassiveDiscovery,
  stopPassiveDiscovery,
  runArpWatchTick,
  getPassiveStatus
};
