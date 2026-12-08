'use strict';

const dgram = require('node:dgram');
const fs = require('node:fs');
const os = require('node:os');

/**
 * Builds a 102-byte Wake-on-LAN magic packet: 6x 0xFF followed by 16x MAC bytes.
 */
function buildMagicPacket(mac) {
  const hex = String(mac || '').replace(/[^a-fA-F0-9]/g, '');
  if (hex.length !== 12) {
    throw new Error(`Invalid MAC address for Wake-on-LAN: "${mac}"`);
  }
  const macBuf = Buffer.from(hex, 'hex');
  const packet = Buffer.alloc(6 + 16 * 6);
  packet.fill(0xff, 0, 6);
  for (let i = 0; i < 16; i++) {
    macBuf.copy(packet, 6 + i * 6);
  }
  return packet;
}

function getSubnetBroadcasts() {
  const out = new Set(['255.255.255.255']);
  const ifs = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(ifs)) {
    if (!addrs || /^(lo|docker|br-|veth|virbr|tailscale)/i.test(name)) continue;
    for (const a of addrs) {
      if (a.internal || a.family !== 'IPv4' || !a.netmask) continue;
      const ipP = a.address.split('.').map(Number);
      const mkP = a.netmask.split('.').map(Number);
      const bcast = ipP.map((oct, idx) => (oct | (~mkP[idx] & 255))).join('.');
      out.add(bcast);
    }
  }
  return [...out];
}

/**
 * Sends Wake-on-LAN magic packets to UDP port 9 (and 7) on global + subnet broadcast addresses.
 */
async function sendWakeOnLan(mac, customBroadcast = null) {
  const packet = buildMagicPacket(mac);
  const targets = customBroadcast ? [customBroadcast] : getSubnetBroadcasts();

  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    sock.once('error', (err) => {
      try { sock.close(); } catch { /* ignore */ }
      reject(err);
    });
    sock.bind(0, () => {
      try {
        sock.setBroadcast(true);
      } catch (err) {
        try { sock.close(); } catch { /* ignore */ }
        return reject(err);
      }

      let pending = targets.length * 2;
      const done = () => {
        pending--;
        if (pending <= 0) {
          try { sock.close(); } catch { /* ignore */ }
          resolve({ sent: true, mac, targets, bytes: packet.length });
        }
      };

      for (const addr of targets) {
        sock.send(packet, 0, packet.length, 9, addr, done);
        sock.send(packet, 0, packet.length, 7, addr, done);
      }
    });
  });
}

/**
 * Reads /proc/net/route to detect the host's default IPv4 gateway IP.
 */
function detectDefaultGateway() {
  try {
    if (!fs.existsSync('/proc/net/route')) return '';
    const lines = fs.readFileSync('/proc/net/route', 'utf8').split(/\r?\n/);
    for (let i = 1; i < lines.length; i++) {
      const cols = lines[i].trim().split(/\s+/);
      if (cols.length >= 3 && cols[1] === '00000000' && cols[2] && cols[2] !== '00000000') {
        const hex = cols[2].padStart(8, '0');
        // Little-endian hex on x86/arm64 Linux
        const bytes = [
          parseInt(hex.slice(6, 8), 16),
          parseInt(hex.slice(4, 6), 16),
          parseInt(hex.slice(2, 4), 16),
          parseInt(hex.slice(0, 2), 16)
        ];
        if (bytes.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)) {
          return bytes.join('.');
        }
      }
    }
  } catch { /* ignore */ }
  return '';
}

module.exports = {
  buildMagicPacket,
  sendWakeOnLan,
  detectDefaultGateway
};
