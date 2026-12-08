'use strict';

const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const db = require('./db');

const execFileAsync = promisify(execFile);

let snmpTimer = null;

function parseSnmpWalkOutput(stdout) {
  const map = new Map();
  for (const line of String(stdout || '').split(/\r?\n/)) {
    // Format with -On: .1.3.6.1.2.1.2.2.1.2.1 = STRING: lo
    const m = line.match(/^\.?[\d.]+\.(\d+)\s*=\s*(?:STRING|INTEGER|Counter32|Counter64|Gauge32|Timeticks|OID):\s*(.*)$/i);
    if (m) {
      let val = m[2].trim();
      const paren = val.match(/^up\(1\)|down\(2\)|([^(]+)\(\d+\)$/);
      if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
      if (paren && val.includes('(')) val = val.replace(/\(\d+\)$/, '');
      map.set(m[1], val);
    }
  }
  return map;
}

async function snmpWalk(target, oid) {
  const { stdout } = await execFileAsync(
    'snmpwalk',
    ['-v', target.version || '2c', '-c', target.community || 'public', '-On', '-t', '2', '-r', '1', `${target.host}:${target.port || 161}`, oid],
    { timeout: 8000, maxBuffer: 2 * 1024 * 1024 }
  );
  return parseSnmpWalkOutput(stdout);
}

async function snmpGetScalar(target, oid) {
  try {
    const { stdout } = await execFileAsync(
      'snmpget',
      ['-v', target.version || '2c', '-c', target.community || 'public', '-Oqv', '-t', '2', '-r', '1', `${target.host}:${target.port || 161}`, oid],
      { timeout: 5000 }
    );
    return stdout.trim().replace(/^"|"$/g, '');
  } catch {
    return '';
  }
}

async function pollSnmpTarget(target) {
  const now = Date.now();
  try {
    const [sysName, sysUptime, descrMap, statusMap, inMap, outMap] = await Promise.all([
      snmpGetScalar(target, '1.3.6.1.2.1.1.5.0'),
      snmpGetScalar(target, '1.3.6.1.2.1.1.3.0'),
      snmpWalk(target, '1.3.6.1.2.1.2.2.1.2'),   // ifDescr
      snmpWalk(target, '1.3.6.1.2.1.2.2.1.8'),   // ifOperStatus
      snmpWalk(target, '1.3.6.1.2.1.2.2.1.10'),  // ifInOctets
      snmpWalk(target, '1.3.6.1.2.1.2.2.1.16')   // ifOutOctets
    ]);

    let totalIn = 0;
    let totalOut = 0;
    const interfaces = [];

    for (const [idx, name] of descrMap.entries()) {
      const oper = statusMap.get(idx) || 'unknown';
      const inOct = Number(inMap.get(idx) || 0);
      const outOct = Number(outMap.get(idx) || 0);
      if (!/^(lo|docker|veth|br-)/i.test(name)) {
        totalIn += inOct;
        totalOut += outOct;
      }
      interfaces.push({
        index: idx,
        name,
        status: oper,
        in_octets: inOct,
        out_octets: outOct
      });
    }

    let inMbps = 0;
    let outMbps = 0;
    if (target.last_checked && target.last_in_octets !== null && target.last_out_octets !== null) {
      const dtSec = Math.max(1, (now - target.last_checked) / 1000);
      const dIn = totalIn >= target.last_in_octets ? (totalIn - target.last_in_octets) : 0;
      const dOut = totalOut >= target.last_out_octets ? (totalOut - target.last_out_octets) : 0;
      inMbps = Number(((dIn * 8) / (dtSec * 1e6)).toFixed(3));
      outMbps = Number(((dOut * 8) / (dtSec * 1e6)).toFixed(3));
    }

    return db.updateSnmpTargetPoll(target.id, {
      sys_name: sysName,
      sys_uptime: sysUptime,
      interfaces: interfaces.slice(0, 48),
      last_in_octets: totalIn,
      last_out_octets: totalOut,
      last_in_mbps: inMbps,
      last_out_mbps: outMbps,
      error: '',
      checked_at: now
    });
  } catch (err) {
    return db.updateSnmpTargetPoll(target.id, {
      sys_name: target.sys_name || '',
      sys_uptime: target.sys_uptime || '',
      interfaces: target.interfaces || [],
      last_in_octets: target.last_in_octets,
      last_out_octets: target.last_out_octets,
      last_in_mbps: 0,
      last_out_mbps: 0,
      error: err.message || 'SNMP poll failed',
      checked_at: now
    });
  }
}

async function pollAllSnmp() {
  const targets = db.listSnmpTargets().filter((t) => t.enabled);
  const out = [];
  for (const t of targets) {
    out.push(await pollSnmpTarget(t));
  }
  return out;
}

function startSnmpPoller() {
  stopSnmpPoller();
  snmpTimer = setInterval(() => {
    pollAllSnmp().catch(() => {});
  }, 60 * 1000);
  if (snmpTimer.unref) snmpTimer.unref();
}

function stopSnmpPoller() {
  if (snmpTimer) {
    clearInterval(snmpTimer);
    snmpTimer = null;
  }
}

module.exports = {
  parseSnmpWalkOutput,
  pollSnmpTarget,
  pollAllSnmp,
  startSnmpPoller,
  stopSnmpPoller
};
