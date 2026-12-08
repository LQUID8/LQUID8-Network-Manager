'use strict';

const dgram = require('node:dgram');
const net = require('node:net');
const tls = require('node:tls');
const os = require('node:os');
const { EventEmitter } = require('node:events');
const dnsPacket = require('dns-packet');
const db = require('./db');
const gravityEngine = require('./gravityEngine');
const servicesCatalog = require('./servicesCatalog');
const threatMonitor = require('./threatMonitor');

const SPECIAL_DOMAINS = new Set([
  'use-application-dns.net',
  'mask.icloud.com',
  'mask-h2.icloud.com',
  '_dns.resolver.arpa'
]);

const BLOCKING_TTL = 2;

const RCODE_MAP = {
  NOERROR: 0,
  FORMERR: 1,
  SERVFAIL: 2,
  NXDOMAIN: 3,
  NOTIMP: 4,
  REFUSED: 5
};

function encodeDnsResponse(pkt) {
  const rcodeBits = typeof pkt.rcode === 'number'
    ? (pkt.rcode & 0x0f)
    : (RCODE_MAP[String(pkt.rcode || 'NOERROR').toUpperCase()] ?? 0);
  const flags = ((Number(pkt.flags || 0)) & ~0x0f) | rcodeBits;
  return dnsPacket.encode({ ...pkt, type: 'response', flags });
}

const dnsEvents = new EventEmitter();

let udp4Socket = null;
let tcp4Server = null;
let listeningPort = 0;
let listeningBind = '0.0.0.0';
let isRunning = false;
let bindError = null;
let startedAt = null;
let onClientSeenCallback = null;
let customUpstreamForwarder = null;

// In-memory LRU DNS Cache: key -> { expiresAt, rcode, answers, authorities, additionals, upstream }
const dnsCache = new Map();
let cacheHits = 0;
let cacheMisses = 0;

// Sliding window rate-limit tracker: clientIp -> number[] (timestamps in ms)
const rateLimitMap = new Map();

function setOnClientSeen(fn) {
  onClientSeenCallback = fn;
}

function setCustomUpstreamForwarder(fn) {
  customUpstreamForwarder = fn;
}

function normalizeClientIp(addr) {
  const s = String(addr || '').trim();
  if (s.startsWith('::ffff:')) return s.slice(7);
  if (s === '::1') return '127.0.0.1';
  return s;
}

function ipToInt(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function ipInCidr(ip, cidr) {
  const [netIp, prefixStr] = String(cidr || '').split('/');
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const ipNum = ipToInt(ip);
  const netNum = ipToInt(netIp);
  if (ipNum === null || netNum === null) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

function isPrivateIPv4(ip) {
  const n = ipToInt(ip);
  if (n === null) return false;
  return (
    ipInCidr(ip, '10.0.0.0/8') ||
    ipInCidr(ip, '172.16.0.0/12') ||
    ipInCidr(ip, '192.168.0.0/16') ||
    ipInCidr(ip, '169.254.0.0/16') ||
    ipInCidr(ip, '127.0.0.0/8') ||
    ipInCidr(ip, '100.64.0.0/10')
  );
}

function parseArpaIp(qname) {
  const lower = String(qname || '').toLowerCase().replace(/\.+$/, '');
  if (lower.endsWith('.in-addr.arpa')) {
    const parts = lower.slice(0, -'.in-addr.arpa'.length).split('.');
    if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p))) {
      return parts.reverse().join('.');
    }
  }
  return null;
}

function getHostPrimaryIPs() {
  const ifs = os.networkInterfaces();
  let v4 = null;
  let v6 = null;
  for (const [name, addrs] of Object.entries(ifs)) {
    if (!addrs) continue;
    if (/^(lo|docker|br-|veth|virbr)/i.test(name)) continue;
    for (const a of addrs) {
      if (a.internal) continue;
      if (a.family === 'IPv4' && !v4) v4 = a.address;
      if (a.family === 'IPv6' && !a.address.startsWith('fe80:') && !v6) v6 = a.address;
    }
  }
  return { v4: v4 || '127.0.0.1', v6: v6 || '::1' };
}

function invalidateCache() {
  dnsCache.clear();
}

function getCacheStats() {
  return {
    size: dnsCache.size,
    hits: cacheHits,
    misses: cacheMisses,
    hitRate: (cacheHits + cacheMisses) > 0 ? Math.round((cacheHits / (cacheHits + cacheMisses)) * 100) : 0
  };
}

function getStatus() {
  return {
    running: isRunning,
    port: listeningPort,
    bind: listeningBind,
    startedAt,
    bindError,
    cache: getCacheStats()
  };
}

/**
 * Resolves the enabled Pi-hole group IDs applicable for a given client IP.
 */
function resolveClientGroups(clientIp) {
  const cleanIp = normalizeClientIp(clientIp);
  const conn = db.getDb();

  const lanDev = db.getLanDeviceByIp(cleanIp);
  const mac = lanDev?.mac ? lanDev.mac.toLowerCase() : '';
  const hostname = (lanDev?.custom_hostname || lanDev?.hostname || '').toLowerCase();

  const allClients = db.listClients();
  const matchedGroupIds = new Set();
  let matchedAnyClient = false;

  for (const c of allClients) {
    const id = String(c.ip || '').trim();
    const idLower = id.toLowerCase();
    let matches = false;

    if (idLower === cleanIp.toLowerCase()) {
      matches = true;
    } else if (mac && idLower === mac) {
      matches = true;
    } else if (hostname && idLower === hostname) {
      matches = true;
    } else if (id.includes('/') && ipInCidr(cleanIp, id)) {
      matches = true;
    }

    if (matches) {
      matchedAnyClient = true;
      for (const gid of c.groups || []) {
        matchedGroupIds.add(gid);
      }
    }
  }

  const enabledRows = conn.prepare(`SELECT id FROM "group" WHERE enabled = 1`).all();
  const enabledSet = new Set(enabledRows.map((r) => r.id));

  if (!matchedAnyClient) {
    return enabledSet.has(0) ? [0] : [];
  }

  return [...matchedGroupIds].filter((gid) => enabledSet.has(gid)).sort((a, b) => a - b);
}

function groupFilterSql(junctionTable, fkColumn, parentAlias, groupIds) {
  if (!groupIds || groupIds.length === 0) {
    return {
      clause: `NOT EXISTS (SELECT 1 FROM ${junctionTable} j WHERE j.${fkColumn} = ${parentAlias}.id)`,
      params: []
    };
  }
  const ph = groupIds.map(() => '?').join(',');
  return {
    clause: `(
      NOT EXISTS (SELECT 1 FROM ${junctionTable} j WHERE j.${fkColumn} = ${parentAlias}.id)
      OR EXISTS (
        SELECT 1 FROM ${junctionTable} j
        JOIN "group" g ON g.id = j.group_id
        WHERE j.${fkColumn} = ${parentAlias}.id AND g.enabled = 1 AND j.group_id IN (${ph})
      )
    )`,
    params: groupIds
  };
}

function checkDomainlistRule(domain, type, clientGroupIds) {
  const conn = db.getDb();
  const gf = groupFilterSql('domainlist_by_group', 'domainlist_id', 'd', clientGroupIds);

  if (type === 0 || type === 1) {
    return conn.prepare(`
      SELECT d.id, d.domain, d.comment
      FROM domainlist d
      WHERE d.enabled = 1 AND d.type = ? AND lower(d.domain) = ? AND ${gf.clause}
      LIMIT 1
    `).get(type, domain, ...gf.params) || null;
  }

  const regexRows = conn.prepare(`
    SELECT d.id, d.domain, d.comment
    FROM domainlist d
    WHERE d.enabled = 1 AND d.type = ? AND ${gf.clause}
  `).all(type, ...gf.params);

  for (const row of regexRows) {
    try {
      if (new RegExp(row.domain, 'i').test(domain)) {
        return row;
      }
    } catch {
      // ignore invalid regex
    }
  }
  return null;
}

function checkAdlistTable(tableName, domain, clientGroupIds) {
  const conn = db.getDb();
  const gf = groupFilterSql('adlist_by_group', 'adlist_id', 'a', clientGroupIds);
  const suffixes = gravityEngine.domainSuffixes(domain);
  if (suffixes.length === 0) return null;
  const ph = suffixes.map(() => '?').join(',');

  return conn.prepare(`
    SELECT t.domain AS matched_domain, t.is_abp, a.id AS adlist_id, a.address, a.comment
    FROM ${tableName} t
    JOIN adlist a ON a.id = t.adlist_id
    WHERE a.enabled = 1
      AND (t.domain = ? OR (t.is_abp = 1 AND t.domain IN (${ph})))
      AND ${gf.clause}
    LIMIT 1
  `).get(domain, ...suffixes, ...gf.params) || null;
}

function checkBlockChain(domain, clientGroupIds, settings) {
  // 4. Exact denylist (type 1)
  const exactDeny = checkDomainlistRule(domain, 1, clientGroupIds);
  if (exactDeny) {
    return {
      action: 'BLOCK',
      status: 'DENYLIST',
      domainlist_id: exactDeny.id,
      adlist_id: null,
      rule_source: exactDeny.domain
    };
  }

  // 5. Antigravity subscribed allowlist (adlist type 1)
  const antiHit = checkAdlistTable('antigravity', domain, clientGroupIds);
  if (antiHit) {
    return {
      action: 'ALLOW',
      status: 'ANTIGRAVITY',
      domainlist_id: null,
      adlist_id: antiHit.adlist_id,
      rule_source: antiHit.comment || antiHit.address
    };
  }

  // 6. Gravity subscribed blocklist (adlist type 0)
  const gravHit = checkAdlistTable('gravity', domain, clientGroupIds);
  if (gravHit) {
    return {
      action: 'BLOCK',
      status: 'GRAVITY',
      domainlist_id: null,
      adlist_id: gravHit.adlist_id,
      rule_source: gravHit.comment || gravHit.address
    };
  }

  // 7. Regex denylist (type 3)
  const regexDeny = checkDomainlistRule(domain, 3, clientGroupIds);
  if (regexDeny) {
    return {
      action: 'BLOCK',
      status: 'REGEX',
      domainlist_id: regexDeny.id,
      adlist_id: null,
      rule_source: regexDeny.domain
    };
  }

  return null;
}

function isBlockingCurrentlyActive(settings) {
  if (settings.blocking?.enabled) return true;
  const until = settings.blocking?.disabledUntil;
  if (until && Date.now() >= until) {
    db.patchSettings({ blocking: { enabled: true, disabledUntil: null } });
    invalidateCache();
    return true;
  }
  return false;
}

function isScheduleActiveNow(sched, nowDate = new Date()) {
  if (!sched || !sched.enabled) return false;
  const day = nowDate.getDay(); // 0=Sun..6=Sat
  const days = Array.isArray(sched.days) ? sched.days : [0, 1, 2, 3, 4, 5, 6];
  const [sh, sm] = String(sched.start_time || '00:00').split(':').map(Number);
  const [eh, em] = String(sched.end_time || '00:00').split(':').map(Number);
  const startMin = sh * 60 + sm;
  const endMin = eh * 60 + em;
  const curMin = nowDate.getHours() * 60 + nowDate.getMinutes();

  if (startMin === endMin) return false;
  if (startMin < endMin) {
    return days.includes(day) && curMin >= startMin && curMin < endMin;
  }
  // Overnight wrap (e.g., 21:00 -> 07:00)
  const prevDay = (day + 6) % 7;
  return (days.includes(day) && curMin >= startMin) || (days.includes(prevDay) && curMin < endMin);
}

function checkServiceAndScheduleBlocks(domain, clientGroupIds, nowDate = new Date()) {
  if (!clientGroupIds || clientGroupIds.length === 0) return null;
  const groupSet = new Set(clientGroupIds);
  const matchedSvc = servicesCatalog.matchServiceForDomain(domain);

  // 1. Check Bedtime / Focus Schedules active right now
  const schedules = db.listSchedules();
  for (const sched of schedules) {
    if (!groupSet.has(sched.group_id)) continue;
    if (!isScheduleActiveNow(sched, nowDate)) continue;
    if (sched.mode === 'block_all') {
      return {
        action: 'BLOCK',
        status: 'SCHEDULE_BLOCK',
        domainlist_id: null,
        adlist_id: null,
        rule_source: `schedule:${sched.name}`
      };
    }
    if (matchedSvc && Array.isArray(sched.service_ids) && sched.service_ids.includes(matchedSvc.id)) {
      return {
        action: 'BLOCK',
        status: 'SCHEDULE_BLOCK',
        domainlist_id: null,
        adlist_id: null,
        rule_source: `schedule:${sched.name} (${matchedSvc.name})`
      };
    }
  }

  // 2. Check 1-Click Service / App Blockers
  if (matchedSvc) {
    const blockedIds = db.getBlockedServiceIdsForGroups(clientGroupIds);
    if (blockedIds.includes(matchedSvc.id)) {
      return {
        action: 'BLOCK',
        status: 'SERVICE_BLOCK',
        domainlist_id: null,
        adlist_id: null,
        rule_source: `service:${matchedSvc.name}`
      };
    }
  }
  return null;
}

/**
 * Exact Pi-hole evaluation chain + Service Blockers, Bedtime Schedules, and DoH Bypass Guard:
 * Allowlist (exact -> regex) > Special domains > DoH Bypass > Schedules/Services > Denylist (exact) > Antigravity > Gravity > Regex deny > _esni fallback.
 */
function evaluateDomain(rawDomain, clientGroupIds, settings, nowDate = new Date()) {
  const domain = String(rawDomain || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!domain) {
    return { action: 'ALLOW', status: 'FORWARDED', rule_source: '' };
  }

  if (!isBlockingCurrentlyActive(settings)) {
    return { action: 'ALLOW', status: 'FORWARDED', rule_source: 'blocking-paused' };
  }

  // 1. Exact Allowlist (type 0)
  const exactAllow = checkDomainlistRule(domain, 0, clientGroupIds);
  if (exactAllow) {
    return {
      action: 'ALLOW',
      status: 'ALLOWLIST',
      domainlist_id: exactAllow.id,
      adlist_id: null,
      rule_source: exactAllow.domain
    };
  }

  // 2. Regex Allowlist (type 2)
  const regexAllow = checkDomainlistRule(domain, 2, clientGroupIds);
  if (regexAllow) {
    return {
      action: 'ALLOW',
      status: 'REGEX_ALLOW',
      domainlist_id: regexAllow.id,
      adlist_id: null,
      rule_source: regexAllow.domain
    };
  }

  // 3. Special domains (Firefox DoH canary, Apple Private Relay)
  if (settings.dns?.specialDomains !== false && SPECIAL_DOMAINS.has(domain)) {
    return {
      action: 'BLOCK',
      status: 'SPECIAL_DOMAIN',
      forceReply: 'NXDOMAIN',
      domainlist_id: null,
      adlist_id: null,
      rule_source: domain
    };
  }

  // 3b. Public DoH / DoT Bypass Blocker (when enabled)
  if (settings.dns?.blockDohBypass && servicesCatalog.isDohBypassDomain(domain)) {
    return {
      action: 'BLOCK',
      status: 'DOH_BYPASS',
      forceReply: 'NXDOMAIN',
      domainlist_id: null,
      adlist_id: null,
      rule_source: `doh-bypass:${domain}`
    };
  }

  // 3c. Bedtime / Focus Schedules & 1-Click Service / App Blockers
  const svcHit = checkServiceAndScheduleBlocks(domain, clientGroupIds, nowDate);
  if (svcHit) return svcHit;

  // 4-7. Denylist -> Antigravity -> Gravity -> Regex deny
  const chainRes = checkBlockChain(domain, clientGroupIds, settings);
  if (chainRes) return chainRes;

  // 8. _esni.* fallback (Pi-hole blockESNI)
  if (settings.dns?.blockESNI !== false && domain.startsWith('_esni.') && domain.length > 6) {
    const parentDomain = domain.slice(6);
    const esniRes = checkBlockChain(parentDomain, clientGroupIds, settings);
    if (esniRes && esniRes.action === 'BLOCK') {
      return { ...esniRes, forceReply: 'NXDOMAIN' };
    }
  }

  return { action: 'ALLOW', status: 'FORWARDED', domainlist_id: null, adlist_id: null, rule_source: '' };
}

function buildBlockedPacket(queryPacket, question, mode, forceReply) {
  const effectiveMode = String(forceReply || mode || 'NULL').toUpperCase();
  const base = {
    type: 'response',
    id: queryPacket.id,
    flags: dnsPacket.RECURSION_AVAILABLE | (queryPacket.flags & dnsPacket.RECURSION_DESIRED),
    questions: [question],
    answers: [],
    authorities: [],
    additionals: []
  };

  if (effectiveMode === 'NXDOMAIN') {
    return { ...base, rcode: 'NXDOMAIN', reply_type: 'NXDOMAIN' };
  }
  if (effectiveMode === 'NODATA') {
    return { ...base, rcode: 'NOERROR', reply_type: 'NODATA' };
  }

  const hostIps = getHostPrimaryIPs();
  if (effectiveMode === 'IP') {
    if (question.type === 'A') {
      base.answers.push({ type: 'A', class: 'IN', name: question.name, ttl: BLOCKING_TTL, data: hostIps.v4 });
      return { ...base, rcode: 'NOERROR', reply_type: 'IP' };
    }
    if (question.type === 'AAAA') {
      base.answers.push({ type: 'AAAA', class: 'IN', name: question.name, ttl: BLOCKING_TTL, data: hostIps.v6 });
      return { ...base, rcode: 'NOERROR', reply_type: 'IP' };
    }
    return { ...base, rcode: 'NOERROR', reply_type: 'NODATA' };
  }

  if (effectiveMode === 'IP-NODATA-AAAA') {
    if (question.type === 'A') {
      base.answers.push({ type: 'A', class: 'IN', name: question.name, ttl: BLOCKING_TTL, data: hostIps.v4 });
      return { ...base, rcode: 'NOERROR', reply_type: 'IP' };
    }
    return { ...base, rcode: 'NOERROR', reply_type: 'NODATA' };
  }

  // Default: NULL / ZERO (0.0.0.0 / ::)
  if (question.type === 'A') {
    base.answers.push({ type: 'A', class: 'IN', name: question.name, ttl: BLOCKING_TTL, data: '0.0.0.0' });
    return { ...base, rcode: 'NOERROR', reply_type: 'IP' };
  }
  if (question.type === 'AAAA') {
    base.answers.push({ type: 'AAAA', class: 'IN', name: question.name, ttl: BLOCKING_TTL, data: '::' });
    return { ...base, rcode: 'NOERROR', reply_type: 'IP' };
  }
  return { ...base, rcode: 'NOERROR', reply_type: 'NODATA' };
}

function parseRevServerEntry(entry) {
  if (!entry) return null;
  if (typeof entry === 'string') {
    const parts = entry.split(',').map((s) => s.trim());
    if (parts.length < 3) return null;
    const enabled = parts[0] === 'true' || parts[0] === '1';
    return { enabled, cidr: parts[1], targetIp: parts[2], domain: parts[3] || '' };
  }
  return {
    enabled: entry.enabled !== false,
    cidr: String(entry.cidr || '').trim(),
    targetIp: String(entry.targetIp || '').trim(),
    domain: String(entry.domain || '').trim().toLowerCase()
  };
}

function matchConditionalForwarder(qname, arpaIp, settings) {
  const rules = Array.isArray(settings.dns?.revServers) ? settings.dns.revServers : [];
  for (const raw of rules) {
    const rule = parseRevServerEntry(raw);
    if (!rule || !rule.enabled || !rule.targetIp) continue;
    if (arpaIp && rule.cidr && ipInCidr(arpaIp, rule.cidr)) {
      return rule.targetIp;
    }
    if (rule.domain) {
      const cleanDom = rule.domain.replace(/^\.+|\.+$/g, '').toLowerCase();
      if (qname === cleanDom || qname.endsWith('.' + cleanDom)) {
        return rule.targetIp;
      }
    }
  }
  return null;
}

function resolveLocalDns(qname, qtype, settings) {
  const domain = qname.toLowerCase().replace(/\.+$/, '');
  const conn = db.getDb();

  // Built-in hostnames
  if (domain === 'pi.hole' || domain === 'lquid8.local' || domain === 'network.local') {
    const hostIps = getHostPrimaryIPs();
    if (qtype === 'A') {
      return { answers: [{ type: 'A', class: 'IN', name: qname, ttl: 60, data: hostIps.v4 }], reply_type: 'IP' };
    }
    if (qtype === 'AAAA') {
      return { answers: [{ type: 'AAAA', class: 'IN', name: qname, ttl: 60, data: hostIps.v6 }], reply_type: 'IP' };
    }
  }

  // Exact local DNS A / AAAA records
  if (qtype === 'A' || qtype === 'AAAA') {
    const rows = conn.prepare(`SELECT ip, record_type FROM local_dns WHERE enabled = 1 AND lower(domain) = ? AND record_type = ?`).all(domain, qtype);
    if (rows.length > 0) {
      return {
        answers: rows.map((r) => ({ type: r.record_type, class: 'IN', name: qname, ttl: 300, data: r.ip })),
        reply_type: 'IP'
      };
    }

    // Check if domain exists with another record type (return NODATA instead of forwarding local name upstream)
    const anyRow = conn.prepare(`SELECT id FROM local_dns WHERE enabled = 1 AND lower(domain) = ? LIMIT 1`).get(domain);
    if (anyRow) {
      return { answers: [], reply_type: 'NODATA' };
    }
  }

  // Local CNAME records
  const cname = conn.prepare(`SELECT target, ttl FROM local_cname WHERE enabled = 1 AND lower(domain) = ? LIMIT 1`).get(domain);
  if (cname) {
    const answers = [{ type: 'CNAME', class: 'IN', name: qname, ttl: cname.ttl || 300, data: cname.target }];
    if (qtype === 'A' || qtype === 'AAAA') {
      const targetRows = conn.prepare(`SELECT ip, record_type FROM local_dns WHERE enabled = 1 AND lower(domain) = ? AND record_type = ?`).all(cname.target, qtype);
      for (const tr of targetRows) {
        answers.push({ type: tr.record_type, class: 'IN', name: cname.target, ttl: cname.ttl || 300, data: tr.ip });
      }
    }
    return { answers, reply_type: 'CNAME', cnameTarget: cname.target };
  }

  // Auto-resolve custom hostnames on LAN devices under <name>.<localDomain> or bare name
  const localDom = String(settings.dns?.localDomain || 'lan').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if ((qtype === 'A' || qtype === 'AAAA') && localDom) {
    let bare = null;
    if (domain.endsWith('.' + localDom)) {
      bare = domain.slice(0, -(localDom.length + 1));
    } else if (!domain.includes('.') && settings.dns?.expandHosts !== false) {
      bare = domain;
    }
    if (bare) {
      const dev = conn.prepare(`
        SELECT ip, ipv6 FROM lan_devices
        WHERE lower(custom_hostname) = ? OR lower(hostname) = ?
        LIMIT 1
      `).get(bare, bare);
      if (dev) {
        if (qtype === 'A' && dev.ip) {
          return { answers: [{ type: 'A', class: 'IN', name: qname, ttl: 120, data: dev.ip }], reply_type: 'IP' };
        }
        if (qtype === 'AAAA' && dev.ipv6) {
          return { answers: [{ type: 'AAAA', class: 'IN', name: qname, ttl: 120, data: dev.ipv6 }], reply_type: 'IP' };
        }
      }
    }
  }

  // Reverse PTR lookup from Local DNS, DHCP static leases, and LAN devices
  if (qtype === 'PTR') {
    const arpaIp = parseArpaIp(domain);
    if (arpaIp) {
      const localMatch = conn.prepare(`SELECT domain FROM local_dns WHERE enabled = 1 AND ip = ? LIMIT 1`).get(arpaIp);
      if (localMatch) {
        return { answers: [{ type: 'PTR', class: 'IN', name: qname, ttl: 120, data: localMatch.domain }], reply_type: 'PTR' };
      }
      const dhcpMatch = conn.prepare(`SELECT hostname FROM dhcp_static_leases WHERE enabled = 1 AND ip = ? AND hostname != '' LIMIT 1`).get(arpaIp);
      if (dhcpMatch) {
        const fqdn = dhcpMatch.hostname.includes('.') || !localDom ? dhcpMatch.hostname : `${dhcpMatch.hostname}.${localDom}`;
        return { answers: [{ type: 'PTR', class: 'IN', name: qname, ttl: 120, data: fqdn }], reply_type: 'PTR' };
      }
      const lanMatch = db.getLanDeviceByIp(arpaIp);
      if (lanMatch && (lanMatch.custom_hostname || lanMatch.hostname)) {
        const name = (lanMatch.custom_hostname || lanMatch.hostname).replace(/\s+/g, '-');
        const fqdn = name.includes('.') || !localDom ? name : `${name}.${localDom}`;
        return { answers: [{ type: 'PTR', class: 'IN', name: qname, ttl: 120, data: fqdn }], reply_type: 'PTR' };
      }
    }
  }

  return null;
}

function checkRateLimit(clientIp, settings) {
  const count = Number(settings.dns?.rateLimit?.count || 0);
  const interval = Number(settings.dns?.rateLimit?.interval || 0);
  if (count <= 0 || interval <= 0) return false;
  if (clientIp === '127.0.0.1') return false;

  const now = Date.now();
  const cutoff = now - interval * 1000;
  let arr = rateLimitMap.get(clientIp);
  if (!arr) {
    arr = [];
    rateLimitMap.set(clientIp, arr);
  }
  while (arr.length > 0 && arr[0] < cutoff) {
    arr.shift();
  }
  arr.push(now);
  if (arr.length > count) {
    db.addDiagnostic('WARNING', 'RATE_LIMIT', `Client ${clientIp} exceeded rate limit (${count} queries / ${interval}s)`);
    return true;
  }
  return false;
}

function parseUpstreamSpec(spec) {
  const s = String(spec || '').trim();
  if (!s) return null;
  if (s.startsWith('https://') || s.startsWith('http://')) {
    return { kind: 'doh', url: s, label: s };
  }
  // DNS-over-TLS: tls://1.1.1.1, tls://1.1.1.1#cloudflare-dns.com, tls://dns.quad9.net:853
  if (s.startsWith('tls://')) {
    const body = s.slice(6);
    const [hostPort, sni] = body.split('#');
    const [host, portStr] = hostPort.split(':');
    const cleanHost = host.trim();
    const port = Number(portStr || 853);
    const servername = (sni || (net.isIP(cleanHost) ? '' : cleanHost)).trim();
    return { kind: 'dot', host: cleanHost, port, servername, label: `tls://${cleanHost}:${port}` };
  }
  // IPv6 [addr]#port
  const v6Match = s.match(/^\[([^\]]+)\](?:#(\d+))?$/);
  if (v6Match) {
    return { kind: 'dns', host: v6Match[1], port: Number(v6Match[2] || 53), label: `${v6Match[1]}#${v6Match[2] || 53}` };
  }
  // IPv4 addr#port or plain IPv4
  if (s.includes('#')) {
    const [host, p] = s.split('#');
    return { kind: 'dns', host: host.trim(), port: Number(p || 53), label: `${host.trim()}#${p || 53}` };
  }
  return { kind: 'dns', host: s, port: 53, label: `${s}#53` };
}

function sendUdpUpstream(wireQuery, host, port, timeoutMs = 2500) {
  return new Promise((resolve, reject) => {
    const family = host.includes(':') ? 'udp6' : 'udp4';
    const sock = dgram.createSocket(family);
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { sock.close(); } catch { /* ignore */ }
      reject(new Error(`UDP upstream ${host}:${port} timed out`));
    }, timeoutMs);

    sock.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.close(); } catch { /* ignore */ }
      reject(err);
    });

    sock.once('message', (msg) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.close(); } catch { /* ignore */ }
      try {
        resolve(dnsPacket.decode(msg));
      } catch (e) {
        reject(e);
      }
    });

    sock.send(wireQuery, port, host);
  });
}

function sendTcpUpstream(wireQuery, host, port, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port });
    let settled = false;
    let buf = Buffer.alloc(0);

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      sock.destroy();
      reject(new Error(`TCP upstream ${host}:${port} timed out`));
    }, timeoutMs);

    sock.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    sock.once('connect', () => {
      const lenPrefix = Buffer.alloc(2);
      lenPrefix.writeUInt16BE(wireQuery.length, 0);
      sock.write(Buffer.concat([lenPrefix, wireQuery]));
    });

    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length >= 2) {
        const expectedLen = buf.readUInt16BE(0);
        if (buf.length >= expectedLen + 2) {
          settled = true;
          clearTimeout(timer);
          sock.end();
          try {
            resolve(dnsPacket.decode(buf.subarray(2, 2 + expectedLen)));
          } catch (e) {
            reject(e);
          }
        }
      }
    });
  });
}

async function sendDohUpstream(wireQuery, url, timeoutMs = 3000) {
  const resp = await fetch(url, {
    method: 'POST',
    headers: {
      'content-type': 'application/dns-message',
      'accept': 'application/dns-message'
    },
    body: wireQuery,
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!resp.ok) {
    throw new Error(`DoH ${url} HTTP ${resp.status}`);
  }
  const arrBuf = await resp.arrayBuffer();
  return dnsPacket.decode(Buffer.from(arrBuf));
}

function sendDotUpstream(wireQuery, host, port = 853, servername = '', timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const tlsOpts = { host, port, rejectUnauthorized: true };
    if (servername) tlsOpts.servername = servername;
    const sock = tls.connect(tlsOpts);
    let settled = false;
    let buf = Buffer.alloc(0);

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      sock.destroy();
      reject(new Error(`DoT upstream ${host}:${port} timed out`));
    }, timeoutMs);

    sock.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    sock.once('secureConnect', () => {
      const lenPrefix = Buffer.alloc(2);
      lenPrefix.writeUInt16BE(wireQuery.length, 0);
      sock.write(Buffer.concat([lenPrefix, wireQuery]));
    });

    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length >= 2) {
        const expectedLen = buf.readUInt16BE(0);
        if (buf.length >= expectedLen + 2) {
          settled = true;
          clearTimeout(timer);
          sock.end();
          try {
            resolve(dnsPacket.decode(buf.subarray(2, 2 + expectedLen)));
          } catch (e) {
            reject(e);
          }
        }
      }
    });
  });
}

async function forwardToUpstreams(queryPacket, upstreamSpecs) {
  if (typeof customUpstreamForwarder === 'function') {
    return customUpstreamForwarder(queryPacket, upstreamSpecs);
  }

  const wire = dnsPacket.encode({
    ...queryPacket,
    type: 'query'
  });

  let lastErr = null;
  for (const rawSpec of upstreamSpecs) {
    const spec = parseUpstreamSpec(rawSpec);
    if (!spec) continue;
    try {
      if (spec.kind === 'doh') {
        const decoded = await sendDohUpstream(wire, spec.url);
        return { decoded, upstream: spec.label };
      }
      if (spec.kind === 'dot') {
        const decoded = await sendDotUpstream(wire, spec.host, spec.port, spec.servername);
        return { decoded, upstream: spec.label };
      }
      let decoded;
      try {
        decoded = await sendUdpUpstream(wire, spec.host, spec.port);
        if (decoded.flag_tc) {
          decoded = await sendTcpUpstream(wire, spec.host, spec.port);
        }
      } catch (udpErr) {
        decoded = await sendTcpUpstream(wire, spec.host, spec.port).catch(() => {
          throw udpErr;
        });
      }
      return { decoded, upstream: spec.label };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error('No upstream DNS servers configured');
}

function recordQueryEvent(entry, settings) {
  const level = Number(settings.dns?.privacyLevel || 0);
  if (level >= 3) {
    // Anonymous statistics mode: aggregate with redacted domain/client
    const saved = { ...entry, domain: 'anonymous', client_ip: '0.0.0.0', cname_domain: '' };
    db.logQuery(saved);
    return;
  }

  const saved = { ...entry };
  if (level === 1) {
    saved.domain = '[redacted]';
    saved.cname_domain = '';
  } else if (level === 2) {
    saved.domain = '[redacted]';
    saved.client_ip = '0.0.0.0';
    saved.cname_domain = '';
  }

  const id = db.logQuery(saved);
  dnsEvents.emit('query', { id, ...saved, blocked: db.isBlockedStatus(saved.status) });
  threatMonitor.observeDnsQuery(saved.domain, saved.client_ip, settings);
}

function setCacheEntry(cacheKey, value, minTtl, answers, cacheSize) {
  if ((cacheSize || 10000) <= 0) return;
  let ttl = 60;
  if (Array.isArray(answers) && answers.length > 0) {
    const ttls = answers.map((a) => Number(a.ttl)).filter((n) => Number.isFinite(n) && n >= 0);
    if (ttls.length > 0) ttl = Math.min(...ttls);
  }
  ttl = Math.max(ttl, Number(minTtl || 0), 2);
  ttl = Math.min(ttl, 3600);

  if (dnsCache.size >= (cacheSize || 10000)) {
    const oldestKey = dnsCache.keys().next().value;
    if (oldestKey !== undefined) dnsCache.delete(oldestKey);
  }

  dnsCache.set(cacheKey, {
    ...value,
    expiresAt: Date.now() + ttl * 1000
  });
}

async function handleDnsPacket(rawBuffer, remoteIp, isTcp = false) {
  const startNs = process.hrtime.bigint();
  const clientIp = normalizeClientIp(remoteIp);
  const settings = db.getSettings();

  if (typeof onClientSeenCallback === 'function' && clientIp && clientIp !== '127.0.0.1') {
    try { onClientSeenCallback(clientIp); } catch { /* ignore */ }
  }

  let queryPacket;
  try {
    queryPacket = dnsPacket.decode(rawBuffer);
  } catch {
    return null;
  }

  const question = queryPacket.questions?.[0];
  if (!question) {
    return encodeDnsResponse({
      id: queryPacket.id,
      flags: dnsPacket.RECURSION_AVAILABLE,
      rcode: 'FORMERR',
      questions: [],
      answers: []
    });
  }

  const qname = String(question.name || '').trim().toLowerCase().replace(/\.+$/, '');
  const qtype = String(question.type || 'A').toUpperCase();

  const elapsedMs = () => Number(((Number(process.hrtime.bigint() - startNs)) / 1e6).toFixed(2));

  // 1. Rate limiting
  if (checkRateLimit(clientIp, settings)) {
    const resp = encodeDnsResponse({
      id: queryPacket.id,
      flags: dnsPacket.RECURSION_AVAILABLE | (queryPacket.flags & dnsPacket.RECURSION_DESIRED),
      rcode: 'REFUSED',
      questions: [question],
      answers: []
    });
    recordQueryEvent({
      timestamp: Date.now(),
      type: qtype,
      domain: qname,
      client_ip: clientIp,
      status: 'RATE_LIMITED',
      reply_type: 'REFUSED',
      reply_time_ms: elapsedMs(),
      rule_source: 'rate-limit'
    }, settings);
    return resp;
  }

  // 2. Local DNS / CNAME / PTR
  const localRes = resolveLocalDns(qname, qtype, settings);
  if (localRes) {
    const resp = encodeDnsResponse({
      id: queryPacket.id,
      flags: dnsPacket.RECURSION_AVAILABLE | dnsPacket.AUTHORITATIVE_ANSWER | (queryPacket.flags & dnsPacket.RECURSION_DESIRED),
      rcode: 'NOERROR',
      questions: [question],
      answers: localRes.answers
    });
    recordQueryEvent({
      timestamp: Date.now(),
      type: qtype,
      domain: qname,
      client_ip: clientIp,
      status: 'LOCAL_DNS',
      reply_type: localRes.reply_type,
      reply_time_ms: elapsedMs(),
      rule_source: 'local-dns',
      cname_domain: localRes.cnameTarget || ''
    }, settings);
    return resp;
  }

  // 3. Conditional Forwarding check (before domainNeeded / bogusPriv)
  const arpaIp = qtype === 'PTR' ? parseArpaIp(qname) : null;
  const condTarget = matchConditionalForwarder(qname, arpaIp, settings);

  // 4. domainNeeded (never forward plain single-label names unless matched locally or conditional forwarded)
  if (settings.dns?.domainNeeded && !qname.includes('.') && !condTarget) {
    const resp = encodeDnsResponse({
      id: queryPacket.id,
      flags: dnsPacket.RECURSION_AVAILABLE | (queryPacket.flags & dnsPacket.RECURSION_DESIRED),
      rcode: 'NXDOMAIN',
      questions: [question],
      answers: []
    });
    recordQueryEvent({
      timestamp: Date.now(),
      type: qtype,
      domain: qname,
      client_ip: clientIp,
      status: 'LOCAL_DNS',
      reply_type: 'NXDOMAIN',
      reply_time_ms: elapsedMs(),
      rule_source: 'domain-needed'
    }, settings);
    return resp;
  }

  // 5. bogusPriv (never forward private IP PTRs upstream unless matched by Conditional Forwarding)
  if (settings.dns?.bogusPriv !== false && arpaIp && isPrivateIPv4(arpaIp) && !condTarget) {
    const resp = encodeDnsResponse({
      id: queryPacket.id,
      flags: dnsPacket.RECURSION_AVAILABLE | (queryPacket.flags & dnsPacket.RECURSION_DESIRED),
      rcode: 'NXDOMAIN',
      questions: [question],
      answers: []
    });
    recordQueryEvent({
      timestamp: Date.now(),
      type: qtype,
      domain: qname,
      client_ip: clientIp,
      status: 'LOCAL_DNS',
      reply_type: 'NXDOMAIN',
      reply_time_ms: elapsedMs(),
      rule_source: 'bogus-priv'
    }, settings);
    return resp;
  }

  // 6. Resolve client Pi-hole groups & per-device custom DNS / bypass
  const clientGroups = resolveClientGroups(clientIp);
  const groupKey = clientGroups.join(',');
  const lanDev = db.getLanDeviceByIp(clientIp);
  const devCustomDnsList = String(lanDev?.custom_dns || '').trim().split(/[,\s]+/).filter(Boolean);
  const devBypassPihole = Boolean(lanDev?.bypass_pihole);
  const cacheKey = `${devBypassPihole ? 'bypass' : groupKey}|${devCustomDnsList.join(',')}|${qname}|${qtype}`;

  // 7. Check Cache (group-aware)
  const cached = dnsCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    cacheHits++;
    // Refresh LRU order
    dnsCache.delete(cacheKey);
    dnsCache.set(cacheKey, cached);

    const resp = encodeDnsResponse({
      id: queryPacket.id,
      flags: dnsPacket.RECURSION_AVAILABLE | (queryPacket.flags & dnsPacket.RECURSION_DESIRED),
      rcode: cached.rcode,
      questions: [question],
      answers: cached.answers,
      authorities: cached.authorities || [],
      additionals: cached.additionals || []
    });

    recordQueryEvent({
      timestamp: Date.now(),
      type: qtype,
      domain: qname,
      client_ip: clientIp,
      status: cached.blocked ? cached.status : 'CACHED',
      reply_type: cached.reply_type,
      reply_time_ms: elapsedMs(),
      upstream: cached.upstream || '',
      rule_source: cached.rule_source || '',
      adlist_id: cached.adlist_id || null,
      domainlist_id: cached.domainlist_id || null,
      cname_domain: cached.cname_domain || ''
    }, settings);
    return resp;
  }
  cacheMisses++;

  // 8. Evaluate Pi-hole blocking chain (+ Service Blockers, Schedules, DoH Bypass)
  const isBypassCandidate = servicesCatalog.isDohBypassDomain(qname);
  const decision = devBypassPihole
    ? { action: 'ALLOW', status: 'FORWARDED', rule_source: devCustomDnsList.length ? `device-dns:${devCustomDnsList[0]}` : 'device-bypass' }
    : evaluateDomain(qname, clientGroups, settings);

  if (isBypassCandidate && clientIp !== '127.0.0.1') {
    try {
      db.recordBypassEvent({
        client_ip: clientIp,
        domain: qname,
        action: decision.action === 'BLOCK' ? 'BLOCKED' : 'DETECTED'
      });
    } catch { /* ignore */ }
  }

  if (decision.action === 'BLOCK') {
    const blockedPkt = buildBlockedPacket(queryPacket, question, settings.dns?.blockingMode, decision.forceReply);
    setCacheEntry(cacheKey, {
      rcode: blockedPkt.rcode,
      answers: blockedPkt.answers,
      blocked: true,
      status: decision.status,
      reply_type: blockedPkt.reply_type,
      rule_source: decision.rule_source,
      adlist_id: decision.adlist_id,
      domainlist_id: decision.domainlist_id
    }, BLOCKING_TTL, blockedPkt.answers, settings.dns?.cacheSize);

    recordQueryEvent({
      timestamp: Date.now(),
      type: qtype,
      domain: qname,
      client_ip: clientIp,
      status: decision.status,
      reply_type: blockedPkt.reply_type,
      reply_time_ms: elapsedMs(),
      rule_source: decision.rule_source,
      adlist_id: decision.adlist_id,
      domainlist_id: decision.domainlist_id
    }, settings);
    return encodeDnsResponse(blockedPkt);
  }

  // 8b. SafeSearch CNAME Enforcement (per-group, skipped when device bypasses Pi-hole)
  const upstreams = condTarget
    ? [condTarget]
    : (devCustomDnsList.length > 0
      ? devCustomDnsList
      : (settings.dns?.unboundEnabled
        ? [`127.0.0.1#${Number(settings.dns.unboundPort || 5335)}`]
        : (settings.dns?.upstreams?.length ? settings.dns.upstreams : ['1.1.1.1', '1.0.0.1'])));

  if (!devBypassPihole && (qtype === 'A' || qtype === 'AAAA')) {
    const safeRule = db.getSafeSearchRuleForGroups(clientGroups);
    const safeTarget = servicesCatalog.getSafeSearchTarget(qname, safeRule);
    if (safeTarget) {
      try {
        const subQuery = {
          ...queryPacket,
          questions: [{ ...question, name: safeTarget }]
        };
        const { decoded: safeDecoded, upstream } = await forwardToUpstreams(subQuery, upstreams);
        const safeAnswers = [
          { type: 'CNAME', class: 'IN', name: question.name, ttl: 60, data: safeTarget },
          ...(safeDecoded.answers || [])
        ];
        recordQueryEvent({
          timestamp: Date.now(),
          type: qtype,
          domain: qname,
          client_ip: clientIp,
          status: 'SAFESEARCH',
          reply_type: 'CNAME',
          reply_time_ms: elapsedMs(),
          upstream,
          rule_source: `safesearch:${safeTarget}`,
          cname_domain: safeTarget
        }, settings);
        return encodeDnsResponse({
          id: queryPacket.id,
          flags: dnsPacket.RECURSION_AVAILABLE | (queryPacket.flags & dnsPacket.RECURSION_DESIRED),
          rcode: 'NOERROR',
          questions: [question],
          answers: safeAnswers
        });
      } catch {
        // Fall through to normal upstream if SafeSearch resolution fails
      }
    }
  }

  // 9. Forward upstream (or conditional forwarder / local Unbound)
  try {
    const { decoded, upstream } = await forwardToUpstreams(queryPacket, upstreams);

    // 10. CNAME Deep Inspection (only if not bypassed or explicitly allowlisted)
    const isExplicitlyAllowed = devBypassPihole || decision.status === 'ALLOWLIST' || decision.status === 'REGEX_ALLOW' || decision.status === 'ANTIGRAVITY';
    if (!isExplicitlyAllowed && settings.dns?.cnameDeepInspect !== false && Array.isArray(decoded.answers)) {
      for (const ans of decoded.answers) {
        if (ans.type === 'CNAME' && typeof ans.data === 'string') {
          const cnameTarget = ans.data.trim().toLowerCase().replace(/\.+$/, '');
          const cnameDecision = evaluateDomain(cnameTarget, clientGroups, settings);
          if (cnameDecision.action === 'BLOCK') {
            const cnameStatusMap = {
              GRAVITY: 'GRAVITY_CNAME',
              DENYLIST: 'DENYLIST_CNAME',
              REGEX: 'REGEX_CNAME'
            };
            const cStatus = cnameStatusMap[cnameDecision.status] || cnameDecision.status;
            const blockedPkt = buildBlockedPacket(queryPacket, question, settings.dns?.blockingMode, cnameDecision.forceReply);
            setCacheEntry(cacheKey, {
              rcode: blockedPkt.rcode,
              answers: blockedPkt.answers,
              blocked: true,
              status: cStatus,
              reply_type: blockedPkt.reply_type,
              rule_source: cnameDecision.rule_source,
              adlist_id: cnameDecision.adlist_id,
              domainlist_id: cnameDecision.domainlist_id,
              cname_domain: cnameTarget
            }, BLOCKING_TTL, blockedPkt.answers, settings.dns?.cacheSize);

            recordQueryEvent({
              timestamp: Date.now(),
              type: qtype,
              domain: qname,
              client_ip: clientIp,
              status: cStatus,
              reply_type: blockedPkt.reply_type,
              reply_time_ms: elapsedMs(),
              upstream,
              rule_source: cnameDecision.rule_source,
              adlist_id: cnameDecision.adlist_id,
              domainlist_id: cnameDecision.domainlist_id,
              cname_domain: cnameTarget
            }, settings);
            return encodeDnsResponse(blockedPkt);
          }
        }
      }
    }

    const rcode = decoded.rcode || 'NOERROR';
    const replyType = (decoded.answers && decoded.answers.length > 0) ? (decoded.answers[0].type || 'IP') : (rcode === 'NXDOMAIN' ? 'NXDOMAIN' : 'NODATA');

    if (rcode === 'NOERROR' || rcode === 'NXDOMAIN') {
      setCacheEntry(cacheKey, {
        rcode,
        answers: decoded.answers || [],
        authorities: decoded.authorities || [],
        additionals: decoded.additionals || [],
        blocked: false,
        status: decision.status,
        reply_type: replyType,
        upstream,
        rule_source: decision.rule_source,
        adlist_id: decision.adlist_id,
        domainlist_id: decision.domainlist_id
      }, settings.dns?.minTtl, decoded.answers, settings.dns?.cacheSize);
    }

    recordQueryEvent({
      timestamp: Date.now(),
      type: qtype,
      domain: qname,
      client_ip: clientIp,
      status: decision.status,
      reply_type: replyType,
      reply_time_ms: elapsedMs(),
      upstream,
      rule_source: decision.rule_source,
      adlist_id: decision.adlist_id,
      domainlist_id: decision.domainlist_id
    }, settings);

    return encodeDnsResponse({
      ...decoded,
      id: queryPacket.id,
      questions: [question]
    });
  } catch (err) {
    db.addDiagnostic('WARNING', 'UPSTREAM', `DNS forward failure for ${qname}: ${err.message}`);
    recordQueryEvent({
      timestamp: Date.now(),
      type: qtype,
      domain: qname,
      client_ip: clientIp,
      status: 'UNKNOWN',
      reply_type: 'SERVFAIL',
      reply_time_ms: elapsedMs(),
      rule_source: err.message
    }, settings);

    return encodeDnsResponse({
      id: queryPacket.id,
      flags: dnsPacket.RECURSION_AVAILABLE | (queryPacket.flags & dnsPacket.RECURSION_DESIRED),
      rcode: 'SERVFAIL',
      questions: [question],
      answers: []
    });
  }
}

async function start(opts = {}) {
  await stop();

  const port = opts.port !== undefined ? Number(opts.port) : Number(process.env.DNS_PORT || 53);
  const bind = opts.bind || process.env.DNS_BIND || '0.0.0.0';
  listeningBind = bind;
  bindError = null;

  // Start UDP server
  await new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    sock.on('message', (msg, rinfo) => {
      handleDnsPacket(msg, rinfo.address, false)
        .then((replyBuf) => {
          if (replyBuf) {
            sock.send(replyBuf, rinfo.port, rinfo.address, () => {});
          }
        })
        .catch(() => {});
    });

    sock.once('error', (err) => {
      bindError = `DNS UDP port ${port} failed (${err.code || err.message}). If running on Linux, check if systemd-resolved occupies port 53 or grant NET_BIND_SERVICE.`;
      db.addDiagnostic('ERROR', 'DNS_BIND', bindError);
      try { sock.close(); } catch { /* ignore */ }
      udp4Socket = null;
      resolve();
    });

    sock.bind(port, bind, () => {
      udp4Socket = sock;
      listeningPort = sock.address().port;
      isRunning = true;
      startedAt = Date.now();
      resolve();
    });
  });

  // Start TCP server (uses same port if UDP bound or requested port)
  if (udp4Socket) {
    await new Promise((resolve) => {
      const srv = net.createServer((socket) => {
        let buf = Buffer.alloc(0);
        socket.on('data', (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          while (buf.length >= 2) {
            const msgLen = buf.readUInt16BE(0);
            if (buf.length < 2 + msgLen) break;
            const dnsBuf = buf.subarray(2, 2 + msgLen);
            buf = buf.subarray(2 + msgLen);
            handleDnsPacket(dnsBuf, socket.remoteAddress, true)
              .then((replyBuf) => {
                if (replyBuf && !socket.destroyed) {
                  const lenPrefix = Buffer.alloc(2);
                  lenPrefix.writeUInt16BE(replyBuf.length, 0);
                  socket.write(Buffer.concat([lenPrefix, replyBuf]));
                }
              })
              .catch(() => {});
          }
        });
        socket.on('error', () => {});
      });

      srv.once('error', (err) => {
        db.addDiagnostic('WARNING', 'DNS_TCP_BIND', `DNS TCP port ${listeningPort} warning: ${err.message}`);
        tcp4Server = null;
        resolve();
      });

      srv.listen(listeningPort, bind, () => {
        tcp4Server = srv;
        resolve();
      });
    });
  }

  return getStatus();
}

async function stop() {
  isRunning = false;
  if (udp4Socket) {
    await new Promise((resolve) => {
      try {
        udp4Socket.close(() => resolve());
      } catch {
        resolve();
      }
    });
    udp4Socket = null;
  }
  if (tcp4Server) {
    await new Promise((resolve) => {
      try {
        tcp4Server.close(() => resolve());
      } catch {
        resolve();
      }
    });
    tcp4Server = null;
  }
}

module.exports = {
  dnsEvents,
  start,
  stop,
  getStatus,
  getCacheStats,
  invalidateCache,
  setOnClientSeen,
  setCustomUpstreamForwarder,
  resolveClientGroups,
  evaluateDomain,
  isScheduleActiveNow,
  parseUpstreamSpec,
  handleDnsPacket,
  buildBlockedPacket,
  ipInCidr,
  isPrivateIPv4,
  parseArpaIp
};
