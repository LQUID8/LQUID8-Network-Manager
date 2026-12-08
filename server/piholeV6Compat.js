'use strict';

const os = require('node:os');
const crypto = require('node:crypto');
const db = require('./db');
const auth = require('./auth');
const dnsEngine = require('./dnsEngine');
const gravityEngine = require('./gravityEngine');
const lanScanner = require('./lanScanner');

function isPiholeV6Caller(req) {
  return Boolean(
    req.headers?.['x-ftl-sid'] ||
    req.headers?.sid ||
    req.query?.sid ||
    req.query?.length !== undefined ||
    req.query?.from !== undefined ||
    req.query?.until !== undefined
  );
}

function domainTypeMap(typeStr, kindStr) {
  const t = String(typeStr || '').toLowerCase();
  const k = String(kindStr || '').toLowerCase();
  if (t === 'allow' && k === 'exact') return 0;
  if (t === 'deny' && k === 'exact') return 1;
  if (t === 'allow' && k === 'regex') return 2;
  if (t === 'deny' && k === 'regex') return 3;
  return null;
}

function domainTypePair(numType) {
  switch (Number(numType)) {
    case 0: return { type: 'allow', kind: 'exact' };
    case 1: return { type: 'deny', kind: 'exact' };
    case 2: return { type: 'allow', kind: 'regex' };
    case 3: return { type: 'deny', kind: 'regex' };
    default: return { type: 'deny', kind: 'exact' };
  }
}

function registerPublicAuthRoutes(app) {
  // Pi-hole v6 GET /api/auth
  app.get('/api/auth', (req, res) => {
    const user = auth.isSetupRequired() ? null : auth.authenticateRequest(req);
    const sid = req.headers?.['x-ftl-sid'] || req.headers?.sid || req.query?.sid || '';
    res.json({
      session: {
        valid: Boolean(user),
        totp: false,
        sid: user ? String(sid || 'cookie-session') : null,
        csrf: crypto.randomBytes(16).toString('base64'),
        validity: user ? 604800 : 0,
        message: user ? 'valid session' : 'unauthorized'
      },
      took: 0.001
    });
  });

  // Pi-hole v6 POST /api/auth
  app.post('/api/auth', (req, res) => {
    const ip = auth.getClientIp(req);
    const lockout = auth.checkLockout(ip);
    if (lockout) {
      return res.status(429).json({
        session: { valid: false, totp: false, sid: null, csrf: null, validity: 0, message: lockout },
        took: 0.001
      });
    }

    const { username, password } = req.body || {};
    const user = username
      ? auth.authenticateUser(username, password)
      : auth.authenticatePasswordOnly(password);

    if (!user) {
      auth.recordFailedAttempt(ip);
      return res.status(401).json({
        session: {
          valid: false,
          totp: false,
          sid: null,
          csrf: null,
          validity: 0,
          message: 'password incorrect'
        },
        took: 0.001
      });
    }

    auth.clearAttempts(ip);
    const sid = auth.signSessionToken(user);
    auth.setAuthCookie(res, sid);
    res.json({
      session: {
        valid: true,
        totp: false,
        sid,
        csrf: crypto.randomBytes(16).toString('base64'),
        validity: 604800,
        message: 'correct password'
      },
      took: 0.002
    });
  });

  // Pi-hole v6 DELETE /api/auth
  app.delete('/api/auth', (req, res) => {
    auth.clearAuthCookie(res);
    res.status(204).end();
  });
}

function buildV6SummaryFields(summary, hours = 24) {
  const typesList = db.getStatsTypes({ hours });
  const typesMap = {
    A: 0, AAAA: 0, ANY: 0, SRV: 0, SOA: 0, PTR: 0, TXT: 0,
    NAPTR: 0, MX: 0, DS: 0, RRSIG: 0, DNSKEY: 0, NS: 0,
    SVCB: 0, HTTPS: 0, OTHER: 0
  };
  for (const t of typesList) {
    if (Object.prototype.hasOwnProperty.call(typesMap, t.type)) typesMap[t.type] = t.count;
    else typesMap.OTHER += t.count;
  }

  const conn = db.getDb();
  const since = Date.now() - hours * 3600 * 1000;
  const stRows = conn.prepare(`SELECT status, COUNT(*) AS cnt FROM query_log WHERE timestamp >= ? GROUP BY status`).all(since);
  const stMap = {
    UNKNOWN: 0, GRAVITY: 0, FORWARDED: 0, CACHE: 0, REGEX: 0, DENYLIST: 0,
    EXTERNAL_BLOCKED_IP: 0, EXTERNAL_BLOCKED_NULL: 0, EXTERNAL_BLOCKED_NXRA: 0,
    GRAVITY_CNAME: 0, REGEX_CNAME: 0, DENYLIST_CNAME: 0, RETRIED: 0, RETRIED_DNSSEC: 0,
    IN_PROGRESS: 0, DBBUSY: 0, SPECIAL_DOMAIN: 0, CACHE_STALE: 0, EXTERNAL_BLOCKED_EDE15: 0
  };
  for (const r of stRows) {
    const key = r.status === 'CACHED' ? 'CACHE' : r.status;
    if (Object.prototype.hasOwnProperty.call(stMap, key)) stMap[key] += Number(r.cnt);
    else if (db.isBlockedStatus(r.status)) stMap.DENYLIST += Number(r.cnt);
    else stMap.FORWARDED += Number(r.cnt);
  }

  const repRows = conn.prepare(`SELECT reply_type, COUNT(*) AS cnt FROM query_log WHERE timestamp >= ? GROUP BY reply_type`).all(since);
  const repMap = {
    UNKNOWN: 0, NODATA: 0, NXDOMAIN: 0, CNAME: 0, IP: 0, DOMAIN: 0,
    RRNAME: 0, SERVFAIL: 0, REFUSED: 0, NOTIMP: 0, OTHER: 0, DNSSEC: 0, NONE: 0, BLOB: 0
  };
  for (const r of repRows) {
    const key = r.reply_type || 'UNKNOWN';
    if (Object.prototype.hasOwnProperty.call(repMap, key)) repMap[key] += Number(r.cnt);
    else repMap.OTHER += Number(r.cnt);
  }

  const settings = db.getSettings();
  const lastUpdateSec = settings.gravityAutoUpdate?.lastRun
    ? Math.floor(Number(settings.gravityAutoUpdate.lastRun) / 1000)
    : Math.floor(Date.now() / 1000);

  return {
    queries: {
      total: summary.total_queries,
      blocked: summary.blocked_queries,
      percent_blocked: summary.percent_blocked,
      unique_domains: summary.unique_domains,
      forwarded: summary.forwarded_queries,
      cached: summary.cached_queries,
      frequency: Number((summary.total_queries / (hours * 3600)).toFixed(4)),
      types: typesMap,
      status: stMap,
      replies: repMap
    },
    clients: {
      active: summary.unique_clients,
      total: Math.max(summary.unique_clients, summary.lan?.total_devices || 0)
    },
    gravityV6: {
      domains_being_blocked: summary.domains_being_blocked,
      last_update: lastUpdateSec
    }
  };
}

function registerProtectedV6Routes(app) {
  app.get('/api/auth/sessions', (req, res) => {
    const nowSec = Math.floor(Date.now() / 1000);
    res.json({
      sessions: [{
        id: 1,
        current_session: true,
        valid: true,
        tls: { login: false, mixed: false },
        app: true,
        cli: false,
        login_at: nowSec,
        last_active: nowSec,
        valid_until: nowSec + 604800,
        remote_addr: auth.getClientIp(req),
        user_agent: String(req.headers['user-agent'] || ''),
        x_forwarded_for: null
      }],
      took: 0.001
    });
  });

  // Blocking status & toggle
  app.get('/api/dns/blocking', (req, res) => {
    const blk = db.getStatsSummary({ hours: 1 }).blocking;
    res.json({
      blocking: blk.enabled ? 'enabled' : 'disabled',
      timer: blk.remainingSeconds > 0 ? blk.remainingSeconds : null,
      took: 0.001
    });
  });

  app.post('/api/dns/blocking', auth.requireAdmin, (req, res) => {
    const { blocking, timer } = req.body || {};
    const enabled = blocking === true || blocking === 'enabled';
    let disabledUntil = null;
    if (!enabled && timer && Number(timer) > 0) {
      disabledUntil = Date.now() + Number(timer) * 1000;
    }
    db.patchSettings({ blocking: { enabled, disabledUntil } });
    dnsEngine.invalidateCache();
    const blk = db.getStatsSummary({ hours: 1 }).blocking;
    res.json({
      blocking: blk.enabled ? 'enabled' : 'disabled',
      timer: blk.remainingSeconds > 0 ? blk.remainingSeconds : null,
      took: 0.001
    });
  });

  // History
  app.get('/api/history', (req, res) => {
    const buckets = db.getStatsOvertime({ hours: 24, bucketMinutes: 10 });
    res.json({
      history: buckets.map((b) => ({
        timestamp: Math.floor(b.timestamp / 1000),
        total: b.total,
        cached: b.cached,
        blocked: b.blocked,
        forwarded: Math.max(0, b.permitted - b.cached)
      })),
      took: 0.001
    });
  });

  // Top domains & clients
  app.get('/api/stats/top_domains', (req, res) => {
    const blocked = req.query.blocked === 'true';
    const count = Math.min(Math.max(Number(req.query.count) || 10, 1), 50);
    const summary = db.getStatsSummary({ hours: 24 });
    const top = db.getStatsTop({ hours: 24, limit: count });
    res.json({
      domains: (blocked ? top.topBlocked : top.topPermitted).map((d) => ({ domain: d.domain, count: d.count })),
      total_queries: summary.total_queries,
      blocked_queries: summary.blocked_queries,
      took: 0.001
    });
  });

  app.get('/api/stats/top_clients', (req, res) => {
    const blocked = req.query.blocked === 'true';
    const count = Math.min(Math.max(Number(req.query.count) || 10, 1), 50);
    const summary = db.getStatsSummary({ hours: 24 });
    const top = db.getStatsTop({ hours: 24, limit: count });
    const clients = top.topClients
      .map((c) => ({
        name: c.name || '',
        ip: c.client_ip,
        count: blocked ? c.blocked : c.total
      }))
      .filter((c) => c.count > 0)
      .sort((a, b) => b.count - a.count);

    res.json({
      clients,
      total_queries: summary.total_queries,
      blocked_queries: summary.blocked_queries,
      took: 0.001
    });
  });

  // Pi-hole v6 Domains endpoints: /api/domains/:type/:kind
  app.get('/api/domains/:type/:kind', (req, res) => {
    const numType = domainTypeMap(req.params.type, req.params.kind);
    if (numType === null) return res.status(400).json({ error: 'Invalid domain type/kind' });
    const rows = db.listDomains(numType).map((d) => ({
      domain: d.domain,
      unicode: d.domain,
      type: req.params.type,
      kind: req.params.kind,
      comment: d.comment || null,
      groups: d.groups || [0],
      enabled: d.enabled,
      id: d.id,
      date_added: d.date_added,
      date_modified: d.date_modified
    }));
    res.json({ domains: rows, took: 0.001 });
  });

  app.post('/api/domains/:type/:kind', auth.requireAdmin, (req, res) => {
    try {
      const numType = domainTypeMap(req.params.type, req.params.kind);
      if (numType === null) return res.status(400).json({ error: 'Invalid domain type/kind' });
      const { domain, comment = '', groups = [0], enabled = true } = req.body || {};
      const doms = Array.isArray(domain) ? domain : [domain];
      const created = [];
      for (const d of doms) {
        if (!d) continue;
        created.push(db.createDomainRule({ type: numType, domain: d, comment, groups, enabled }));
      }
      dnsEngine.invalidateCache();
      res.status(201).json({
        domains: created.map((d) => ({
          ...d,
          ...domainTypePair(d.type),
          unicode: d.domain
        })),
        processed: { success: created.map((d) => ({ item: d.domain })), errors: [] },
        took: 0.001
      });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/domains/:type/:kind/:domain', auth.requireAdmin, (req, res) => {
    const numType = domainTypeMap(req.params.type, req.params.kind);
    if (numType === null) return res.status(400).json({ error: 'Invalid domain type/kind' });
    const target = decodeURIComponent(req.params.domain);
    const match = db.listDomains(numType).find((d) => d.domain.toLowerCase() === target.toLowerCase());
    if (!match) return res.status(404).json({ error: 'Domain not found' });
    db.deleteDomainRule(match.id);
    dnsEngine.invalidateCache();
    res.status(204).end();
  });

  // Info endpoints
  app.get('/api/info/ftl', (req, res) => {
    const summary = db.getStatsSummary({ hours: 24 });
    const rules = db.listDomains();
    const countRules = (t) => {
      const list = rules.filter((r) => r.type === t);
      return { total: list.length, enabled: list.filter((r) => r.enabled).length };
    };
    const mem = process.memoryUsage();
    res.json({
      ftl: {
        database: {
          gravity: summary.domains_being_blocked,
          groups: summary.enabled_groups,
          lists: summary.enabled_lists,
          clients: summary.configured_clients,
          domains: { allowed: countRules(0), denied: countRules(1) },
          regex: { allowed: countRules(2), denied: countRules(3) }
        },
        privacy_level: db.getSettings().dns?.privacyLevel || 0,
        query_frequency: Number((summary.total_queries / 86400).toFixed(2)),
        clients: { total: Math.max(summary.unique_clients, summary.lan?.total_devices || 0), active: summary.unique_clients },
        pid: process.pid,
        uptime: Math.floor(process.uptime()),
        '%mem': Number(((mem.rss / os.totalmem()) * 100).toFixed(2)),
        '%cpu': Number((os.loadavg()[0] || 0).toFixed(2)),
        allow_destructive: true,
        dnsmasq: {
          dns_cache_inserted: dnsEngine.getCacheStats().size,
          dns_queries_forwarded: summary.forwarded_queries,
          dns_local_answered: summary.cached_queries
        }
      },
      took: 0.001
    });
  });

  app.get('/api/info/host', (req, res) => {
    res.json({
      host: {
        uname: {
          domainname: db.getSettings().dns?.localDomain || 'lan',
          machine: os.arch(),
          nodename: os.hostname(),
          release: os.release(),
          sysname: os.type(),
          version: os.version ? os.version() : 'Linux'
        },
        model: 'LQUID8 Network Manager'
      },
      took: 0.001
    });
  });

  app.get('/api/info/system', (req, res) => {
    const total = os.totalmem();
    const free = os.freemem();
    res.json({
      system: {
        uptime: Math.floor(os.uptime()),
        memory: {
          ram: {
            total: Math.round(total / 1024),
            free: Math.round(free / 1024),
            used: Math.round((total - free) / 1024),
            '%used': Number((((total - free) / total) * 100).toFixed(1))
          }
        },
        procs: 1,
        cpu: {
          nprocs: os.cpus().length,
          '%cpu': Number((os.loadavg()[0] || 0).toFixed(1)),
          load: { raw: os.loadavg(), percent: os.loadavg().map((l) => Number(((l / Math.max(1, os.cpus().length)) * 100).toFixed(1))) }
        }
      },
      took: 0.001
    });
  });

  app.get('/api/info/version', (req, res) => {
    res.json({
      version: {
        core: { local: { version: 'v6.0.0', branch: 'lquid8', hash: 'lquid8' }, remote: { version: 'v6.0.0', hash: 'lquid8' } },
        web: { local: { version: 'v6.0.0', branch: 'lquid8', hash: 'lquid8' }, remote: { version: 'v6.0.0', hash: 'lquid8' } },
        ftl: { local: { version: 'v6.0.0', branch: 'lquid8', hash: 'lquid8' }, remote: { version: 'v6.0.0', hash: 'lquid8' } }
      },
      took: 0.001
    });
  });

  app.get('/api/info/client', (req, res) => {
    res.json({
      remote_addr: auth.getClientIp(req),
      http_version: req.httpVersion,
      method: req.method,
      headers: [],
      took: 0.001
    });
  });

  app.get('/api/info/messages', (req, res) => {
    const diags = db.listDiagnostics(false);
    res.json({
      messages: diags.map((d) => ({
        id: d.id,
        timestamp: Math.floor(d.timestamp / 1000),
        type: d.type,
        plain: d.message,
        html: d.message
      })),
      took: 0.001
    });
  });

  app.get('/api/network/devices', (req, res) => {
    const devs = lanScanner.listEnrichedDevices();
    res.json({
      devices: devs.map((d) => ({
        id: d.id,
        hwaddr: d.mac || '00:00:00:00:00:00',
        interface: 'eth0',
        firstSeen: Math.floor(Number(d.first_seen || Date.now()) / 1000),
        lastQuery: Math.floor(Number(d.last_query_at || d.last_seen || Date.now()) / 1000),
        numQueries: d.total_queries_24h,
        macVendor: d.vendor || null,
        ips: [{ ip: d.ip, name: d.display_name, lastSeen: Math.floor(Number(d.last_seen || Date.now()) / 1000), nameUpdated: Math.floor(Number(d.last_seen || Date.now()) / 1000) }]
      })),
      took: 0.001
    });
  });

  // Actions
  app.post('/api/action/gravity', auth.requireAdmin, async (req, res) => {
    try {
      const summary = await gravityEngine.updateGravity({ force: true });
      const text = [
        '  [✓] DNS resolution is available',
        `  [✓] Processed ${summary.listsProcessed} lists`,
        `  [✓] Number of gravity domains: ${summary.gravityEntries} (${summary.uniqueBlockedDomains} unique domains)`,
        '  [✓] Done.'
      ].join('\n');
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.send(text);
    } catch (err) {
      res.status(500).send(`[✗] Gravity error: ${err.message}`);
    }
  });

  app.post('/api/action/restartdns', auth.requireAdmin, async (req, res) => {
    await dnsEngine.start({ port: dnsEngine.getStatus().port || Number(process.env.DNS_PORT || 53) });
    res.json({ status: 'success', took: 0.002 });
  });

  app.post('/api/action/flush/logs', auth.requireAdmin, (req, res) => {
    db.clearQueries();
    res.json({ status: 'success', took: 0.002 });
  });

  app.post('/api/action/flush/network', auth.requireAdmin, (req, res) => {
    db.getDb().exec('DELETE FROM lan_devices;');
    res.json({ status: 'success', took: 0.002 });
  });

  app.post('/api/action/flush/arp', auth.requireAdmin, (req, res) => {
    dnsEngine.invalidateCache();
    res.json({ status: 'success', took: 0.002 });
  });
}

module.exports = {
  isPiholeV6Caller,
  registerPublicAuthRoutes,
  buildV6SummaryFields,
  registerProtectedV6Routes
};
