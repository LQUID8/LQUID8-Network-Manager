'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const express = require('express');
const cookieParser = require('cookie-parser');

const db = require('./db');
const auth = require('./auth');
const dnsCatalog = require('./dnsCatalog');
const gravityEngine = require('./gravityEngine');
const dnsEngine = require('./dnsEngine');
const lanScanner = require('./lanScanner');
const lanSnapshots = require('./lanSnapshots');
const webhooks = require('./webhooks');
const dhcpManager = require('./dhcpManager');
const teleporter = require('./teleporter');
const servicesCatalog = require('./servicesCatalog');
const networkTools = require('./networkTools');
const uptimeMonitor = require('./uptimeMonitor');
const passiveDiscovery = require('./passiveDiscovery');
const unboundManager = require('./unboundManager');
const speedtestRunner = require('./speedtestRunner');
const piholeV6Compat = require('./piholeV6Compat');
const toolkitService = require('./toolkitService');
const sslMonitor = require('./sslMonitor');
const snmpPoller = require('./snmpPoller');
const ddnsUpdater = require('./ddnsUpdater');
const notificationHub = require('./notificationHub');
const dockerMonitor = require('./dockerMonitor');
const dnsBenchmark = require('./dnsBenchmark');
const wanMonitor = require('./wanMonitor');
const hostMonitor = require('./hostMonitor');

let httpServer = null;
let maintenanceTimer = null;

let autoGravityDebounce = null;
function triggerAutoGravityIfEnabled() {
  const settings = db.getSettings();
  if (settings.gravityAutoUpdate?.autoSyncOnListChange === false) return;
  if (autoGravityDebounce) clearTimeout(autoGravityDebounce);
  autoGravityDebounce = setTimeout(() => {
    autoGravityDebounce = null;
    gravityEngine.updateGravity().catch(() => {});
  }, 1500);
  if (autoGravityDebounce.unref) autoGravityDebounce.unref();
}

function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '15mb' }));
  app.use(cookieParser());

  // Security headers
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'same-origin');
    next();
  });

  // Static offline web UI
  const publicDir = path.join(__dirname, '..', 'public');
  app.use(express.static(publicDir));

  // ==================== Public Endpoints ====================

  app.get('/api/health', (req, res) => {
    res.json({
      status: 'ok',
      app: 'LQUID8 Network Manager',
      version: '1.0.0',
      setupRequired: auth.isSetupRequired(),
      dns: dnsEngine.getStatus(),
      uptimeSec: Math.floor(process.uptime())
    });
  });

  app.get('/api/auth/status', (req, res) => {
    const setupRequired = auth.isSetupRequired();
    const user = setupRequired ? null : auth.authenticateRequest(req);
    const settings = db.getSettings();
    res.json({
      setupRequired,
      authenticated: Boolean(user),
      user: user ? { id: user.id, username: user.username, role: user.role } : null,
      theme: settings.ui?.theme || 'dark',
      setupCompleted: Boolean(settings.ui?.setupCompleted)
    });
  });

  app.get('/api/setup/defaults', (req, res) => {
    if (!auth.isSetupRequired() && !auth.authenticateRequest(req)) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    res.json({
      providers: dnsCatalog.UPSTREAM_PROVIDERS,
      catalog: dnsCatalog.GITHUB_BLOCKLIST_CATALOG,
      detectedNetworks: lanScanner.detectLocalNetworks(),
      settings: db.getSettings()
    });
  });

  app.post('/api/auth/setup', (req, res) => {
    try {
      if (!auth.isSetupRequired()) {
        return res.status(409).json({ error: 'Initial setup has already been completed' });
      }
      const {
        username,
        password,
        upstreams,
        blocklists,
        lan,
        dns,
        theme,
        skipBackgroundSync
      } = req.body || {};

      const user = auth.createUser({ username, password, role: 'admin' });

      const allowedThemes = new Set(['dark', 'light', 'pihole-classic', 'pihole-midnight', 'pihole-deep', 'pihole-lcars', 'pihole-picard']);
      const settingsPatch = {
        ui: {
          theme: allowedThemes.has(theme) ? theme : 'dark',
          setupCompleted: true
        }
      };

      if (Array.isArray(upstreams) && upstreams.length > 0) {
        settingsPatch.dns = { ...(settingsPatch.dns || {}), upstreams: upstreams.map(String).filter(Boolean) };
      }
      if (dns && typeof dns === 'object') {
        settingsPatch.dns = { ...(settingsPatch.dns || {}), ...dns };
      }
      if (lan && typeof lan === 'object') {
        settingsPatch.lan = lan;
      }
      db.patchSettings(settingsPatch);

      // Subscribe chosen blocklists (defaults to StevenBlack if array is undefined)
      const chosenLists = Array.isArray(blocklists)
        ? blocklists
        : [dnsCatalog.GITHUB_BLOCKLIST_CATALOG.find((c) => c.default)?.url].filter(Boolean);

      for (const item of chosenLists) {
        try {
          const rawUrl = typeof item === 'string' ? item : item?.url;
          const addr = dnsCatalog.normalizeBlocklistUrl(rawUrl);
          const catalogEntry = dnsCatalog.GITHUB_BLOCKLIST_CATALOG.find((c) => c.url === addr);
          const listType = typeof item === 'object' && item.type !== undefined
            ? Number(item.type)
            : (catalogEntry?.type || 0);
          const comment = (typeof item === 'object' && item.comment) || catalogEntry?.name || 'Added during setup';
          db.createAdlist({ address: addr, type: listType, enabled: true, comment, groups: [0] });
        } catch {
          // ignore duplicate or invalid item during setup
        }
      }

      const token = auth.signSessionToken(user);
      auth.setAuthCookie(res, token);

      if (!skipBackgroundSync) {
        if (chosenLists.length > 0) {
          gravityEngine.updateGravity().catch(() => {});
        }
        lanScanner.startScan().catch(() => {});
      }

      res.status(201).json({
        user,
        settings: db.getSettings()
      });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  function audit(req, action, target = '', details = '') {
    try {
      db.recordAudit({
        actor: req.user?.username || 'system',
        action,
        target: String(target || ''),
        details: String(details || ''),
        ip: auth.getClientIp(req)
      });
    } catch { /* ignore */ }
  }

  app.post('/api/auth/login', (req, res) => {
    const ip = auth.getClientIp(req);
    const lockoutMsg = auth.checkLockout(ip);
    if (lockoutMsg) {
      return res.status(429).json({ error: lockoutMsg });
    }
    const { username, password, totpCode } = req.body || {};
    const user = auth.authenticateUser(username, password);
    if (!user) {
      auth.recordFailedAttempt(ip);
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    if (user.totp_enabled) {
      if (!totpCode) {
        return res.json({ totpRequired: true, username: user.username });
      }
      if (!auth.verifyTotpCode(user.totp_secret, totpCode)) {
        auth.recordFailedAttempt(ip);
        return res.status(401).json({ error: 'Invalid 6-digit authenticator code', totpRequired: true });
      }
    }
    auth.clearAttempts(ip);
    const safeUser = { id: user.id, username: user.username, role: user.role, totp_enabled: user.totp_enabled };
    const token = auth.signSessionToken(safeUser);
    auth.setAuthCookie(res, token);
    auth.recordRemoteClient(req, safeUser, 'session');
    const uaLower = String(req.headers?.['user-agent'] || '').toLowerCase();
    const viaApp = uaLower.includes('okhttp') || uaLower.includes('lquid8') || uaLower.includes('android') ? 'Android App' : 'Web UI';
    notificationHub.emitNotification({
      event_type: 'remote_login',
      severity: 'info',
      title: `Remote Login: ${user.username}`,
      message: `${user.username} (${user.role === 'admin' ? 'Admin' : 'Standard'}) signed in via ${viaApp} from ${ip}.`,
      meta: { username: user.username, role: user.role, ip, via: viaApp }
    });
    db.recordAudit({ actor: user.username, action: 'LOGIN', target: viaApp, ip });
    res.json({ user: safeUser, token });
  });

  app.post('/api/auth/logout', (req, res) => {
    auth.clearAuthCookie(res);
    res.json({ ok: true });
  });

  // Pi-hole v6 public auth endpoints (/api/auth GET/POST/DELETE)
  piholeV6Compat.registerPublicAuthRoutes(app);

  // ==================== Protected API Routes ====================

  app.use('/api', auth.requireAuth);
  piholeV6Compat.registerProtectedV6Routes(app);

  // Dashboard & Stats
  app.get('/api/stats/summary', (req, res) => {
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 720);
    const summary = db.getStatsSummary({ hours });
    const v6 = piholeV6Compat.buildV6SummaryFields(summary, hours);
    const mem = process.memoryUsage();
    const totalMemMb = Math.round(os.totalmem() / 1024 / 1024);
    const freeMemMb = Math.round(os.freemem() / 1024 / 1024);
    res.json({
      ...summary,
      queries: v6.queries,
      clients: v6.clients,
      dns: dnsEngine.getStatus(),
      dhcp: dhcpManager.getDhcpStatus(),
      gravity: {
        ...gravityEngine.getGravityStatus(),
        ...v6.gravityV6
      },
      scan: lanScanner.getScanProgress(),
      remoteAccess: (() => {
        const ra = auth.listRemoteClients();
        return { activeCount: ra.activeCount, adminCount: ra.adminCount, standardCount: ra.standardCount };
      })(),
      host: hostMonitor.getLatestHostTelemetry().current,
      system: {
        processRssMb: Math.round(mem.rss / 1024 / 1024),
        usedMemMb: totalMemMb - freeMemMb,
        totalMemMb,
        loadAvg: os.loadavg(),
        uptimeSec: Math.floor(process.uptime()),
        hostname: os.hostname(),
        nodeVersion: process.version
      },
      took: 0.001
    });
  });

  app.get('/api/stats/overtime', (req, res) => {
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 168);
    const bucket = Math.min(Math.max(Number(req.query.bucket) || 10, 1), 120);
    res.json({ buckets: db.getStatsOvertime({ hours, bucketMinutes: bucket }) });
  });

  app.get('/api/stats/top', (req, res) => {
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 720);
    const limit = Math.min(Math.max(Number(req.query.limit) || 10, 1), 50);
    res.json(db.getStatsTop({ hours, limit }));
  });

  app.get('/api/stats/types', (req, res) => {
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 720);
    res.json({ types: db.getStatsTypes({ hours }) });
  });

  app.get('/api/stats/upstreams', (req, res) => {
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 720);
    const raw = db.getStatsUpstreams({ hours });
    if (piholeV6Compat.isPiholeV6Caller(req)) {
      const summary = db.getStatsSummary({ hours });
      return res.json({
        upstreams: raw.map((u) => {
          const isBlk = u.destination.startsWith('Blocked');
          const isCache = u.destination === 'Cache';
          const [host, portStr] = u.destination.split('#');
          return {
            ip: isBlk ? 'blocklist' : (isCache ? 'cache' : host),
            name: u.destination,
            port: (isBlk || isCache) ? -1 : Number(portStr || 53),
            count: u.count,
            statistics: { response: 0.02, variance: 0.001 }
          };
        }),
        total_queries: summary.total_queries,
        forwarded_queries: summary.forwarded_queries,
        took: 0.001
      });
    }
    res.json({ upstreams: raw });
  });

  // Blocking Control
  app.get('/api/blocking', (req, res) => {
    res.json(db.getStatsSummary({ hours: 1 }).blocking);
  });

  app.post('/api/blocking', (req, res) => {
    const { enabled, timerSeconds } = req.body || {};
    const isEnabled = Boolean(enabled);
    let disabledUntil = null;
    if (!isEnabled && timerSeconds && Number(timerSeconds) > 0) {
      disabledUntil = Date.now() + Number(timerSeconds) * 1000;
    }
    db.patchSettings({ blocking: { enabled: isEnabled, disabledUntil } });
    dnsEngine.invalidateCache();
    res.json(db.getStatsSummary({ hours: 1 }).blocking);
  });

  // Query Log & Live Tail Stream
  app.get('/api/queries', (req, res) => {
    const isV6 = piholeV6Compat.isPiholeV6Caller(req);
    const fromVal = req.query.from !== undefined && Number(req.query.from) < 1e12 ? Number(req.query.from) * 1000 : req.query.from;
    const toVal = (req.query.until || req.query.to) !== undefined
      ? (Number(req.query.until || req.query.to) < 1e12 ? Number(req.query.until || req.query.to) * 1000 : (req.query.until || req.query.to))
      : undefined;
    const limit = req.query.length || req.query.limit || 100;
    const offset = req.query.start || req.query.offset || 0;

    const data = db.getQueries({
      search: req.query.search || req.query.domain || '',
      client: req.query.client || req.query.client_ip || '',
      status: req.query.status || '',
      type: req.query.type || '',
      from: fromVal,
      to: toVal,
      limit,
      offset
    });

    if (isV6) {
      return res.json({
        queries: data.queries.map((q) => ({
          id: q.id,
          time: Number((q.timestamp / 1000).toFixed(3)),
          type: q.type,
          status: q.status === 'CACHED' ? 'CACHE' : q.status,
          dnssec: 'INSECURE',
          domain: q.domain,
          upstream: q.upstream || null,
          reply: { type: q.reply_type || 'IP', time: Number(((q.reply_time_ms || 0) / 1000).toFixed(6)) },
          client: { ip: q.client_ip, name: q.client_name || null },
          list_id: q.adlist_id || null,
          ede: { code: -1, text: null },
          cname: q.cname_domain || null
        })),
        cursor: data.queries.length ? data.queries[data.queries.length - 1].id : 0,
        recordsTotal: data.total,
        recordsFiltered: data.total,
        took: 0.001
      });
    }

    res.json(data);
  });

  app.delete('/api/queries', auth.requireAdmin, (req, res) => {
    db.clearQueries();
    res.json({ ok: true });
  });

  app.get('/api/tail/stream', (req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive'
    });
    res.write('event: ready\ndata: {"ok":true}\n\n');

    const onQuery = (evt) => {
      res.write(`event: query\ndata: ${JSON.stringify(evt)}\n\n`);
    };
    dnsEngine.dnsEvents.on('query', onQuery);

    const keepAlive = setInterval(() => {
      res.write(': ping\n\n');
    }, 15000);

    req.on('close', () => {
      clearInterval(keepAlive);
      dnsEngine.dnsEvents.off('query', onQuery);
    });
  });

  // Groups
  app.get('/api/groups', (req, res) => {
    res.json({ groups: db.listGroups() });
  });

  app.post('/api/groups', auth.requireAdmin, (req, res) => {
    try {
      const created = db.createGroup(req.body || {});
      dnsEngine.invalidateCache();
      res.status(201).json(created);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.put('/api/groups/:id', auth.requireAdmin, (req, res) => {
    try {
      const updated = db.updateGroup(req.params.id, req.body || {});
      if (!updated) return res.status(404).json({ error: 'Group not found' });
      dnsEngine.invalidateCache();
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/groups/:id', auth.requireAdmin, (req, res) => {
    try {
      const ok = db.deleteGroup(req.params.id);
      if (!ok) return res.status(404).json({ error: 'Group not found' });
      dnsEngine.invalidateCache();
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // Clients
  app.get('/api/clients', (req, res) => {
    res.json({ clients: db.listClients() });
  });

  app.post('/api/clients', auth.requireAdmin, (req, res) => {
    try {
      const created = db.createClient(req.body || {});
      dnsEngine.invalidateCache();
      res.status(201).json(created);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.put('/api/clients/:id', auth.requireAdmin, (req, res) => {
    try {
      const updated = db.updateClient(req.params.id, req.body || {});
      if (!updated) return res.status(404).json({ error: 'Client not found' });
      dnsEngine.invalidateCache();
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/clients/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteClient(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Client not found' });
    dnsEngine.invalidateCache();
    res.json({ ok: true });
  });

  // Domains (Allow/Deny/Wildcard/Regex)
  app.get('/api/domains', (req, res) => {
    res.json({ domains: db.listDomains(req.query.type) });
  });

  app.post('/api/domains', auth.requireAdmin, (req, res) => {
    try {
      const body = req.body || {};
      const list = Array.isArray(body.domains)
        ? body.domains
        : String(body.domain || '').split(/[\r\n\s,]+/).filter(Boolean);

      if (list.length === 0) {
        return res.status(400).json({ error: 'Domain or regex pattern is required' });
      }

      const created = [];
      const errors = [];
      for (const dom of list) {
        try {
          const item = db.createDomainRule({
            type: body.type,
            domain: dom,
            comment: body.comment || '',
            enabled: body.enabled !== false,
            groups: Array.isArray(body.groups) ? body.groups : [0],
            wildcard: Boolean(body.wildcard)
          });
          created.push(item);
        } catch (e) {
          errors.push({ domain: dom, error: e.message });
        }
      }
      dnsEngine.invalidateCache();

      if (list.length === 1 && created.length === 1) {
        return res.status(201).json(created[0]);
      }
      if (created.length === 0 && errors.length > 0) {
        return res.status(400).json({ error: errors[0].error, errors });
      }
      res.status(201).json({ created, errors });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.put('/api/domains/:id', auth.requireAdmin, (req, res) => {
    try {
      const updated = db.updateDomainRule(req.params.id, req.body || {});
      if (!updated) return res.status(404).json({ error: 'Domain rule not found' });
      dnsEngine.invalidateCache();
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/domains/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteDomainRule(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Domain rule not found' });
    dnsEngine.invalidateCache();
    res.json({ ok: true });
  });

  // Lists & GitHub Blocklist Catalog
  app.get('/api/lists/catalog', (req, res) => {
    const existing = db.listAdlists();
    const existingSet = new Set(existing.map((a) => `${a.type}|${a.address}`));
    const catalog = dnsCatalog.GITHUB_BLOCKLIST_CATALOG.map((item) => ({
      ...item,
      subscribed: existingSet.has(`${item.type}|${item.url}`)
    }));
    res.json({ catalog });
  });

  app.get('/api/lists', (req, res) => {
    res.json({ lists: db.listAdlists(req.query.type) });
  });

  app.post('/api/lists', auth.requireAdmin, (req, res) => {
    try {
      const body = req.body || {};
      const rawAddresses = Array.isArray(body.addresses)
        ? body.addresses
        : String(body.address || '').split(/[\r\n]+/).map((s) => s.trim()).filter(Boolean);

      if (rawAddresses.length === 0) {
        return res.status(400).json({ error: 'At least one list URL is required' });
      }

      const created = [];
      const errors = [];
      for (const rawAddr of rawAddresses) {
        try {
          const normalized = dnsCatalog.normalizeBlocklistUrl(rawAddr);
          const catalogItem = dnsCatalog.GITHUB_BLOCKLIST_CATALOG.find((c) => c.url === normalized);
          const item = db.createAdlist({
            address: normalized,
            type: body.type !== undefined ? Number(body.type) : (catalogItem?.type || 0),
            enabled: body.enabled !== false,
            comment: body.comment || catalogItem?.name || '',
            groups: Array.isArray(body.groups) ? body.groups : [0]
          });
          created.push(item);
        } catch (e) {
          errors.push({ address: rawAddr, error: e.message });
        }
      }
      dnsEngine.invalidateCache();
      if (!body.skipAutoSync && created.length > 0) {
        triggerAutoGravityIfEnabled();
      }

      if (rawAddresses.length === 1 && created.length === 1) {
        return res.status(201).json(created[0]);
      }
      if (created.length === 0 && errors.length > 0) {
        return res.status(400).json({ error: errors[0].error, errors });
      }
      res.status(201).json({ created, errors });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.put('/api/lists/:id', auth.requireAdmin, (req, res) => {
    try {
      const patch = { ...(req.body || {}) };
      if (patch.address !== undefined) {
        patch.address = dnsCatalog.normalizeBlocklistUrl(patch.address);
      }
      const updated = db.updateAdlist(req.params.id, patch);
      if (!updated) return res.status(404).json({ error: 'List not found' });
      dnsEngine.invalidateCache();
      if (!req.body?.skipAutoSync) triggerAutoGravityIfEnabled();
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/lists/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteAdlist(req.params.id);
    if (!ok) return res.status(404).json({ error: 'List not found' });
    dnsEngine.invalidateCache();
    triggerAutoGravityIfEnabled();
    res.json({ ok: true });
  });

  // Gravity Sync & Search
  app.get('/api/gravity/status', (req, res) => {
    res.json(gravityEngine.getGravityStatus());
  });

  app.post('/api/gravity/update', auth.requireAdmin, async (req, res) => {
    try {
      const { listIds, force, sync } = req.body || {};
      const promise = gravityEngine.updateGravity({ listIds, force: Boolean(force) });
      if (sync) {
        const summary = await promise;
        return res.json({ completed: true, summary });
      }
      promise.catch(() => {});
      res.json({ started: true, status: gravityEngine.getGravityStatus() });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  app.get('/api/gravity/stream', (req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive'
    });
    const status = gravityEngine.getGravityStatus();
    res.write(`event: init\ndata: ${JSON.stringify(status)}\n\n`);

    const onProg = (evt) => {
      res.write(`event: progress\ndata: ${JSON.stringify(evt)}\n\n`);
    };
    gravityEngine.gravityEvents.on('progress', onProg);
    const keepAlive = setInterval(() => res.write(': ping\n\n'), 15000);
    req.on('close', () => {
      clearInterval(keepAlive);
      gravityEngine.gravityEvents.off('progress', onProg);
    });
  });

  app.get('/api/search', (req, res) => {
    try {
      const domain = String(req.query.domain || '').trim();
      if (!domain) return res.status(400).json({ error: 'Query parameter "domain" is required' });
      res.json(gravityEngine.queryLists(domain));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // Local DNS & CNAME
  app.get('/api/local-dns', (req, res) => {
    res.json({ records: db.listLocalDns() });
  });

  app.post('/api/local-dns', auth.requireAdmin, (req, res) => {
    try {
      const created = db.createLocalDns(req.body || {});
      dnsEngine.invalidateCache();
      res.status(201).json(created);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.put('/api/local-dns/:id', auth.requireAdmin, (req, res) => {
    try {
      const updated = db.updateLocalDns(req.params.id, req.body || {});
      if (!updated) return res.status(404).json({ error: 'Record not found' });
      dnsEngine.invalidateCache();
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/local-dns/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteLocalDns(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Record not found' });
    dnsEngine.invalidateCache();
    res.json({ ok: true });
  });

  app.get('/api/local-cname', (req, res) => {
    res.json({ records: db.listLocalCnames() });
  });

  app.post('/api/local-cname', auth.requireAdmin, (req, res) => {
    try {
      const created = db.createLocalCname(req.body || {});
      dnsEngine.invalidateCache();
      res.status(201).json(created);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.put('/api/local-cname/:id', auth.requireAdmin, (req, res) => {
    try {
      const updated = db.updateLocalCname(req.params.id, req.body || {});
      if (!updated) return res.status(404).json({ error: 'CNAME record not found' });
      dnsEngine.invalidateCache();
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/local-cname/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteLocalCname(req.params.id);
    if (!ok) return res.status(404).json({ error: 'CNAME record not found' });
    dnsEngine.invalidateCache();
    res.json({ ok: true });
  });

  // DHCP Server & Static Leases
  app.get('/api/dhcp/leases', (req, res) => {
    res.json({
      status: dhcpManager.getDhcpStatus(),
      leases: dhcpManager.listActiveLeases()
    });
  });

  app.get('/api/dhcp/static', (req, res) => {
    res.json({ leases: db.listDhcpStaticLeases() });
  });

  app.post('/api/dhcp/static', auth.requireAdmin, async (req, res) => {
    try {
      const created = db.createDhcpStaticLease(req.body || {});
      await dhcpManager.syncDhcpService();
      res.status(201).json(created);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.put('/api/dhcp/static/:id', auth.requireAdmin, async (req, res) => {
    try {
      const updated = db.updateDhcpStaticLease(req.params.id, req.body || {});
      if (!updated) return res.status(404).json({ error: 'Static lease not found' });
      await dhcpManager.syncDhcpService();
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/dhcp/static/:id', auth.requireAdmin, async (req, res) => {
    const ok = db.deleteDhcpStaticLease(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Static lease not found' });
    await dhcpManager.syncDhcpService();
    res.json({ ok: true });
  });

  // ==================== LAN Orangutan Unified Endpoints ====================

  app.get('/api/lan/devices', (req, res) => {
    res.json({
      devices: lanScanner.listEnrichedDevices(),
      types: lanScanner.KNOWN_TYPES,
      groups: db.listLanGroups(),
      locations: db.listLanLocations(),
      scan: lanScanner.getScanProgress()
    });
  });

  app.get('/api/lan/devices/:id', (req, res) => {
    const dev = lanScanner.listEnrichedDevices().find((d) => d.id === Number(req.params.id));
    if (!dev) return res.status(404).json({ error: 'Device not found' });
    res.json(dev);
  });

  app.put('/api/lan/devices/:id', auth.requireAdmin, (req, res) => {
    try {
      const updated = db.updateLanDevice(req.params.id, req.body || {});
      if (!updated) return res.status(404).json({ error: 'Device not found' });
      dnsEngine.invalidateCache();
      const enriched = lanScanner.listEnrichedDevices().find((d) => d.id === updated.id) || updated;
      res.json(enriched);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/lan/devices/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteLanDevice(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Device not found' });
    res.json({ ok: true });
  });

  app.get('/api/lan/devices/:id/queries', (req, res) => {
    const dev = db.getLanDeviceById(req.params.id);
    if (!dev) return res.status(404).json({ error: 'Device not found' });
    const ips = [dev.ip, dev.ipv6].filter(Boolean);
    res.json(db.getDeviceQueries(ips, {
      status: req.query.status || 'all',
      search: req.query.search || '',
      limit: req.query.limit || 100,
      offset: req.query.offset || 0
    }));
  });

  app.get('/api/lan/devices/:id/blocked-domains', (req, res) => {
    const dev = db.getLanDeviceById(req.params.id);
    if (!dev) return res.status(404).json({ error: 'Device not found' });
    const ips = [dev.ip, dev.ipv6].filter(Boolean);
    const hours = Math.min(Math.max(Number(req.query.hours) || 168, 1), 720);
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);
    res.json({ blocked_domains: db.getDeviceBlockedDomains(ips, { hours, limit }) });
  });

  app.get('/api/lan/devices/:id/top-domains', (req, res) => {
    const dev = db.getLanDeviceById(req.params.id);
    if (!dev) return res.status(404).json({ error: 'Device not found' });
    const ips = [dev.ip, dev.ipv6].filter(Boolean);
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 720);
    const limit = Math.min(Math.max(Number(req.query.limit) || 25, 1), 100);
    res.json(db.getDeviceTopDomains(ips, { hours, limit }));
  });

  app.post('/api/lan/devices/:id/pihole-groups', auth.requireAdmin, (req, res) => {
    try {
      const dev = db.getLanDeviceById(req.params.id);
      if (!dev) return res.status(404).json({ error: 'Device not found' });
      const groupIds = Array.isArray(req.body?.groupIds) ? req.body.groupIds.map(Number) : [0];
      const identifier = dev.mac || dev.ip;
      let existing = db.getClientByIdentifier(identifier) || db.getClientByIdentifier(dev.ip);
      if (existing) {
        existing = db.updateClient(existing.id, { groups: groupIds });
      } else {
        existing = db.createClient({
          ip: identifier,
          comment: dev.custom_hostname || dev.hostname || dev.ip,
          groups: groupIds
        });
      }
      dnsEngine.invalidateCache();
      res.json({ client: existing, pihole_groups: existing.groups });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/lan/devices/mark-all-expected', auth.requireAdmin, (req, res) => {
    const expected = req.body?.expected !== false;
    const updated = db.markAllDevicesExpected(expected);
    res.json({ updated, expected });
  });

  app.get('/api/lan/networks', (req, res) => {
    const settings = db.getSettings();
    res.json({
      detected: lanScanner.detectLocalNetworks(),
      configured: settings.lan?.networks || []
    });
  });

  app.post('/api/lan/scan', auth.requireAdmin, async (req, res) => {
    const { networks, serviceDetection, sync } = req.body || {};
    passiveDiscovery.discoverSsdpFriendlyNames().catch(() => {});
    const promise = lanScanner.startScan({ networks, serviceDetection });
    if (sync) {
      const out = await promise;
      return res.json(out);
    }
    promise.catch(() => {});
    res.json({ started: true, progress: lanScanner.getScanProgress() });
  });

  app.get('/api/lan/scan/progress', (req, res) => {
    res.json(lanScanner.getScanProgress());
  });

  app.post('/api/lan/scan/cancel', auth.requireAdmin, (req, res) => {
    res.json({ cancelled: lanScanner.cancelScan() });
  });

  app.get('/api/lan/groups', (req, res) => {
    res.json({ groups: db.listLanGroups() });
  });

  app.post('/api/lan/groups', auth.requireAdmin, (req, res) => {
    try {
      res.status(201).json(db.upsertLanGroup(req.body || {}));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/lan/groups/:name', auth.requireAdmin, (req, res) => {
    const ok = db.deleteLanGroup(req.params.name);
    if (!ok) return res.status(404).json({ error: 'LAN group not found' });
    res.json({ ok: true });
  });

  app.get('/api/lan/locations', (req, res) => {
    res.json({ locations: db.listLanLocations() });
  });

  app.post('/api/lan/locations', auth.requireAdmin, (req, res) => {
    try {
      res.status(201).json(db.upsertLanLocation(req.body || {}));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/lan/locations/:name', auth.requireAdmin, (req, res) => {
    const ok = db.deleteLanLocation(req.params.name);
    if (!ok) return res.status(404).json({ error: 'LAN location not found' });
    res.json({ ok: true });
  });

  app.get('/api/lan/snapshots', (req, res) => {
    res.json({ snapshots: db.listSnapshots() });
  });

  app.post('/api/lan/snapshots', auth.requireAdmin, (req, res) => {
    const snap = lanSnapshots.createSnapshot(req.body?.name);
    res.status(201).json(snap);
  });

  app.get('/api/lan/snapshots/:id', (req, res) => {
    const snap = db.getSnapshot(req.params.id);
    if (!snap) return res.status(404).json({ error: 'Snapshot not found' });
    res.json(snap);
  });

  app.delete('/api/lan/snapshots/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteSnapshot(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Snapshot not found' });
    res.json({ ok: true });
  });

  app.get('/api/lan/snapshots/:id/compare', (req, res) => {
    const base = db.getSnapshot(req.params.id);
    if (!base) return res.status(404).json({ error: 'Base snapshot not found' });

    let targetDevices;
    let targetLabel = 'Current Network State';
    if (req.query.against) {
      const other = db.getSnapshot(req.query.against);
      if (!other) return res.status(404).json({ error: 'Target snapshot not found' });
      targetDevices = other.devices;
      targetLabel = other.name;
    } else {
      targetDevices = db.listLanDevicesRaw();
    }

    const diff = lanSnapshots.compareSnapshots(base.devices, targetDevices);
    res.json({
      base: { id: base.id, name: base.name, created_at: base.created_at },
      target: { name: targetLabel },
      diff
    });
  });

  app.get('/api/lan/report', (req, res) => {
    const devices = lanScanner.listEnrichedDevices();
    const summary = db.getStatsSummary({ hours: 24 });
    const html = lanSnapshots.generateHtmlReport(devices, summary);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="lquid8-network-report.html"');
    res.send(html);
  });

  app.get('/api/lan/tailscale', async (req, res) => {
    res.json(await lanScanner.getTailscaleStatus());
  });

  app.post('/api/lan/tailscale/sync', auth.requireAdmin, async (req, res) => {
    res.json(await lanScanner.syncTailscalePeers());
  });

  // Webhooks
  app.get('/api/webhooks', (req, res) => {
    res.json({
      webhooks: db.listWebhooks().map(webhooks.sanitizeWebhookForApi),
      availableEvents: webhooks.ALL_EVENTS
    });
  });

  app.post('/api/webhooks', auth.requireAdmin, (req, res) => {
    try {
      const { name, url, events, enabled } = req.body || {};
      const parsedUrl = new URL(String(url || '').trim());
      if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
        throw new Error('Webhook URL must use http:// or https://');
      }
      const normEvents = webhooks.normalizeEvents(events || webhooks.ALL_EVENTS);
      const created = db.createWebhook({ name, url: parsedUrl.toString(), events: normEvents, enabled: enabled !== false });
      res.status(201).json(webhooks.sanitizeWebhookForApi(created));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.put('/api/webhooks/:id', auth.requireAdmin, (req, res) => {
    try {
      const patch = { ...(req.body || {}) };
      if (patch.events) patch.events = webhooks.normalizeEvents(patch.events);
      if (patch.url) {
        const parsed = new URL(String(patch.url).trim());
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          throw new Error('Webhook URL must use http:// or https://');
        }
        patch.url = parsed.toString();
      }
      const updated = db.updateWebhook(req.params.id, patch);
      if (!updated) return res.status(404).json({ error: 'Webhook not found' });
      res.json(webhooks.sanitizeWebhookForApi(updated));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/webhooks/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteWebhook(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Webhook not found' });
    res.json({ ok: true });
  });

  app.post('/api/webhooks/:id/test', auth.requireAdmin, async (req, res) => {
    const hook = db.getWebhookById(req.params.id);
    if (!hook) return res.status(404).json({ error: 'Webhook not found' });
    const result = await webhooks.testWebhook(hook);
    res.json({ result });
  });

  // Settings, Tools, Teleporter, Auth Management
  app.get('/api/dns/providers', (req, res) => {
    res.json({ providers: dnsCatalog.UPSTREAM_PROVIDERS });
  });

  app.get('/api/settings', (req, res) => {
    res.json({ settings: db.getSettings() });
  });

  app.patch('/api/settings', auth.requireAdmin, async (req, res) => {
    try {
      const body = req.body || {};
      const next = db.patchSettings(body);
      dnsEngine.invalidateCache();
      if (body.dhcp) {
        await dhcpManager.syncDhcpService();
      }
      if (body.dns && (body.dns.unboundEnabled !== undefined || body.dns.unboundPort !== undefined)) {
        await unboundManager.syncUnboundService();
      }
      if (body.lan && (body.lan.passiveMdns !== undefined || body.lan.arpWatchSeconds !== undefined)) {
        passiveDiscovery.startPassiveDiscovery();
      }
      res.json({ settings: next, unbound: unboundManager.getUnboundStatus() });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get('/api/diagnostics', (req, res) => {
    const includeResolved = req.query.all === 'true';
    res.json({ diagnostics: db.listDiagnostics(includeResolved) });
  });

  app.delete('/api/diagnostics/:id', auth.requireAdmin, (req, res) => {
    const ok = req.query.hard === 'true'
      ? db.deleteDiagnostic(req.params.id)
      : db.resolveDiagnostic(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Diagnostic item not found' });
    res.json({ ok: true });
  });

  app.get('/api/interfaces', (req, res) => {
    const ifs = os.networkInterfaces();
    const list = [];
    for (const [name, addrs] of Object.entries(ifs)) {
      list.push({
        name,
        addresses: (addrs || []).map((a) => ({
          address: a.address,
          netmask: a.netmask,
          family: a.family,
          mac: a.mac,
          internal: a.internal,
          cidr: a.cidr
        }))
      });
    }
    res.json({ interfaces: list });
  });

  app.post('/api/system/flush-cache', auth.requireAdmin, (req, res) => {
    dnsEngine.invalidateCache();
    res.json({ ok: true, cache: dnsEngine.getCacheStats() });
  });

  app.post('/api/system/restart-dns', auth.requireAdmin, async (req, res) => {
    const status = await dnsEngine.start({ port: dnsEngine.getStatus().port || Number(process.env.DNS_PORT || 53) });
    res.json({ ok: true, dns: status });
  });

  app.post('/api/system/flush-network', auth.requireAdmin, (req, res) => {
    const mode = req.body?.mode || 'queries';
    if (mode === 'queries') {
      db.clearQueries();
    } else if (mode === 'devices') {
      db.getDb().exec('DELETE FROM lan_devices;');
    }
    res.json({ ok: true, mode });
  });

  app.get('/api/teleporter/export', (req, res) => {
    const archive = teleporter.exportTeleporter();
    const fname = `lquid8-teleporter-${new Date().toISOString().slice(0, 10)}.json`;
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="${fname}"`);
    res.send(JSON.stringify(archive, null, 2));
  });

  app.post('/api/teleporter/import', auth.requireAdmin, (req, res) => {
    try {
      const { archive, sections, clearExisting } = req.body || {};
      const payload = archive || req.body;
      const summary = teleporter.importTeleporter(payload, { sections, clearExisting });
      dnsEngine.invalidateCache();
      res.json({ ok: true, summary });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get('/api/tokens', (req, res) => {
    res.json({ tokens: auth.listApiTokens() });
  });

  app.post('/api/tokens', auth.requireAdmin, (req, res) => {
    const created = auth.createApiToken(req.body?.name);
    res.status(201).json(created);
  });

  app.delete('/api/tokens/:id', auth.requireAdmin, (req, res) => {
    const ok = auth.deleteApiToken(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Token not found' });
    res.json({ ok: true });
  });

  app.post('/api/auth/password', (req, res) => {
    try {
      if (!req.user?.id || req.user.tokenId) {
        return res.status(400).json({ error: 'Password change requires a user session' });
      }
      auth.changeUserPassword(req.user.id, req.body?.currentPassword, req.body?.newPassword);
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get('/api/users', auth.requireAdmin, (req, res) => {
    res.json({ users: auth.listUsers() });
  });

  app.post('/api/users', auth.requireAdmin, (req, res) => {
    try {
      const created = auth.createUser(req.body || {});
      res.status(201).json(created);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.patch('/api/users/:id/role', auth.requireAdmin, (req, res) => {
    try {
      const updated = auth.updateUserRole(req.params.id, req.body?.role, req.user?.id);
      if (!updated) return res.status(404).json({ error: 'User not found' });
      audit(req, 'USER_ROLE_CHANGE', updated.username, updated.role);
      res.json({ user: updated });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get('/api/remote-access', (req, res) => {
    res.json(auth.listRemoteClients());
  });

  app.delete('/api/remote-access/:key', auth.requireAdmin, (req, res) => {
    auth.revokeRemoteClient(req.params.key);
    audit(req, 'REMOTE_DISCONNECT', req.params.key);
    res.json({ ok: true });
  });

  /* ==================== Real-Time Notifications & Per-User Prefs ==================== */
  app.get('/api/notifications', (req, res) => {
    const uid = req.user?.id ?? '0';
    const limit = Number(req.query.limit) || 60;
    const { prefs, last_read_id } = db.getUserNotificationPrefs(uid);
    const allowedTypes = notificationHub.getAllowedEventTypesForUser(uid);
    const items = db.listNotifications({ limit, allowedTypes }).filter((n) => (
      !n.meta?.targetUserId || String(n.meta.targetUserId) === String(uid)
    ));
    const unreadCount = items.filter((n) => n.id > last_read_id).length;
    res.json({
      notifications: items,
      unreadCount,
      lastReadId: last_read_id,
      prefs,
      catalog: db.NOTIF_CATALOG
    });
  });

  app.get('/api/notifications/prefs', (req, res) => {
    const uid = req.user?.id ?? '0';
    const { prefs, last_read_id } = db.getUserNotificationPrefs(uid);
    res.json({ prefs, lastReadId: last_read_id, catalog: db.NOTIF_CATALOG });
  });

  app.put('/api/notifications/prefs', (req, res) => {
    const uid = req.user?.id ?? '0';
    const saved = db.saveUserNotificationPrefs(uid, req.body || {});
    res.json({ prefs: saved.prefs, lastReadId: saved.last_read_id, catalog: db.NOTIF_CATALOG });
  });

  app.post('/api/notifications/read', (req, res) => {
    const uid = req.user?.id ?? '0';
    const lastReadId = db.markNotificationsRead(uid, req.body?.lastReadId);
    res.json({ ok: true, lastReadId });
  });

  app.post('/api/notifications/test', (req, res) => {
    const uid = req.user?.id ?? '0';
    const notif = notificationHub.emitNotification({
      event_type: 'test',
      severity: 'info',
      title: 'Test Live Notification',
      message: `Hello ${req.user?.username || 'user'}! Real-time Web & Android alerts are active.`,
      meta: { test: true },
      targetUserId: uid
    });
    res.json({ ok: true, notification: notif });
  });

  app.get('/api/notifications/stream', (req, res) => {
    const uid = req.user?.id ?? '0';
    const ua = String(req.headers?.['user-agent'] || '').toLowerCase();
    const channel = String(req.query.channel || (ua.includes('okhttp') || ua.includes('android') ? 'android' : 'web')).toLowerCase();

    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive'
    });
    res.write(': connected\n\n');

    const onNotif = (notif) => {
      if (!notificationHub.isAllowedForUser(uid, notif, channel)) return;
      try {
        res.write(`event: notification\ndata: ${JSON.stringify(notif)}\n\n`);
      } catch { /* ignore */ }
    };

    notificationHub.onNotification(onNotif);
    const keepAlive = setInterval(() => {
      try { res.write(': ping\n\n'); } catch { /* ignore */ }
    }, 15000);

    req.on('close', () => {
      clearInterval(keepAlive);
      notificationHub.offNotification(onNotif);
    });
  });

  app.delete('/api/users/:id', auth.requireAdmin, (req, res) => {
    try {
      const ok = auth.deleteUser(req.params.id, req.user?.id);
      if (!ok) return res.status(404).json({ error: 'User not found' });
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // ==================== 1-Click Services, Schedules & SafeSearch ====================

  app.get('/api/services', (req, res) => {
    res.json({
      catalog: servicesCatalog.SERVICE_CATALOG,
      blocks: db.listServiceBlocks(req.query.group_id),
      groups: db.listGroups()
    });
  });

  app.post('/api/services/toggle', auth.requireAdmin, (req, res) => {
    try {
      const { service_id, group_id = 0, enabled = true } = req.body || {};
      const result = db.setServiceBlock({ service_id, group_id, enabled });
      dnsEngine.invalidateCache();
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get('/api/schedules', (req, res) => {
    const now = new Date();
    res.json({
      schedules: db.listSchedules().map((s) => ({ ...s, active_now: dnsEngine.isScheduleActiveNow(s, now) })),
      groups: db.listGroups(),
      services: servicesCatalog.SERVICE_CATALOG
    });
  });

  app.post('/api/schedules', auth.requireAdmin, (req, res) => {
    try {
      const created = db.createSchedule(req.body || {});
      dnsEngine.invalidateCache();
      res.status(201).json({ ...created, active_now: dnsEngine.isScheduleActiveNow(created) });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.put('/api/schedules/:id', auth.requireAdmin, (req, res) => {
    try {
      const updated = db.updateSchedule(req.params.id, req.body || {});
      if (!updated) return res.status(404).json({ error: 'Schedule not found' });
      dnsEngine.invalidateCache();
      res.json({ ...updated, active_now: dnsEngine.isScheduleActiveNow(updated) });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/schedules/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteSchedule(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Schedule not found' });
    dnsEngine.invalidateCache();
    res.json({ ok: true });
  });

  app.get('/api/safesearch', (req, res) => {
    res.json({
      rules: db.listSafeSearchRules(),
      groups: db.listGroups()
    });
  });

  app.post('/api/safesearch', auth.requireAdmin, (req, res) => {
    try {
      const saved = db.upsertSafeSearchRule(req.body || {});
      dnsEngine.invalidateCache();
      res.json(saved);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // ==================== Wake-on-LAN, Uptime Monitor, Topology & DNS Security ====================

  app.post('/api/lan/devices/:id/wake', auth.requireAdmin, async (req, res) => {
    try {
      const dev = db.getLanDeviceById(req.params.id);
      if (!dev) return res.status(404).json({ error: 'Device not found' });
      if (!dev.mac) return res.status(400).json({ error: 'Device has no known MAC address for Wake-on-LAN' });
      const out = await networkTools.sendWakeOnLan(dev.mac);
      res.json(out);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get('/api/uptime', (req, res) => {
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 168);
    uptimeMonitor.seedDefaultTargets();
    const targets = db.listUptimeTargets().map((t) => ({
      ...t,
      history: db.getUptimeHistory(t.id, hours)
    }));
    res.json({ targets });
  });

  app.get('/api/uptime/stream', (req, res) => {
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 168);
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive'
    });
    res.write(': connected\n\n');

    const sendSnapshot = () => {
      try {
        const targets = db.listUptimeTargets().map((t) => ({
          ...t,
          history: db.getUptimeHistory(t.id, hours)
        }));
        res.write(`event: uptime\ndata: ${JSON.stringify({ targets, ts: Date.now() })}\n\n`);
      } catch { /* ignore */ }
    };

    sendSnapshot();
    const onUpdate = () => sendSnapshot();
    uptimeMonitor.addLiveWatcher(onUpdate);
    const keepAlive = setInterval(() => {
      try { res.write(': ping\n\n'); } catch { /* ignore */ }
    }, 15000);

    req.on('close', () => {
      clearInterval(keepAlive);
      uptimeMonitor.removeLiveWatcher(onUpdate);
    });
  });

  app.post('/api/uptime/targets', auth.requireAdmin, async (req, res) => {
    try {
      const created = db.createUptimeTarget(req.body || {});
      const sample = await uptimeMonitor.probeTarget(created);
      db.recordUptimeSample(created.id, sample);
      res.status(201).json({ ...db.getUptimeTargetById(created.id), history: db.getUptimeHistory(created.id, 24) });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/uptime/targets/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteUptimeTarget(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Target not found' });
    res.json({ ok: true });
  });

  app.post('/api/uptime/probe', auth.requireAdmin, async (req, res) => {
    const results = await uptimeMonitor.probeAllTargets();
    res.json({ results });
  });

  /* ==================== Unified Monitoring: Docker, DNS Benchmark, WAN Incidents ==================== */
  app.get('/api/monitor/docker', async (req, res) => {
    const out = await dockerMonitor.listContainers({ withStats: req.query.stats !== 'false' });
    res.json(out);
  });

  app.get('/api/monitor/dns-benchmark', async (req, res) => {
    const latest = dnsBenchmark.getLatestBenchmark() || await dnsBenchmark.runBenchmark();
    res.json(latest);
  });

  app.post('/api/monitor/dns-benchmark/run', auth.requireAdmin, async (req, res) => {
    const out = await dnsBenchmark.runBenchmark();
    res.json(out);
  });

  app.get('/api/monitor/wan-incidents', (req, res) => {
    res.json({
      incidents: db.listWanIncidents(Number(req.query.limit) || 100),
      openOutage: db.getOpenWanOutage(),
      publicIp: wanMonitor.getLastKnownPublicIp()
    });
  });

  app.post('/api/monitor/wan-incidents/check', auth.requireAdmin, async (req, res) => {
    const ipRes = await wanMonitor.checkPublicIpChange();
    const results = await uptimeMonitor.probeAllTargets();
    res.json({
      ipRes,
      results,
      incidents: db.listWanIncidents(100),
      openOutage: db.getOpenWanOutage(),
      publicIp: wanMonitor.getLastKnownPublicIp()
    });
  });

  app.delete('/api/monitor/wan-incidents', auth.requireAdmin, (req, res) => {
    db.clearWanIncidents();
    res.json({ ok: true });
  });

  app.get('/api/monitor/host', async (req, res) => {
    let data = hostMonitor.getLatestHostTelemetry();
    if (!data.current) {
      await hostMonitor.collectSample();
      data = hostMonitor.getLatestHostTelemetry();
    }
    res.json(data);
  });

  app.get('/api/monitor/host/stream', (req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive'
    });
    res.write(': connected\n\n');

    const initial = hostMonitor.getLatestHostTelemetry();
    if (initial.current) {
      res.write(`event: host\ndata: ${JSON.stringify(initial)}\n\n`);
    }

    const onSample = (payload) => {
      try {
        res.write(`event: host\ndata: ${JSON.stringify(payload)}\n\n`);
      } catch { /* ignore */ }
    };
    hostMonitor.onHostSample(onSample);
    const keepAlive = setInterval(() => {
      try { res.write(': ping\n\n'); } catch { /* ignore */ }
    }, 15000);

    req.on('close', () => {
      clearInterval(keepAlive);
      hostMonitor.offHostSample(onSample);
    });
  });

  app.get('/api/topology', async (req, res) => {
    const devices = lanScanner.listEnrichedDevices();
    const gatewayIp = networkTools.detectDefaultGateway();
    const detectedNets = lanScanner.detectLocalNetworks();
    const hostIp = detectedNets[0]?.ip || '127.0.0.1';
    const wanTarget = db.listUptimeTargets().find((t) => t.kind === 'wan') || null;
    const tailscale = await lanScanner.getTailscaleStatus();
    res.json({
      gatewayIp,
      hostIp,
      hostName: os.hostname(),
      wanTarget,
      devices,
      lanGroups: db.listLanGroups(),
      tailscale,
      passive: passiveDiscovery.getPassiveStatus()
    });
  });

  app.get('/api/security/bypass', (req, res) => {
    const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 720);
    const settings = db.getSettings();
    res.json({
      events: db.listBypassEvents(hours, 150),
      blockDohBypass: Boolean(settings.dns?.blockDohBypass),
      unbound: unboundManager.getUnboundStatus(),
      passive: passiveDiscovery.getPassiveStatus(),
      monitoredDomainCount: servicesCatalog.DOH_BYPASS_DOMAINS.size
    });
  });

  app.delete('/api/security/bypass', auth.requireAdmin, (req, res) => {
    db.clearBypassEvents();
    res.json({ ok: true });
  });

  // ==================== Speedtest.net & History ====================

  app.get('/api/speedtest', (req, res) => {
    const history = db.listSpeedtests(100);
    const okRows = history.filter((r) => r.status === 'ok');
    const latest = okRows[0] || null;
    const avgDownload = okRows.length ? Number((okRows.reduce((a, b) => a + Number(b.download_mbps || 0), 0) / okRows.length).toFixed(2)) : 0;
    const avgUpload = okRows.length ? Number((okRows.reduce((a, b) => a + Number(b.upload_mbps || 0), 0) / okRows.length).toFixed(2)) : 0;
    const avgPing = okRows.length ? Number((okRows.reduce((a, b) => a + Number(b.ping_ms || 0), 0) / okRows.length).toFixed(2)) : 0;

    res.json({
      status: speedtestRunner.getSpeedtestStatus(),
      settings: db.getSettings().speedtest || { enabled: false, intervalHours: 6, serverId: '', lastRun: null },
      latest,
      averages: { download_mbps: avgDownload, upload_mbps: avgUpload, ping_ms: avgPing, count: okRows.length },
      history
    });
  });

  app.get('/api/speedtest/servers', async (req, res) => {
    try {
      const refresh = req.query.refresh === 'true';
      const search = String(req.query.search || '').trim();
      const servers = await speedtestRunner.listSpeedtestServers({ refresh, search });
      res.json({ servers, geo: speedtestRunner.getLastSpeedtestGeo() });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  app.post('/api/speedtest/run', auth.requireAdmin, async (req, res) => {
    const sync = Boolean(req.body?.sync);
    const serverId = req.body?.serverId !== undefined ? req.body.serverId : null;
    const promise = speedtestRunner.runSpeedtest({ trigger: 'manual', serverId });
    if (sync) {
      const result = await promise;
      return res.json({ completed: true, result });
    }
    promise.catch(() => {});
    res.json({ started: true, status: speedtestRunner.getSpeedtestStatus() });
  });

  app.delete('/api/speedtest/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteSpeedtest(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Speedtest record not found' });
    res.json({ ok: true });
  });

  app.delete('/api/speedtest', auth.requireAdmin, (req, res) => {
    db.clearSpeedtests();
    audit(req, 'SPEEDTEST_CLEAR');
    res.json({ ok: true });
  });

  // ==================== 2FA (TOTP) & Audit Log ====================

  app.get('/api/auth/totp/status', (req, res) => {
    if (!req.user?.id || req.user.tokenId) {
      return res.json({ totp_enabled: false, supported: false });
    }
    const st = auth.getUserTotpStatus(req.user.id);
    res.json({ totp_enabled: Boolean(st?.totp_enabled), supported: true });
  });

  app.post('/api/auth/totp/setup', (req, res) => {
    if (!req.user?.id || req.user.tokenId) {
      return res.status(400).json({ error: '2FA setup requires a user session' });
    }
    const secret = auth.generateTotpSecret();
    const otpauthUri = auth.buildOtpAuthUri(req.user.username, secret);
    res.json({ secret, otpauthUri });
  });

  app.post('/api/auth/totp/enable', (req, res) => {
    try {
      if (!req.user?.id || req.user.tokenId) {
        return res.status(400).json({ error: '2FA requires a user session' });
      }
      auth.enableUserTotp(req.user.id, req.body?.secret, req.body?.code);
      audit(req, 'TOTP_ENABLED', req.user.username);
      res.json({ ok: true, totp_enabled: true });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/auth/totp/disable', (req, res) => {
    if (!req.user?.id || req.user.tokenId) {
      return res.status(400).json({ error: '2FA requires a user session' });
    }
    auth.disableUserTotp(req.user.id);
    audit(req, 'TOTP_DISABLED', req.user.username);
    res.json({ ok: true, totp_enabled: false });
  });

  app.get('/api/audit', (req, res) => {
    res.json({ events: db.listAuditLog(req.query.limit || 200) });
  });

  // ==================== Network Diagnostics Toolkit ====================

  app.post('/api/toolkit/dig', async (req, res) => {
    try {
      res.json(await toolkitService.runDig(req.body || {}));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/toolkit/traceroute', async (req, res) => {
    try {
      res.json(await toolkitService.runTraceroute(req.body?.host));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/toolkit/ports', async (req, res) => {
    try {
      res.json(await toolkitService.runPortCheck(req.body || {}));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/toolkit/whois', async (req, res) => {
    try {
      res.json(await toolkitService.runWhois(req.body?.query));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/toolkit/subnet', (req, res) => {
    try {
      res.json(toolkitService.calcSubnet(req.body?.cidr));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // ==================== HTTP / SSL Certificate Monitor ====================

  app.get('/api/monitors/http', (req, res) => {
    res.json({ monitors: db.listHttpMonitors() });
  });

  app.post('/api/monitors/http', auth.requireAdmin, async (req, res) => {
    try {
      const created = db.createHttpMonitor(req.body || {});
      const checked = await sslMonitor.checkHttpSslTarget(created);
      const updated = db.updateHttpMonitorResult(created.id, checked);
      audit(req, 'HTTP_MONITOR_ADD', created.url);
      res.status(201).json(updated);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/monitors/http/probe', auth.requireAdmin, async (req, res) => {
    const results = await sslMonitor.probeAllMonitors();
    res.json({ results });
  });

  app.delete('/api/monitors/http/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteHttpMonitor(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Monitor not found' });
    audit(req, 'HTTP_MONITOR_DEL', req.params.id);
    res.json({ ok: true });
  });

  // ==================== SNMP Poller & Dynamic DNS (DDNS) ====================

  app.get('/api/snmp', (req, res) => {
    res.json({ targets: db.listSnmpTargets() });
  });

  app.post('/api/snmp', auth.requireAdmin, async (req, res) => {
    try {
      const created = db.createSnmpTarget(req.body || {});
      const polled = await snmpPoller.pollSnmpTarget(created);
      audit(req, 'SNMP_ADD', created.host);
      res.status(201).json(polled);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/snmp/poll', auth.requireAdmin, async (req, res) => {
    const results = await snmpPoller.pollAllSnmp();
    res.json({ results });
  });

  app.delete('/api/snmp/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteSnmpTarget(req.params.id);
    if (!ok) return res.status(404).json({ error: 'SNMP target not found' });
    res.json({ ok: true });
  });

  app.get('/api/ddns', (req, res) => {
    const configs = db.listDdnsConfigs().map((c) => ({
      ...c,
      token_or_key: c.token_or_key ? '••••••••' : ''
    }));
    res.json({ configs });
  });

  app.post('/api/ddns', auth.requireAdmin, (req, res) => {
    try {
      const created = db.createDdnsConfig(req.body || {});
      audit(req, 'DDNS_ADD', `${created.provider}:${created.hostname}`);
      res.status(201).json({ ...created, token_or_key: created.token_or_key ? '••••••••' : '' });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/ddns/run', auth.requireAdmin, async (req, res) => {
    try {
      const out = await ddnsUpdater.runAllDdnsUpdates({ force: true });
      audit(req, 'DDNS_RUN', out.publicIp || '');
      res.json(out);
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  app.delete('/api/ddns/:id', auth.requireAdmin, (req, res) => {
    const ok = db.deleteDdnsConfig(req.params.id);
    if (!ok) return res.status(404).json({ error: 'DDNS entry not found' });
    res.json({ ok: true });
  });

  // ==================== Newly Observed / Threat Domains ====================

  app.get('/api/security/observed', (req, res) => {
    const suspiciousOnly = req.query.suspicious === 'true';
    res.json({
      domains: db.listObservedDomains({ suspiciousOnly, limit: req.query.limit || 150 })
    });
  });

  app.delete('/api/security/observed', auth.requireAdmin, (req, res) => {
    db.clearObservedDomains();
    res.json({ ok: true });
  });

  // ==================== CSV & JSON Data Exports ====================

  function toCsv(rows, columns) {
    const escCsv = (val) => {
      const s = String(val ?? '');
      return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    return [
      columns.map(escCsv).join(','),
      ...rows.map((r) => columns.map((c) => escCsv(r[c])).join(','))
    ].join('\n');
  }

  app.get('/api/export/queries', (req, res) => {
    const fmt = req.query.format === 'json' ? 'json' : 'csv';
    const data = db.getQueries({
      search: req.query.search || '',
      client: req.query.client || '',
      status: req.query.status || '',
      type: req.query.type || '',
      limit: 1000,
      offset: 0
    });
    if (fmt === 'json') {
      res.setHeader('Content-Disposition', 'attachment; filename="lquid8-queries.json"');
      return res.json(data.queries);
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="lquid8-queries.csv"');
    res.send(toCsv(data.queries, ['timestamp', 'type', 'domain', 'client_ip', 'client_name', 'status', 'reply_type', 'reply_time_ms', 'upstream', 'rule_source']));
  });

  app.get('/api/export/devices', (req, res) => {
    const fmt = req.query.format === 'json' ? 'json' : 'csv';
    const devs = lanScanner.listEnrichedDevices();
    if (fmt === 'json') {
      res.setHeader('Content-Disposition', 'attachment; filename="lquid8-devices.json"');
      return res.json(devs);
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="lquid8-devices.csv"');
    res.send(toCsv(devs, ['ip', 'ipv6', 'mac', 'display_name', 'vendor', 'type', 'group', 'location', 'online', 'expected', 'total_queries_24h', 'blocked_queries_24h', 'last_query_domain']));
  });

  app.get('/api/export/speedtest', (req, res) => {
    const fmt = req.query.format === 'json' ? 'json' : 'csv';
    const rows = db.listSpeedtests(500);
    if (fmt === 'json') {
      res.setHeader('Content-Disposition', 'attachment; filename="lquid8-speedtest.json"');
      return res.json(rows);
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="lquid8-speedtest.csv"');
    res.send(toCsv(rows, ['timestamp', 'download_mbps', 'upload_mbps', 'ping_ms', 'isp', 'external_ip', 'server_name', 'server_location', 'trigger', 'status']));
  });

  // Fallback SPA route
  app.get(/^\/(?!api\/).*/, (req, res) => {
    res.sendFile(path.join(publicDir, 'index.html'));
  });

  return app;
}

function startMaintenanceTimer() {
  stopMaintenanceTimer();
  const runCheck = async () => {
    try {
      const settings = db.getSettings();
      db.pruneOldQueries(settings.dns?.maxDbDays ?? 30);

      if (settings.gravityAutoUpdate?.enabled && settings.ui?.setupCompleted) {
        const intervalMs = Math.max(1, Number(settings.gravityAutoUpdate.intervalHours || 24)) * 3600 * 1000;
        const lastRun = Number(settings.gravityAutoUpdate.lastRun || 0);
        if (Date.now() - lastRun >= intervalMs) {
          await gravityEngine.updateGravity().catch(() => {});
        }
      }

      if (settings.speedtest?.enabled && settings.ui?.setupCompleted) {
        const stIntervalMs = Math.max(1, Number(settings.speedtest.intervalHours || 6)) * 3600 * 1000;
        const stLastRun = Number(settings.speedtest.lastRun || 0);
        if (Date.now() - stLastRun >= stIntervalMs) {
          await speedtestRunner.runSpeedtest({ trigger: 'scheduled' }).catch(() => {});
        }
      }
    } catch { /* ignore */ }
  };

  // Run an overdue check shortly after startup, then every 15 minutes
  const bootTimer = setTimeout(runCheck, 30 * 1000);
  if (bootTimer.unref) bootTimer.unref();

  maintenanceTimer = setInterval(runCheck, 15 * 60 * 1000);
  if (maintenanceTimer.unref) maintenanceTimer.unref();
}

function stopMaintenanceTimer() {
  if (maintenanceTimer) {
    clearInterval(maintenanceTimer);
    maintenanceTimer = null;
  }
}

async function startServer(opts = {}) {
  await stopServer();
  db.initDb(opts.dbOpts || {});
  gravityEngine.setCacheInvalidator(dnsEngine.invalidateCache);
  dnsEngine.setOnClientSeen(lanScanner.recordDnsSighting);

  const dnsPort = opts.dnsPort !== undefined ? Number(opts.dnsPort) : Number(process.env.DNS_PORT || 53);
  const httpPort = opts.httpPort !== undefined ? Number(opts.httpPort) : Number(process.env.PORT || 8080);

  if (!opts.skipDnsStart) {
    await dnsEngine.start({ port: dnsPort, bind: process.env.DNS_BIND || '0.0.0.0' });
  }
  if (!opts.skipDhcpStart) {
    await dhcpManager.syncDhcpService();
    await unboundManager.syncUnboundService();
  }
  if (!opts.skipBackgroundTimers) {
    lanScanner.startBackgroundTimers();
    uptimeMonitor.startUptimeMonitor();
    passiveDiscovery.startPassiveDiscovery();
    sslMonitor.startSslMonitor();
    snmpPoller.startSnmpPoller();
    ddnsUpdater.startDdnsScheduler();
    dockerMonitor.startDockerMonitor();
    dnsBenchmark.startDnsBenchmark();
    wanMonitor.startWanMonitor();
    hostMonitor.startHostMonitor();
    startMaintenanceTimer();
  }

  const app = createApp();
  await new Promise((resolve) => {
    httpServer = app.listen(httpPort, process.env.HTTP_BIND || '0.0.0.0', () => {
      resolve();
    });
  });

  const addr = httpServer.address();
  return {
    app,
    httpServer,
    httpPort: typeof addr === 'object' ? addr.port : httpPort,
    dns: dnsEngine.getStatus()
  };
}

async function stopServer() {
  lanScanner.stopBackgroundTimers();
  uptimeMonitor.stopUptimeMonitor();
  passiveDiscovery.stopPassiveDiscovery();
  sslMonitor.stopSslMonitor();
  snmpPoller.stopSnmpPoller();
  ddnsUpdater.stopDdnsScheduler();
  dockerMonitor.stopDockerMonitor();
  dnsBenchmark.stopDnsBenchmark();
  wanMonitor.stopWanMonitor();
  hostMonitor.stopHostMonitor();
  stopMaintenanceTimer();
  await unboundManager.stopUnbound();
  await dhcpManager.stopDhcp();
  await dnsEngine.stop();
  if (httpServer) {
    await new Promise((resolve) => httpServer.close(() => resolve()));
    httpServer = null;
  }
}

if (require.main === module) {
  startServer()
    .then((info) => {
      console.log(`LQUID8 Network Manager listening on http://0.0.0.0:${info.httpPort}`);
      console.log(`DNS engine: ${info.dns.running ? `listening on UDP/TCP :${info.dns.port}` : `inactive (${info.dns.bindError || 'disabled'})`}`);
    })
    .catch((err) => {
      console.error('Fatal startup error:', err);
      process.exit(1);
    });

  const shutdown = async () => {
    await stopServer();
    db.closeDb();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = {
  createApp,
  startServer,
  stopServer
};
