'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const db = require('./db');

const SKIP_DOMAINS = new Set([
  'localhost',
  'localhost.localdomain',
  'local',
  'broadcasthost',
  'ip6-localhost',
  'ip6-loopback',
  'ip6-localnet',
  'ip6-mcastprefix',
  'ip6-allnodes',
  'ip6-allrouters',
  'ip6-allhosts',
  '0.0.0.0'
]);

const LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

const gravityEvents = new EventEmitter();
let currentUpdate = null;
let onInvalidateCache = null;

function setCacheInvalidator(fn) {
  onInvalidateCache = fn;
}

function isValidDomain(raw) {
  if (!raw || typeof raw !== 'string') return false;
  const domain = raw.trim().toLowerCase().replace(/\.+$/, '');
  if (!domain || domain.length > 253) return false;
  if (SKIP_DOMAINS.has(domain)) return false;
  if (IPV4_RE.test(domain) || domain.includes(':')) return false;
  if (!domain.includes('.')) return false; // Pi-hole gravity requires at least one dot
  const labels = domain.split('.');
  for (const label of labels) {
    if (!LABEL_RE.test(label)) return false;
  }
  return true;
}

/**
 * Parses hosts files, plain domain lists, wildcard lists (*.example.com),
 * and Adblock Plus / AdGuard domain rules (||example.com^, @@||example.com^).
 * listType: 0 = gravity blocklist, 1 = antigravity allowlist
 */
function parseBlocklistText(text, listType = 0) {
  const entriesMap = new Map(); // domain -> is_abp (0 or 1)
  let validCount = 0;
  let invalidCount = 0;
  let abpCount = 0;

  const lines = String(text || '').split(/\r?\n/);

  const addEntry = (domain, isAbp) => {
    const clean = domain.trim().toLowerCase().replace(/\.+$/, '');
    if (!isValidDomain(clean)) {
      invalidCount++;
      return;
    }
    const prev = entriesMap.get(clean);
    if (prev === undefined) {
      validCount++;
      if (isAbp) abpCount++;
      entriesMap.set(clean, isAbp ? 1 : 0);
    } else if (isAbp && prev === 0) {
      abpCount++;
      entriesMap.set(clean, 1);
    }
  };

  for (let rawLine of lines) {
    let line = rawLine.trim();
    if (!line) continue;

    // Skip comments and metadata headers
    if (line.startsWith('#') || line.startsWith('!') || line.startsWith('[')) continue;

    // Skip cosmetic / element-hiding / HTML filtering rules
    if (line.includes('##') || line.includes('#@#') || line.includes('#?#') || line.includes('$$')) {
      continue;
    }

    // Handle ABP exception rules (@@||domain^)
    if (line.startsWith('@@')) {
      if (listType !== 1) continue; // Ignore exceptions in blocklists; capture in Antigravity allowlists
      line = line.slice(2).trim();
    }

    // Handle Adblock Plus / AdGuard syntax: ||domain^ or ||domain^$modifier
    if (line.startsWith('||')) {
      let body = line.slice(2);
      const modIdx = body.indexOf('$');
      if (modIdx !== -1) {
        const mods = body.slice(modIdx + 1).toLowerCase();
        // Skip rules with path/regex/csp modifiers that aren't pure domain blocks
        if (mods.includes('removeparam=') || mods.includes('redirect=') || mods.includes('csp=')) {
          continue;
        }
        body = body.slice(0, modIdx);
      }
      // Strip trailing caret/slash if no subpath follows
      if (body.endsWith('^')) body = body.slice(0, -1);
      else if (body.endsWith('/')) body = body.slice(0, -1);

      // If path, port, or wildcard remains, skip (DNS only blocks domains)
      if (!body || body.includes('/') || body.includes('*') || body.includes(':')) {
        continue;
      }
      addEntry(body, 1);
      continue;
    }

    // Strip inline comments for hosts/plain lists
    const hashIdx = line.indexOf('#');
    if (hashIdx !== -1) line = line.slice(0, hashIdx).trim();
    const bangIdx = line.indexOf('!');
    if (bangIdx !== -1) line = line.slice(0, bangIdx).trim();
    if (!line) continue;

    // Wildcard prefix *.example.com
    if (line.startsWith('*.')) {
      addEntry(line.slice(2), 1);
      continue;
    }

    const parts = line.split(/\s+/);
    if (parts.length >= 2 && (parts[0] === '0.0.0.0' || parts[0] === '127.0.0.1' || parts[0] === '::' || parts[0] === '::1' || IPV4_RE.test(parts[0]))) {
      for (let i = 1; i < parts.length; i++) {
        addEntry(parts[i], 0);
      }
    } else if (parts.length === 1) {
      let dom = parts[0];
      if (dom.endsWith('^')) {
        dom = dom.slice(0, -1);
        addEntry(dom, 1);
      } else {
        addEntry(dom, 0);
      }
    } else {
      invalidCount++;
    }
  }

  const entries = [];
  for (const [domain, is_abp] of entriesMap.entries()) {
    entries.push({ domain, is_abp });
  }

  return { entries, validCount, invalidCount, abpCount };
}

function getListCacheFile(listId) {
  const { dataDir } = db.getPaths();
  return path.join(dataDir, 'listsCache', `list_${Number(listId)}.txt`);
}

async function fetchListContent(list, force = false) {
  const cacheFile = getListCacheFile(list.id);
  const headers = {
    'User-Agent': 'LQUID8-Network-Manager/1.0 (Pi-hole Compatible Gravity Sync)'
  };
  if (!force && list.etag && fs.existsSync(cacheFile)) {
    headers['If-None-Match'] = list.etag;
  }

  const resp = await fetch(list.address, {
    headers,
    signal: AbortSignal.timeout(20000)
  });

  if (resp.status === 304 && fs.existsSync(cacheFile)) {
    return {
      text: fs.readFileSync(cacheFile, 'utf8'),
      etag: list.etag || '',
      status: 2, // Unchanged / cached
      fromCache: true
    };
  }

  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status} ${resp.statusText}`);
  }

  const text = await resp.text();
  const nextEtag = resp.headers.get('etag') || '';
  fs.mkdirSync(path.dirname(cacheFile), { recursive: true });
  fs.writeFileSync(cacheFile, text, 'utf8');

  return {
    text,
    etag: nextEtag,
    status: 1, // Downloaded OK
    fromCache: false
  };
}

function getGravityStatus() {
  const settings = db.getSettings();
  const auto = settings.gravityAutoUpdate || { enabled: true, intervalHours: 24, autoSyncOnListChange: true, lastRun: null };
  const intervalMs = Math.max(1, Number(auto.intervalHours || 24)) * 3600 * 1000;
  const lastRun = auto.lastRun ? Number(auto.lastRun) : null;
  const nextRunAt = auto.enabled ? (lastRun ? lastRun + intervalMs : Date.now() + 30000) : null;

  const base = !currentUpdate
    ? { running: false, progress: 0, logs: [] }
    : {
        running: currentUpdate.running,
        progress: currentUpdate.progress,
        startedAt: currentUpdate.startedAt,
        finishedAt: currentUpdate.finishedAt || null,
        summary: currentUpdate.summary || null,
        logs: currentUpdate.logs.slice(-200)
      };

  return {
    ...base,
    autoUpdate: {
      enabled: Boolean(auto.enabled),
      intervalHours: Number(auto.intervalHours || 24),
      autoSyncOnListChange: auto.autoSyncOnListChange !== false,
      lastRun,
      nextRunAt
    }
  };
}

function emitProgress(state, level, message, extra = {}) {
  const line = `[${new Date().toISOString().slice(11, 19)}] ${message}`;
  state.logs.push(line);
  if (state.logs.length > 500) state.logs.shift();
  const evt = { type: level, message: line, progress: state.progress, ...extra };
  gravityEvents.emit('progress', evt);
  if (typeof state.onProgress === 'function') {
    try { state.onProgress(evt); } catch { /* ignore */ }
  }
}

async function updateGravity({ listIds = null, force = false, onProgress = null } = {}) {
  if (currentUpdate && currentUpdate.running) {
    return currentUpdate.promise;
  }

  const state = {
    running: true,
    progress: 0,
    startedAt: Date.now(),
    finishedAt: null,
    logs: [],
    onProgress,
    summary: null,
    promise: null
  };
  currentUpdate = state;

  state.promise = (async () => {
    try {
      const allLists = db.listAdlists().filter((l) => l.enabled);
      const targetIds = Array.isArray(listIds) && listIds.length > 0 ? new Set(listIds.map(Number)) : null;

      emitProgress(state, 'log', `Starting Gravity database rebuild (${allLists.length} enabled list${allLists.length === 1 ? '' : 's'})...`);

      const parsedGravity = [];
      const parsedAntigravity = [];
      const listUpdates = [];
      let totalLists = allLists.length;

      for (let idx = 0; idx < allLists.length; idx++) {
        const list = allLists[idx];
        const shouldFetch = !targetIds || targetIds.has(list.id) || !fs.existsSync(getListCacheFile(list.id));
        let text = '';
        let status = list.status || 1;
        let etag = list.etag || '';
        let lastError = '';

        if (shouldFetch) {
          emitProgress(state, 'log', `Fetching [${list.type === 1 ? 'Allowlist' : 'Blocklist'}] ${list.address}`);
          try {
            const res = await fetchListContent(list, force);
            text = res.text;
            status = res.status;
            etag = res.etag;
            emitProgress(state, 'log', res.fromCache
              ? `  -> Unchanged (304 Not Modified), using cached copy`
              : `  -> Downloaded (${(Buffer.byteLength(text, 'utf8') / 1024).toFixed(1)} KB)`);
          } catch (err) {
            lastError = err.message || 'Fetch failed';
            const cacheFile = getListCacheFile(list.id);
            if (fs.existsSync(cacheFile)) {
              text = fs.readFileSync(cacheFile, 'utf8');
              status = 3; // Fetch error, fell back to cache
              emitProgress(state, 'log', `  -> Fetch failed (${lastError}); using stale cached copy`);
              db.addDiagnostic('WARNING', 'ADLIST', `Failed to fetch ${list.address}: ${lastError} (using cached list)`);
            } else {
              status = 3;
              emitProgress(state, 'log', `  -> ERROR: ${lastError} (no local cache)`);
              db.addDiagnostic('ERROR', 'ADLIST', `Failed to fetch ${list.address}: ${lastError}`);
            }
          }
        } else {
          const cacheFile = getListCacheFile(list.id);
          text = fs.existsSync(cacheFile) ? fs.readFileSync(cacheFile, 'utf8') : '';
          status = 2;
        }

        const parsed = parseBlocklistText(text, list.type);
        if (list.type === 1) {
          parsedAntigravity.push({ listId: list.id, entries: parsed.entries });
        } else {
          parsedGravity.push({ listId: list.id, entries: parsed.entries });
        }

        listUpdates.push({
          id: list.id,
          number: parsed.validCount,
          invalid_domains: parsed.invalidCount,
          abp_entries: parsed.abpCount,
          status,
          etag,
          last_error: lastError
        });

        emitProgress(
          state,
          'log',
          `  -> Parsed ${parsed.validCount.toLocaleString()} domains (${parsed.abpCount.toLocaleString()} ABP, ${parsed.invalidCount.toLocaleString()} skipped)`
        );
        state.progress = totalLists > 0 ? Math.round(((idx + 1) / (totalLists + 1)) * 90) : 50;
      }

      emitProgress(state, 'log', 'Swapping Gravity & Antigravity tables in SQLite transaction...');
      const nowSec = Math.floor(Date.now() / 1000);

      let gravityTotal = 0;
      let antigravityTotal = 0;

      db.runTransaction((conn) => {
        conn.exec('DELETE FROM gravity; DELETE FROM antigravity;');
        const insGrav = conn.prepare(`INSERT INTO gravity (domain, adlist_id, is_abp) VALUES (?, ?, ?)`);
        for (const group of parsedGravity) {
          for (const e of group.entries) {
            insGrav.run(e.domain, group.listId, e.is_abp);
            gravityTotal++;
          }
        }
        const insAnti = conn.prepare(`INSERT INTO antigravity (domain, adlist_id, is_abp) VALUES (?, ?, ?)`);
        for (const group of parsedAntigravity) {
          for (const e of group.entries) {
            insAnti.run(e.domain, group.listId, e.is_abp);
            antigravityTotal++;
          }
        }

        const upd = conn.prepare(`
          UPDATE adlist
          SET number = ?, invalid_domains = ?, abp_entries = ?, status = ?, etag = ?, last_error = ?, date_updated = ?
          WHERE id = ?
        `);
        for (const u of listUpdates) {
          upd.run(u.number, u.invalid_domains, u.abp_entries, u.status, u.etag, u.last_error, nowSec, u.id);
        }
      });

      const uniqueGravRow = db.getDb().prepare(`SELECT COUNT(DISTINCT domain) AS cnt FROM gravity`).get();
      const uniqueAntiRow = db.getDb().prepare(`SELECT COUNT(DISTINCT domain) AS cnt FROM antigravity`).get();

      db.patchSettings({
        gravityAutoUpdate: { lastRun: Date.now() }
      });

      if (typeof onInvalidateCache === 'function') {
        onInvalidateCache();
      }

      state.progress = 100;
      state.running = false;
      state.finishedAt = Date.now();
      state.summary = {
        listsProcessed: allLists.length,
        gravityEntries: gravityTotal,
        uniqueBlockedDomains: Number(uniqueGravRow?.cnt || 0),
        antigravityEntries: antigravityTotal,
        uniqueAllowedDomains: Number(uniqueAntiRow?.cnt || 0),
        durationMs: state.finishedAt - state.startedAt
      };

      emitProgress(
        state,
        'done',
        `Gravity update complete in ${state.summary.durationMs}ms — ${state.summary.uniqueBlockedDomains.toLocaleString()} unique blocked domains, ${state.summary.uniqueAllowedDomains.toLocaleString()} antigravity allowlisted.`,
        { summary: state.summary }
      );

      return state.summary;
    } catch (err) {
      state.running = false;
      state.finishedAt = Date.now();
      emitProgress(state, 'error', `Gravity update failed: ${err.message}`, { error: err.message });
      throw err;
    }
  })();

  return state.promise;
}

/**
 * Given "sub.ads.example.com", returns ["sub.ads.example.com", "ads.example.com", "example.com", "com"]
 */
function domainSuffixes(domain) {
  const clean = String(domain || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!clean) return [];
  const parts = clean.split('.');
  const out = [];
  for (let i = 0; i < parts.length; i++) {
    out.push(parts.slice(i).join('.'));
  }
  return out;
}

/**
 * Searches all rules & lists for a domain (Pi-hole `pihole -q` equivalent).
 */
function queryLists(rawDomain) {
  const domain = String(rawDomain || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!domain) throw new Error('Domain is required');

  const conn = db.getDb();
  const groupsMap = new Map(db.listGroups().map((g) => [g.id, g.name]));
  const mapGroupNames = (ids) => (ids || []).map((id) => ({ id, name: groupsMap.get(id) || `Group ${id}` }));

  const matches = [];
  const rules = db.listDomains();

  for (const r of rules) {
    let hit = false;
    if (r.type === 0 || r.type === 1) {
      hit = r.domain.toLowerCase() === domain;
    } else if (r.type === 2 || r.type === 3) {
      try {
        hit = new RegExp(r.domain, 'i').test(domain);
      } catch {
        hit = false;
      }
    }
    if (hit) {
      const kindLabels = ['Exact Allowlist', 'Exact Denylist', 'Regex Allowlist', 'Regex Denylist'];
      matches.push({
        source: kindLabels[r.type],
        ruleType: r.type,
        id: r.id,
        pattern: r.domain,
        enabled: r.enabled,
        comment: r.comment,
        groups: mapGroupNames(r.groups),
        action: (r.type === 0 || r.type === 2) ? 'ALLOW' : 'BLOCK'
      });
    }
  }

  const suffixes = domainSuffixes(domain);
  const placeholders = suffixes.map(() => '?').join(',');

  // Check Antigravity
  if (suffixes.length > 0) {
    const antiRows = conn.prepare(`
      SELECT DISTINCT ag.domain AS matched_domain, ag.is_abp, a.id AS adlist_id, a.address, a.comment, a.enabled
      FROM antigravity ag
      JOIN adlist a ON a.id = ag.adlist_id
      WHERE (ag.domain = ? OR (ag.is_abp = 1 AND ag.domain IN (${placeholders})))
    `).all(domain, ...suffixes);

    for (const row of antiRows) {
      const ad = db.getAdlistById(row.adlist_id);
      matches.push({
        source: 'Antigravity (Subscribed Allowlist)',
        ruleType: 'antigravity',
        id: row.adlist_id,
        pattern: row.is_abp ? `||${row.matched_domain}^` : row.matched_domain,
        address: row.address,
        enabled: Boolean(row.enabled),
        comment: row.comment || row.address,
        groups: mapGroupNames(ad?.groups || [0]),
        action: 'ALLOW'
      });
    }

    // Check Gravity
    const gravRows = conn.prepare(`
      SELECT DISTINCT g.domain AS matched_domain, g.is_abp, a.id AS adlist_id, a.address, a.comment, a.enabled
      FROM gravity g
      JOIN adlist a ON a.id = g.adlist_id
      WHERE (g.domain = ? OR (g.is_abp = 1 AND g.domain IN (${placeholders})))
    `).all(domain, ...suffixes);

    for (const row of gravRows) {
      const ad = db.getAdlistById(row.adlist_id);
      matches.push({
        source: 'Gravity (Subscribed Blocklist)',
        ruleType: 'gravity',
        id: row.adlist_id,
        pattern: row.is_abp ? `||${row.matched_domain}^` : row.matched_domain,
        address: row.address,
        enabled: Boolean(row.enabled),
        comment: row.comment || row.address,
        groups: mapGroupNames(ad?.groups || [0]),
        action: 'BLOCK'
      });
    }
  }

  return {
    domain,
    matchCount: matches.length,
    matches
  };
}

module.exports = {
  gravityEvents,
  setCacheInvalidator,
  isValidDomain,
  parseBlocklistText,
  updateGravity,
  getGravityStatus,
  queryLists,
  domainSuffixes
};
