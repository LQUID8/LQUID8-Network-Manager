'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const DEFAULT_SETTINGS = {
  dns: {
    upstreams: ['1.1.1.1', '1.0.0.1'],
    blockingMode: 'NULL',
    blockESNI: true,
    cnameDeepInspect: true,
    specialDomains: true,
    domainNeeded: false,
    bogusPriv: true,
    dnssec: false,
    rateLimit: { count: 1000, interval: 60 },
    revServers: [],
    listeningMode: 'all',
    localDomain: 'lan',
    expandHosts: true,
    cacheSize: 10000,
    minTtl: 0,
    privacyLevel: 0,
    maxDbDays: 30,
    unboundEnabled: false,
    unboundPort: 5335,
    blockDohBypass: false
  },
  blocking: {
    enabled: true,
    disabledUntil: null
  },
  gravityAutoUpdate: {
    enabled: true,
    intervalHours: 24,
    autoSyncOnListChange: true,
    lastRun: null
  },
  dhcp: {
    enabled: false,
    start: '192.168.1.100',
    end: '192.168.1.250',
    router: '192.168.1.1',
    leaseTime: '24h',
    domain: 'lan',
    rapidCommit: false
  },
  lan: {
    continuousScan: true,
    intervalSeconds: 300,
    serviceDetection: false,
    networks: [],
    offlineMinutes: 60,
    missingCheckedAt: 0,
    passiveMdns: true,
    arpWatchSeconds: 15
  },
  uptime: {
    enabled: true,
    intervalSeconds: 60,
    retentionDays: 7
  },
  speedtest: {
    enabled: false,
    intervalHours: 6,
    serverId: '',
    lastRun: null
  },
  security: {
    trackNewDomains: true,
    alertOnSuspicious: false
  },
  ddns: {
    checkIntervalMinutes: 15
  },
  ui: {
    theme: 'dark',
    setupCompleted: false
  }
};

let dbInstance = null;
let pathsState = {
  configDir: process.env.CONFIG_DIR || path.join(process.cwd(), 'config'),
  dataDir: process.env.DATA_DIR || path.join(process.cwd(), 'data'),
  dbPath: null
};

function boolInt(v) {
  return v ? 1 : 0;
}

function nullable(v) {
  return v === undefined ? null : v;
}

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function deepMerge(target, source) {
  const out = { ...target };
  for (const [k, v] of Object.entries(source || {})) {
    if (v && typeof v === 'object' && !Array.isArray(v) && out[k] && typeof out[k] === 'object' && !Array.isArray(out[k])) {
      out[k] = deepMerge(out[k], v);
    } else if (v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

function getPaths() {
  return { ...pathsState };
}

function getDb() {
  if (!dbInstance) {
    return initDb();
  }
  return dbInstance;
}

function closeDb() {
  if (dbInstance) {
    try {
      dbInstance.close();
    } catch {
      // ignore close errors
    }
    dbInstance = null;
  }
}

function initDb(opts = {}) {
  if (dbInstance && !opts.forceReopen) {
    return dbInstance;
  }
  if (opts.forceReopen) {
    closeDb();
  }

  const configDir = opts.configDir || process.env.CONFIG_DIR || path.join(process.cwd(), 'config');
  const dataDir = opts.dataDir || process.env.DATA_DIR || path.join(process.cwd(), 'data');
  const dbPath = opts.dbPath || path.join(dataDir, 'lquid8-netmgr.db');

  fs.mkdirSync(configDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(path.join(dataDir, 'listsCache'), { recursive: true });

  pathsState = { configDir, dataDir, dbPath };

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS "group" (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      enabled INTEGER NOT NULL DEFAULT 1,
      name TEXT UNIQUE NOT NULL,
      description TEXT DEFAULT '',
      date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s', 'now') as int)),
      date_modified INTEGER NOT NULL DEFAULT (cast(strftime('%s', 'now') as int))
    );

    CREATE TABLE IF NOT EXISTS domainlist (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      type INTEGER NOT NULL DEFAULT 0,
      domain TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      comment TEXT DEFAULT '',
      date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s', 'now') as int)),
      date_modified INTEGER NOT NULL DEFAULT (cast(strftime('%s', 'now') as int)),
      UNIQUE(domain, type)
    );

    CREATE TABLE IF NOT EXISTS domainlist_by_group (
      domainlist_id INTEGER NOT NULL REFERENCES domainlist(id) ON DELETE CASCADE,
      group_id INTEGER NOT NULL REFERENCES "group"(id) ON DELETE CASCADE,
      PRIMARY KEY (domainlist_id, group_id)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS idx_domainlist_by_group_gid ON domainlist_by_group(group_id, domainlist_id);

    CREATE TABLE IF NOT EXISTS adlist (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      address TEXT NOT NULL,
      type INTEGER NOT NULL DEFAULT 0,
      enabled INTEGER NOT NULL DEFAULT 1,
      comment TEXT DEFAULT '',
      date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s', 'now') as int)),
      date_modified INTEGER NOT NULL DEFAULT (cast(strftime('%s', 'now') as int)),
      date_updated INTEGER,
      number INTEGER NOT NULL DEFAULT 0,
      invalid_domains INTEGER NOT NULL DEFAULT 0,
      abp_entries INTEGER NOT NULL DEFAULT 0,
      status INTEGER NOT NULL DEFAULT 0,
      etag TEXT DEFAULT '',
      last_error TEXT DEFAULT '',
      UNIQUE(address, type)
    );

    CREATE TABLE IF NOT EXISTS adlist_by_group (
      adlist_id INTEGER NOT NULL REFERENCES adlist(id) ON DELETE CASCADE,
      group_id INTEGER NOT NULL REFERENCES "group"(id) ON DELETE CASCADE,
      PRIMARY KEY (adlist_id, group_id)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS idx_adlist_by_group_gid ON adlist_by_group(group_id, adlist_id);

    CREATE TABLE IF NOT EXISTS gravity (
      domain TEXT NOT NULL,
      adlist_id INTEGER NOT NULL REFERENCES adlist(id) ON DELETE CASCADE,
      is_abp INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_gravity_domain ON gravity(domain, adlist_id);
    CREATE INDEX IF NOT EXISTS idx_gravity_abp ON gravity(is_abp, domain);

    CREATE TABLE IF NOT EXISTS antigravity (
      domain TEXT NOT NULL,
      adlist_id INTEGER NOT NULL REFERENCES adlist(id) ON DELETE CASCADE,
      is_abp INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_antigravity_domain ON antigravity(domain, adlist_id);
    CREATE INDEX IF NOT EXISTS idx_antigravity_abp ON antigravity(is_abp, domain);

    CREATE TABLE IF NOT EXISTS client (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ip TEXT NOT NULL UNIQUE,
      comment TEXT DEFAULT '',
      date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s', 'now') as int)),
      date_modified INTEGER NOT NULL DEFAULT (cast(strftime('%s', 'now') as int))
    );

    CREATE TABLE IF NOT EXISTS client_by_group (
      client_id INTEGER NOT NULL REFERENCES client(id) ON DELETE CASCADE,
      group_id INTEGER NOT NULL REFERENCES "group"(id) ON DELETE CASCADE,
      PRIMARY KEY (client_id, group_id)
    ) WITHOUT ROWID;

    CREATE TABLE IF NOT EXISTS query_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp INTEGER NOT NULL,
      type TEXT NOT NULL,
      domain TEXT NOT NULL,
      client_ip TEXT NOT NULL,
      status TEXT NOT NULL,
      reply_type TEXT DEFAULT '',
      reply_time_ms REAL DEFAULT 0,
      upstream TEXT DEFAULT '',
      rule_source TEXT DEFAULT '',
      adlist_id INTEGER,
      domainlist_id INTEGER,
      cname_domain TEXT DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_query_log_ts ON query_log(timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_query_log_client_ts ON query_log(client_ip, timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_query_log_domain_ts ON query_log(domain, timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_query_log_status_ts ON query_log(status, timestamp DESC);

    CREATE TABLE IF NOT EXISTS local_dns (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      domain TEXT NOT NULL,
      ip TEXT NOT NULL,
      record_type TEXT NOT NULL DEFAULT 'A',
      enabled INTEGER NOT NULL DEFAULT 1,
      comment TEXT DEFAULT '',
      UNIQUE(domain, ip)
    );

    CREATE TABLE IF NOT EXISTS local_cname (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      domain TEXT UNIQUE NOT NULL,
      target TEXT NOT NULL,
      ttl INTEGER NOT NULL DEFAULT 300,
      enabled INTEGER NOT NULL DEFAULT 1,
      comment TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS dhcp_static_leases (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      mac TEXT UNIQUE NOT NULL,
      ip TEXT UNIQUE NOT NULL,
      hostname TEXT DEFAULT '',
      comment TEXT DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS diagnostics (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp INTEGER NOT NULL,
      level TEXT NOT NULL DEFAULT 'WARNING',
      type TEXT NOT NULL,
      message TEXT NOT NULL,
      resolved INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS lan_devices (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ip TEXT UNIQUE NOT NULL,
      ipv6 TEXT DEFAULT '',
      mac TEXT DEFAULT '',
      hostname TEXT DEFAULT '',
      custom_hostname TEXT DEFAULT '',
      vendor TEXT DEFAULT '',
      type TEXT DEFAULT '',
      custom_type INTEGER NOT NULL DEFAULT 0,
      web_ui INTEGER NOT NULL DEFAULT 0,
      risks_json TEXT NOT NULL DEFAULT '[]',
      open_ports_json TEXT NOT NULL DEFAULT '[]',
      label TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      lan_group TEXT DEFAULT '',
      location TEXT DEFAULT '',
      expected INTEGER NOT NULL DEFAULT 0,
      first_seen INTEGER NOT NULL,
      last_seen INTEGER NOT NULL,
      response_time REAL,
      address_history_json TEXT NOT NULL DEFAULT '[]',
      source TEXT DEFAULT 'arp'
    );
    CREATE INDEX IF NOT EXISTS idx_lan_devices_mac ON lan_devices(mac);
    CREATE INDEX IF NOT EXISTS idx_lan_devices_last_seen ON lan_devices(last_seen DESC);

    CREATE TABLE IF NOT EXISTS lan_groups (
      name TEXT PRIMARY KEY,
      color TEXT DEFAULT '#0ea5e9',
      description TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS lan_locations (
      name TEXT PRIMARY KEY,
      description TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS lan_snapshots (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      device_count INTEGER NOT NULL DEFAULT 0,
      devices_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS webhooks (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      events_json TEXT NOT NULL DEFAULT '[]',
      enabled INTEGER NOT NULL DEFAULT 1,
      last_result_json TEXT
    );

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'admin',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS api_tokens (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      token_hash TEXT UNIQUE NOT NULL,
      prefix TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      last_used_at INTEGER
    );

    CREATE TABLE IF NOT EXISTS service_blocks (
      service_id TEXT NOT NULL,
      group_id INTEGER NOT NULL REFERENCES "group"(id) ON DELETE CASCADE,
      enabled INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY (service_id, group_id)
    ) WITHOUT ROWID;

    CREATE TABLE IF NOT EXISTS dns_schedules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      group_id INTEGER NOT NULL DEFAULT 0 REFERENCES "group"(id) ON DELETE CASCADE,
      days_json TEXT NOT NULL DEFAULT '[0,1,2,3,4,5,6]',
      start_time TEXT NOT NULL DEFAULT '21:00',
      end_time TEXT NOT NULL DEFAULT '07:00',
      mode TEXT NOT NULL DEFAULT 'services',
      service_ids_json TEXT NOT NULL DEFAULT '[]',
      enabled INTEGER NOT NULL DEFAULT 1,
      comment TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS safesearch_rules (
      group_id INTEGER PRIMARY KEY REFERENCES "group"(id) ON DELETE CASCADE,
      google INTEGER NOT NULL DEFAULT 0,
      bing INTEGER NOT NULL DEFAULT 0,
      duckduckgo INTEGER NOT NULL DEFAULT 0,
      pixabay INTEGER NOT NULL DEFAULT 0,
      youtube_mode TEXT NOT NULL DEFAULT 'off'
    );

    CREATE TABLE IF NOT EXISTS uptime_targets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      host TEXT NOT NULL UNIQUE,
      kind TEXT NOT NULL DEFAULT 'lan',
      enabled INTEGER NOT NULL DEFAULT 1,
      last_alive INTEGER,
      last_rtt_ms REAL,
      last_loss REAL,
      last_checked INTEGER
    );

    CREATE TABLE IF NOT EXISTS uptime_samples (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      target_id INTEGER NOT NULL REFERENCES uptime_targets(id) ON DELETE CASCADE,
      timestamp INTEGER NOT NULL,
      alive INTEGER NOT NULL,
      rtt_ms REAL,
      packet_loss REAL NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_uptime_samples_target_ts ON uptime_samples(target_id, timestamp DESC);

    CREATE TABLE IF NOT EXISTS dns_bypass_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp INTEGER NOT NULL,
      client_ip TEXT NOT NULL,
      domain TEXT NOT NULL,
      action TEXT NOT NULL DEFAULT 'DETECTED'
    );
    CREATE INDEX IF NOT EXISTS idx_bypass_ts ON dns_bypass_events(timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_bypass_client ON dns_bypass_events(client_ip, timestamp DESC);

    CREATE TABLE IF NOT EXISTS speedtest_results (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp INTEGER NOT NULL,
      download_mbps REAL NOT NULL DEFAULT 0,
      upload_mbps REAL NOT NULL DEFAULT 0,
      ping_ms REAL,
      isp TEXT DEFAULT '',
      external_ip TEXT DEFAULT '',
      server_name TEXT DEFAULT '',
      server_location TEXT DEFAULT '',
      server_id TEXT DEFAULT '',
      trigger TEXT NOT NULL DEFAULT 'manual',
      status TEXT NOT NULL DEFAULT 'ok',
      error TEXT DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_speedtest_ts ON speedtest_results(timestamp DESC);

    CREATE TABLE IF NOT EXISTS http_monitors (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      url TEXT NOT NULL UNIQUE,
      alert_days INTEGER NOT NULL DEFAULT 14,
      enabled INTEGER NOT NULL DEFAULT 1,
      last_status INTEGER,
      last_ok INTEGER,
      last_rtt_ms REAL,
      ssl_valid_to INTEGER,
      ssl_days_left INTEGER,
      ssl_issuer TEXT DEFAULT '',
      last_error TEXT DEFAULT '',
      last_checked INTEGER
    );

    CREATE TABLE IF NOT EXISTS snmp_targets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      host TEXT NOT NULL,
      port INTEGER NOT NULL DEFAULT 161,
      community TEXT NOT NULL DEFAULT 'public',
      version TEXT NOT NULL DEFAULT '2c',
      enabled INTEGER NOT NULL DEFAULT 1,
      sys_name TEXT DEFAULT '',
      sys_uptime TEXT DEFAULT '',
      interfaces_json TEXT NOT NULL DEFAULT '[]',
      last_in_octets REAL,
      last_out_octets REAL,
      last_in_mbps REAL DEFAULT 0,
      last_out_mbps REAL DEFAULT 0,
      last_error TEXT DEFAULT '',
      last_checked INTEGER
    );

    CREATE TABLE IF NOT EXISTS ddns_configs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      provider TEXT NOT NULL DEFAULT 'duckdns',
      hostname TEXT NOT NULL,
      token_or_key TEXT NOT NULL DEFAULT '',
      zone_id TEXT DEFAULT '',
      record_id TEXT DEFAULT '',
      custom_url TEXT DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1,
      last_ip TEXT DEFAULT '',
      last_status TEXT DEFAULT '',
      last_updated INTEGER
    );

    CREATE TABLE IF NOT EXISTS newly_observed_domains (
      domain TEXT PRIMARY KEY,
      first_seen INTEGER NOT NULL,
      last_seen INTEGER NOT NULL,
      client_ip TEXT NOT NULL,
      hits INTEGER NOT NULL DEFAULT 1,
      entropy REAL NOT NULL DEFAULT 0,
      suspicious INTEGER NOT NULL DEFAULT 0,
      reason TEXT DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_nod_first_seen ON newly_observed_domains(first_seen DESC);

    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp INTEGER NOT NULL,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT DEFAULT '',
      details TEXT DEFAULT '',
      ip TEXT DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(timestamp DESC);

    CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'info',
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      meta_json TEXT NOT NULL DEFAULT '{}',
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_notif_created ON notifications(created_at DESC, id DESC);

    CREATE TABLE IF NOT EXISTS user_notification_prefs (
      user_id TEXT PRIMARY KEY,
      prefs_json TEXT NOT NULL,
      last_read_id INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS wan_incidents (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      started_at INTEGER NOT NULL,
      ended_at INTEGER DEFAULT NULL,
      duration_sec INTEGER DEFAULT NULL,
      target_host TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'outage',
      summary TEXT NOT NULL,
      traceroute TEXT DEFAULT '',
      public_ip TEXT DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_wan_inc_started ON wan_incidents(started_at DESC, id DESC);
  `);

  // Safe schema migration for mdns_services_json and TOTP 2FA columns
  try {
    db.exec(`ALTER TABLE lan_devices ADD COLUMN mdns_services_json TEXT NOT NULL DEFAULT '[]';`);
  } catch {
    // Column already exists
  }
  try {
    db.exec(`ALTER TABLE lan_devices ADD COLUMN custom_dns TEXT NOT NULL DEFAULT '';`);
  } catch { /* exists */ }
  try {
    db.exec(`ALTER TABLE lan_devices ADD COLUMN bypass_pihole INTEGER NOT NULL DEFAULT 0;`);
  } catch { /* exists */ }
  try {
    db.exec(`ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;`);
  } catch { /* exists */ }
  try {
    db.exec(`ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT '';`);
  } catch { /* exists */ }
  try {
    db.exec(`ALTER TABLE uptime_targets ADD COLUMN probe_type TEXT NOT NULL DEFAULT 'ping';`);
  } catch { /* exists */ }
  try {
    db.exec(`ALTER TABLE uptime_targets ADD COLUMN port INTEGER DEFAULT NULL;`);
  } catch { /* exists */ }

  // Seed protected Default group id=0
  db.prepare(`INSERT OR IGNORE INTO "group" (id, enabled, name, description) VALUES (0, 1, 'Default', 'The default group')`).run();

  // Ensure default settings sections exist
  const insertSetting = db.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)`);
  for (const [k, v] of Object.entries(DEFAULT_SETTINGS)) {
    insertSetting.run(k, JSON.stringify(v));
  }

  dbInstance = db;
  return db;
}

let txDepth = 0;

function runTransaction(fn) {
  const db = getDb();
  const isOuter = txDepth === 0;
  const spName = `sp_${txDepth}`;
  if (isOuter) {
    db.exec('BEGIN IMMEDIATE');
  } else {
    db.exec(`SAVEPOINT ${spName}`);
  }
  txDepth++;
  try {
    const res = fn(db);
    txDepth--;
    if (isOuter) {
      db.exec('COMMIT');
    } else {
      db.exec(`RELEASE SAVEPOINT ${spName}`);
    }
    return res;
  } catch (err) {
    txDepth = Math.max(0, txDepth - 1);
    try {
      if (isOuter) {
        db.exec('ROLLBACK');
      } else {
        db.exec(`ROLLBACK TO SAVEPOINT ${spName}; RELEASE SAVEPOINT ${spName};`);
      }
    } catch {
      // ignore rollback errors
    }
    throw err;
  }
}

/* ===========================
 * Settings
 * =========================== */

function getSettings() {
  const db = getDb();
  const rows = db.prepare(`SELECT key, value FROM settings`).all();
  const merged = JSON.parse(JSON.stringify(DEFAULT_SETTINGS));
  for (const row of rows) {
    try {
      const parsed = JSON.parse(row.value);
      if (merged[row.key] && typeof merged[row.key] === 'object' && !Array.isArray(merged[row.key])) {
        merged[row.key] = deepMerge(merged[row.key], parsed);
      } else {
        merged[row.key] = parsed;
      }
    } catch {
      // ignore malformed JSON
    }
  }
  return merged;
}

function patchSettings(partial) {
  const db = getDb();
  const current = getSettings();
  const next = deepMerge(current, partial || {});
  const upsert = db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`);
  runTransaction(() => {
    for (const k of Object.keys(DEFAULT_SETTINGS)) {
      upsert.run(k, JSON.stringify(next[k]));
    }
  });
  return next;
}

/* ===========================
 * Pi-hole Groups
 * =========================== */

function listGroups() {
  const db = getDb();
  const rows = db.prepare(`SELECT id, enabled, name, description, date_added, date_modified FROM "group" ORDER BY id ASC`).all();
  return rows.map((r) => ({ ...r, enabled: Boolean(r.enabled) }));
}

function createGroup({ name, description = '', enabled = true }) {
  const db = getDb();
  const cleanName = String(name || '').trim();
  if (!cleanName) throw new Error('Group name is required');
  const now = nowSec();
  const res = db.prepare(`INSERT INTO "group" (name, description, enabled, date_added, date_modified) VALUES (?, ?, ?, ?, ?)`)
    .run(cleanName, String(description || ''), boolInt(enabled), now, now);
  return getGroupById(Number(res.lastInsertRowid));
}

function getGroupById(id) {
  const db = getDb();
  const r = db.prepare(`SELECT id, enabled, name, description, date_added, date_modified FROM "group" WHERE id = ?`).get(Number(id));
  return r ? { ...r, enabled: Boolean(r.enabled) } : null;
}

function updateGroup(id, patch = {}) {
  const db = getDb();
  const existing = getGroupById(id);
  if (!existing) return null;
  const nextName = patch.name !== undefined ? String(patch.name).trim() : existing.name;
  if (!nextName) throw new Error('Group name cannot be empty');
  const nextDesc = patch.description !== undefined ? String(patch.description) : existing.description;
  const nextEnabled = patch.enabled !== undefined ? Boolean(patch.enabled) : existing.enabled;
  db.prepare(`UPDATE "group" SET name = ?, description = ?, enabled = ?, date_modified = ? WHERE id = ?`)
    .run(nextName, nextDesc, boolInt(nextEnabled), nowSec(), Number(id));
  return getGroupById(id);
}

function deleteGroup(id) {
  const numId = Number(id);
  if (numId === 0) throw new Error('Cannot delete the Default group');
  const db = getDb();
  const res = db.prepare(`DELETE FROM "group" WHERE id = ?`).run(numId);
  return Number(res.changes) > 0;
}

/* ===========================
 * Pi-hole Clients
 * =========================== */

function getGroupsForJunction(table, fkCol, id) {
  const db = getDb();
  const rows = db.prepare(`SELECT group_id FROM ${table} WHERE ${fkCol} = ? ORDER BY group_id ASC`).all(Number(id));
  return rows.map((r) => r.group_id);
}

function setGroupsForJunction(table, fkCol, id, groupIds) {
  const db = getDb();
  const validGroups = new Set(listGroups().map((g) => g.id));
  const unique = [...new Set((Array.isArray(groupIds) ? groupIds : [0]).map(Number).filter((g) => validGroups.has(g)))];
  db.prepare(`DELETE FROM ${table} WHERE ${fkCol} = ?`).run(Number(id));
  const ins = db.prepare(`INSERT OR IGNORE INTO ${table} (${fkCol}, group_id) VALUES (?, ?)`);
  for (const gid of unique) {
    ins.run(Number(id), gid);
  }
}

function listClients() {
  const db = getDb();
  const rows = db.prepare(`SELECT id, ip, comment, date_added, date_modified FROM client ORDER BY id ASC`).all();
  return rows.map((c) => ({ ...c, groups: getGroupsForJunction('client_by_group', 'client_id', c.id) }));
}

function getClientById(id) {
  const db = getDb();
  const r = db.prepare(`SELECT id, ip, comment, date_added, date_modified FROM client WHERE id = ?`).get(Number(id));
  if (!r) return null;
  return { ...r, groups: getGroupsForJunction('client_by_group', 'client_id', r.id) };
}

function getClientByIdentifier(identifier) {
  const db = getDb();
  const clean = String(identifier || '').trim();
  const r = db.prepare(`SELECT id, ip, comment, date_added, date_modified FROM client WHERE lower(ip) = lower(?)`).get(clean);
  if (!r) return null;
  return { ...r, groups: getGroupsForJunction('client_by_group', 'client_id', r.id) };
}

function createClient({ ip, comment = '', groups = [0] }) {
  const cleanIp = String(ip || '').trim();
  if (!cleanIp) throw new Error('Client identifier (IP, MAC, CIDR, or hostname) is required');
  const now = nowSec();
  let newId;
  runTransaction((db) => {
    const res = db.prepare(`INSERT INTO client (ip, comment, date_added, date_modified) VALUES (?, ?, ?, ?)`)
      .run(cleanIp, String(comment || ''), now, now);
    newId = Number(res.lastInsertRowid);
    setGroupsForJunction('client_by_group', 'client_id', newId, groups.length ? groups : [0]);
  });
  return getClientById(newId);
}

function updateClient(id, patch = {}) {
  const existing = getClientById(id);
  if (!existing) return null;
  const nextIp = patch.ip !== undefined ? String(patch.ip).trim() : existing.ip;
  if (!nextIp) throw new Error('Client identifier cannot be empty');
  const nextComment = patch.comment !== undefined ? String(patch.comment) : existing.comment;
  runTransaction((db) => {
    db.prepare(`UPDATE client SET ip = ?, comment = ?, date_modified = ? WHERE id = ?`)
      .run(nextIp, nextComment, nowSec(), Number(id));
    if (Array.isArray(patch.groups)) {
      setGroupsForJunction('client_by_group', 'client_id', Number(id), patch.groups);
    }
  });
  return getClientById(id);
}

function deleteClient(id) {
  const db = getDb();
  const res = db.prepare(`DELETE FROM client WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

/* ===========================
 * Pi-hole Domain Rules (0=allow,1=deny,2=regex_allow,3=regex_deny)
 * =========================== */

function listDomains(filterType = null) {
  const db = getDb();
  let rows;
  if (filterType !== null && filterType !== undefined && filterType !== '') {
    rows = db.prepare(`SELECT id, type, domain, enabled, comment, date_added, date_modified FROM domainlist WHERE type = ? ORDER BY id DESC`).all(Number(filterType));
  } else {
    rows = db.prepare(`SELECT id, type, domain, enabled, comment, date_added, date_modified FROM domainlist ORDER BY type ASC, id DESC`).all();
  }
  return rows.map((r) => ({
    ...r,
    enabled: Boolean(r.enabled),
    groups: getGroupsForJunction('domainlist_by_group', 'domainlist_id', r.id)
  }));
}

function getDomainById(id) {
  const db = getDb();
  const r = db.prepare(`SELECT id, type, domain, enabled, comment, date_added, date_modified FROM domainlist WHERE id = ?`).get(Number(id));
  if (!r) return null;
  return {
    ...r,
    enabled: Boolean(r.enabled),
    groups: getGroupsForJunction('domainlist_by_group', 'domainlist_id', r.id)
  };
}

function domainToWildcardRegex(domain) {
  const d = String(domain || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  const escaped = d.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return `(\\.|^)${escaped}$`;
}

function createDomainRule({ type, domain, comment = '', enabled = true, groups = [0], wildcard = false }) {
  const ruleType = Number(type);
  if (![0, 1, 2, 3].includes(ruleType)) throw new Error('Invalid domain rule type (must be 0, 1, 2, or 3)');
  let cleanDomain = String(domain || '').trim();
  if (!cleanDomain) throw new Error('Domain or regex pattern is required');

  let finalType = ruleType;
  if (wildcard && (ruleType === 0 || ruleType === 1)) {
    finalType = ruleType === 0 ? 2 : 3;
    cleanDomain = domainToWildcardRegex(cleanDomain);
  } else if (finalType === 0 || finalType === 1) {
    cleanDomain = cleanDomain.toLowerCase().replace(/\.+$/, '');
  } else {
    // Validate regex compiles cleanly
    new RegExp(cleanDomain, 'i');
  }

  const now = nowSec();
  let newId;
  runTransaction((db) => {
    const res = db.prepare(`INSERT INTO domainlist (type, domain, enabled, comment, date_added, date_modified) VALUES (?, ?, ?, ?, ?, ?)`)
      .run(finalType, cleanDomain, boolInt(enabled), String(comment || ''), now, now);
    newId = Number(res.lastInsertRowid);
    setGroupsForJunction('domainlist_by_group', 'domainlist_id', newId, groups.length ? groups : [0]);
  });
  return getDomainById(newId);
}

function updateDomainRule(id, patch = {}) {
  const existing = getDomainById(id);
  if (!existing) return null;
  const nextType = patch.type !== undefined ? Number(patch.type) : existing.type;
  let nextDomain = patch.domain !== undefined ? String(patch.domain).trim() : existing.domain;
  if (nextType === 0 || nextType === 1) {
    nextDomain = nextDomain.toLowerCase().replace(/\.+$/, '');
  } else {
    new RegExp(nextDomain, 'i');
  }
  const nextEnabled = patch.enabled !== undefined ? Boolean(patch.enabled) : existing.enabled;
  const nextComment = patch.comment !== undefined ? String(patch.comment) : existing.comment;

  runTransaction((db) => {
    db.prepare(`UPDATE domainlist SET type = ?, domain = ?, enabled = ?, comment = ?, date_modified = ? WHERE id = ?`)
      .run(nextType, nextDomain, boolInt(nextEnabled), nextComment, nowSec(), Number(id));
    if (Array.isArray(patch.groups)) {
      setGroupsForJunction('domainlist_by_group', 'domainlist_id', Number(id), patch.groups);
    }
  });
  return getDomainById(id);
}

function deleteDomainRule(id) {
  const db = getDb();
  const res = db.prepare(`DELETE FROM domainlist WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

/* ===========================
 * Pi-hole Adlists (0=Gravity blocklist, 1=Antigravity allowlist)
 * =========================== */

function listAdlists(filterType = null) {
  const db = getDb();
  let rows;
  if (filterType !== null && filterType !== undefined && filterType !== '') {
    rows = db.prepare(`SELECT * FROM adlist WHERE type = ? ORDER BY id ASC`).all(Number(filterType));
  } else {
    rows = db.prepare(`SELECT * FROM adlist ORDER BY type ASC, id ASC`).all();
  }
  return rows.map((r) => ({
    ...r,
    enabled: Boolean(r.enabled),
    groups: getGroupsForJunction('adlist_by_group', 'adlist_id', r.id)
  }));
}

function getAdlistById(id) {
  const db = getDb();
  const r = db.prepare(`SELECT * FROM adlist WHERE id = ?`).get(Number(id));
  if (!r) return null;
  return {
    ...r,
    enabled: Boolean(r.enabled),
    groups: getGroupsForJunction('adlist_by_group', 'adlist_id', r.id)
  };
}

function createAdlist({ address, type = 0, enabled = true, comment = '', groups = [0] }) {
  const listType = Number(type) === 1 ? 1 : 0;
  const cleanAddr = String(address || '').trim();
  if (!cleanAddr) throw new Error('List URL is required');
  const now = nowSec();
  let newId;
  runTransaction((db) => {
    const res = db.prepare(`INSERT INTO adlist (address, type, enabled, comment, date_added, date_modified) VALUES (?, ?, ?, ?, ?, ?)`)
      .run(cleanAddr, listType, boolInt(enabled), String(comment || ''), now, now);
    newId = Number(res.lastInsertRowid);
    setGroupsForJunction('adlist_by_group', 'adlist_id', newId, groups.length ? groups : [0]);
  });
  return getAdlistById(newId);
}

function updateAdlist(id, patch = {}) {
  const existing = getAdlistById(id);
  if (!existing) return null;
  const nextAddress = patch.address !== undefined ? String(patch.address).trim() : existing.address;
  const nextType = patch.type !== undefined ? (Number(patch.type) === 1 ? 1 : 0) : existing.type;
  const nextEnabled = patch.enabled !== undefined ? Boolean(patch.enabled) : existing.enabled;
  const nextComment = patch.comment !== undefined ? String(patch.comment) : existing.comment;

  runTransaction((db) => {
    db.prepare(`UPDATE adlist SET address = ?, type = ?, enabled = ?, comment = ?, date_modified = ? WHERE id = ?`)
      .run(nextAddress, nextType, boolInt(nextEnabled), nextComment, nowSec(), Number(id));
    if (Array.isArray(patch.groups)) {
      setGroupsForJunction('adlist_by_group', 'adlist_id', Number(id), patch.groups);
    }
  });
  return getAdlistById(id);
}

function deleteAdlist(id) {
  const db = getDb();
  const res = db.prepare(`DELETE FROM adlist WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

/* ===========================
 * Local DNS, CNAME, Static DHCP
 * =========================== */

function listLocalDns() {
  const db = getDb();
  return db.prepare(`SELECT * FROM local_dns ORDER BY domain ASC`).all().map((r) => ({ ...r, enabled: Boolean(r.enabled) }));
}

function createLocalDns({ domain, ip, record_type, enabled = true, comment = '' }) {
  const db = getDb();
  const cleanDomain = String(domain || '').trim().toLowerCase().replace(/\.+$/, '');
  const cleanIp = String(ip || '').trim();
  if (!cleanDomain || !cleanIp) throw new Error('Domain and IP are required');
  const rtype = record_type || (cleanIp.includes(':') ? 'AAAA' : 'A');
  const res = db.prepare(`INSERT INTO local_dns (domain, ip, record_type, enabled, comment) VALUES (?, ?, ?, ?, ?)`)
    .run(cleanDomain, cleanIp, rtype, boolInt(enabled), String(comment || ''));
  return { ...db.prepare(`SELECT * FROM local_dns WHERE id = ?`).get(Number(res.lastInsertRowid)), enabled: Boolean(enabled) };
}

function updateLocalDns(id, patch = {}) {
  const db = getDb();
  const existing = db.prepare(`SELECT * FROM local_dns WHERE id = ?`).get(Number(id));
  if (!existing) return null;
  const domain = patch.domain !== undefined ? String(patch.domain).trim().toLowerCase().replace(/\.+$/, '') : existing.domain;
  const ip = patch.ip !== undefined ? String(patch.ip).trim() : existing.ip;
  const recordType = patch.record_type || (ip.includes(':') ? 'AAAA' : 'A');
  const enabled = patch.enabled !== undefined ? Boolean(patch.enabled) : Boolean(existing.enabled);
  const comment = patch.comment !== undefined ? String(patch.comment) : existing.comment;
  db.prepare(`UPDATE local_dns SET domain = ?, ip = ?, record_type = ?, enabled = ?, comment = ? WHERE id = ?`)
    .run(domain, ip, recordType, boolInt(enabled), comment, Number(id));
  const row = db.prepare(`SELECT * FROM local_dns WHERE id = ?`).get(Number(id));
  return { ...row, enabled: Boolean(row.enabled) };
}

function deleteLocalDns(id) {
  const res = getDb().prepare(`DELETE FROM local_dns WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

function listLocalCnames() {
  return getDb().prepare(`SELECT * FROM local_cname ORDER BY domain ASC`).all().map((r) => ({ ...r, enabled: Boolean(r.enabled) }));
}

function createLocalCname({ domain, target, ttl = 300, enabled = true, comment = '' }) {
  const cleanDomain = String(domain || '').trim().toLowerCase().replace(/\.+$/, '');
  const cleanTarget = String(target || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!cleanDomain || !cleanTarget) throw new Error('Domain and target are required');
  const res = getDb().prepare(`INSERT INTO local_cname (domain, target, ttl, enabled, comment) VALUES (?, ?, ?, ?, ?)`)
    .run(cleanDomain, cleanTarget, Number(ttl) || 300, boolInt(enabled), String(comment || ''));
  const row = getDb().prepare(`SELECT * FROM local_cname WHERE id = ?`).get(Number(res.lastInsertRowid));
  return { ...row, enabled: Boolean(row.enabled) };
}

function updateLocalCname(id, patch = {}) {
  const db = getDb();
  const existing = db.prepare(`SELECT * FROM local_cname WHERE id = ?`).get(Number(id));
  if (!existing) return null;
  const domain = patch.domain !== undefined ? String(patch.domain).trim().toLowerCase().replace(/\.+$/, '') : existing.domain;
  const target = patch.target !== undefined ? String(patch.target).trim().toLowerCase().replace(/\.+$/, '') : existing.target;
  const ttl = patch.ttl !== undefined ? (Number(patch.ttl) || 300) : existing.ttl;
  const enabled = patch.enabled !== undefined ? Boolean(patch.enabled) : Boolean(existing.enabled);
  const comment = patch.comment !== undefined ? String(patch.comment) : existing.comment;
  db.prepare(`UPDATE local_cname SET domain = ?, target = ?, ttl = ?, enabled = ?, comment = ? WHERE id = ?`)
    .run(domain, target, ttl, boolInt(enabled), comment, Number(id));
  const row = db.prepare(`SELECT * FROM local_cname WHERE id = ?`).get(Number(id));
  return { ...row, enabled: Boolean(row.enabled) };
}

function deleteLocalCname(id) {
  const res = getDb().prepare(`DELETE FROM local_cname WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

function listDhcpStaticLeases() {
  return getDb().prepare(`SELECT * FROM dhcp_static_leases ORDER BY ip ASC`).all().map((r) => ({ ...r, enabled: Boolean(r.enabled) }));
}

function createDhcpStaticLease({ mac, ip, hostname = '', comment = '', enabled = true }) {
  const cleanMac = String(mac || '').trim().toLowerCase();
  const cleanIp = String(ip || '').trim();
  if (!cleanMac || !cleanIp) throw new Error('MAC and IP are required');
  const res = getDb().prepare(`INSERT INTO dhcp_static_leases (mac, ip, hostname, comment, enabled) VALUES (?, ?, ?, ?, ?)`)
    .run(cleanMac, cleanIp, String(hostname || '').trim(), String(comment || ''), boolInt(enabled));
  const row = getDb().prepare(`SELECT * FROM dhcp_static_leases WHERE id = ?`).get(Number(res.lastInsertRowid));
  return { ...row, enabled: Boolean(row.enabled) };
}

function updateDhcpStaticLease(id, patch = {}) {
  const db = getDb();
  const existing = db.prepare(`SELECT * FROM dhcp_static_leases WHERE id = ?`).get(Number(id));
  if (!existing) return null;
  const mac = patch.mac !== undefined ? String(patch.mac).trim().toLowerCase() : existing.mac;
  const ip = patch.ip !== undefined ? String(patch.ip).trim() : existing.ip;
  const hostname = patch.hostname !== undefined ? String(patch.hostname).trim() : existing.hostname;
  const comment = patch.comment !== undefined ? String(patch.comment) : existing.comment;
  const enabled = patch.enabled !== undefined ? Boolean(patch.enabled) : Boolean(existing.enabled);
  db.prepare(`UPDATE dhcp_static_leases SET mac = ?, ip = ?, hostname = ?, comment = ?, enabled = ? WHERE id = ?`)
    .run(mac, ip, hostname, comment, boolInt(enabled), Number(id));
  const row = db.prepare(`SELECT * FROM dhcp_static_leases WHERE id = ?`).get(Number(id));
  return { ...row, enabled: Boolean(row.enabled) };
}

function deleteDhcpStaticLease(id) {
  const res = getDb().prepare(`DELETE FROM dhcp_static_leases WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

/* ===========================
 * Diagnostics
 * =========================== */

function addDiagnostic(level, type, message) {
  const db = getDb();
  // Deduplicate identical unresolved messages within the last 5 minutes
  const recentCutoff = Date.now() - 5 * 60 * 1000;
  const dup = db.prepare(`SELECT id FROM diagnostics WHERE type = ? AND message = ? AND resolved = 0 AND timestamp >= ? LIMIT 1`).get(String(type), String(message), recentCutoff);
  if (dup) return dup.id;
  const res = db.prepare(`INSERT INTO diagnostics (timestamp, level, type, message, resolved) VALUES (?, ?, ?, ?, 0)`)
    .run(Date.now(), String(level || 'WARNING'), String(type || 'GENERAL'), String(message || ''));
  return Number(res.lastInsertRowid);
}

function listDiagnostics(includeResolved = false) {
  const db = getDb();
  const sql = includeResolved
    ? `SELECT * FROM diagnostics ORDER BY timestamp DESC LIMIT 200`
    : `SELECT * FROM diagnostics WHERE resolved = 0 ORDER BY timestamp DESC LIMIT 200`;
  return db.prepare(sql).all().map((r) => ({ ...r, resolved: Boolean(r.resolved) }));
}

function resolveDiagnostic(id) {
  const res = getDb().prepare(`UPDATE diagnostics SET resolved = 1 WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

function deleteDiagnostic(id) {
  const res = getDb().prepare(`DELETE FROM diagnostics WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

/* ===========================
 * Query Log & Statistics
 * =========================== */

const BLOCKED_STATUSES = [
  'GRAVITY',
  'DENYLIST',
  'REGEX',
  'GRAVITY_CNAME',
  'DENYLIST_CNAME',
  'REGEX_CNAME',
  'SPECIAL_DOMAIN',
  'RATE_LIMITED',
  'SERVICE_BLOCK',
  'SCHEDULE_BLOCK',
  'DOH_BYPASS'
];

function isBlockedStatus(status) {
  return BLOCKED_STATUSES.includes(status);
}

function logQuery(entry) {
  const db = getDb();
  const res = db.prepare(`
    INSERT INTO query_log (timestamp, type, domain, client_ip, status, reply_type, reply_time_ms, upstream, rule_source, adlist_id, domainlist_id, cname_domain)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    entry.timestamp || Date.now(),
    String(entry.type || 'A'),
    String(entry.domain || ''),
    String(entry.client_ip || '127.0.0.1'),
    String(entry.status || 'UNKNOWN'),
    String(entry.reply_type || ''),
    Number(entry.reply_time_ms || 0),
    String(entry.upstream || ''),
    String(entry.rule_source || ''),
    nullable(entry.adlist_id),
    nullable(entry.domainlist_id),
    String(entry.cname_domain || '')
  );
  return Number(res.lastInsertRowid);
}

function getQueries({ search = '', client = '', status = '', type = '', from = null, to = null, limit = 100, offset = 0 } = {}) {
  const db = getDb();
  const where = [];
  const params = [];

  if (search) {
    where.push(`(q.domain LIKE ? OR q.client_ip LIKE ? OR q.cname_domain LIKE ? OR q.rule_source LIKE ?)`);
    const pat = `%${search}%`;
    params.push(pat, pat, pat, pat);
  }
  if (client) {
    where.push(`q.client_ip = ?`);
    params.push(client);
  }
  if (status) {
    if (status === 'blocked') {
      where.push(`q.status IN (${BLOCKED_STATUSES.map(() => '?').join(',')})`);
      params.push(...BLOCKED_STATUSES);
    } else if (status === 'permitted') {
      where.push(`q.status NOT IN (${BLOCKED_STATUSES.map(() => '?').join(',')})`);
      params.push(...BLOCKED_STATUSES);
    } else {
      where.push(`q.status = ?`);
      params.push(status);
    }
  }
  if (type) {
    where.push(`q.type = ?`);
    params.push(type);
  }
  if (from !== null && from !== undefined && from !== '') {
    where.push(`q.timestamp >= ?`);
    params.push(Number(from));
  }
  if (to !== null && to !== undefined && to !== '') {
    where.push(`q.timestamp <= ?`);
    params.push(Number(to));
  }

  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const totalRow = db.prepare(`SELECT COUNT(*) AS cnt FROM query_log q ${whereSql}`).get(...params);
  const safeLimit = Math.min(Math.max(Number(limit) || 100, 1), 1000);
  const safeOffset = Math.max(Number(offset) || 0, 0);

  const rows = db.prepare(`
    SELECT q.*,
           COALESCE(NULLIF(d.custom_hostname, ''), NULLIF(d.hostname, ''), '') AS client_name,
           d.id AS device_id,
           d.mac AS client_mac,
           d.type AS client_type,
           a.comment AS adlist_comment,
           a.address AS adlist_address
    FROM query_log q
    LEFT JOIN lan_devices d ON (d.ip = q.client_ip OR d.ipv6 = q.client_ip)
    LEFT JOIN adlist a ON a.id = q.adlist_id
    ${whereSql}
    ORDER BY q.timestamp DESC, q.id DESC
    LIMIT ? OFFSET ?
  `).all(...params, safeLimit, safeOffset);

  return {
    total: Number(totalRow?.cnt || 0),
    queries: rows.map((r) => ({ ...r, blocked: isBlockedStatus(r.status) }))
  };
}

function clearQueries() {
  getDb().prepare(`DELETE FROM query_log`).run();
}

function pruneOldQueries(maxDbDays) {
  const days = Number(maxDbDays);
  if (!Number.isFinite(days) || days <= 0) return 0;
  const cutoff = Date.now() - days * 86400 * 1000;
  const res = getDb().prepare(`DELETE FROM query_log WHERE timestamp < ?`).run(cutoff);
  return Number(res.changes);
}

function getStatsSummary({ hours = 24 } = {}) {
  const db = getDb();
  const since = Date.now() - hours * 3600 * 1000;
  const blockedListSql = BLOCKED_STATUSES.map(() => '?').join(',');

  const qRow = db.prepare(`
    SELECT
      COUNT(*) AS total_queries,
      SUM(CASE WHEN status IN (${blockedListSql}) THEN 1 ELSE 0 END) AS blocked_queries,
      SUM(CASE WHEN status = 'CACHED' THEN 1 ELSE 0 END) AS cached_queries,
      SUM(CASE WHEN status IN ('FORWARDED','ALLOWLIST','REGEX_ALLOW','ANTIGRAVITY') THEN 1 ELSE 0 END) AS forwarded_queries,
      COUNT(DISTINCT domain) AS unique_domains,
      COUNT(DISTINCT client_ip) AS unique_clients
    FROM query_log
    WHERE timestamp >= ?
  `).get(...BLOCKED_STATUSES, since);

  const totalQueries = Number(qRow?.total_queries || 0);
  const blockedQueries = Number(qRow?.blocked_queries || 0);
  const percentBlocked = totalQueries > 0 ? Number(((blockedQueries / totalQueries) * 100).toFixed(1)) : 0;

  const gravRow = db.prepare(`SELECT COUNT(DISTINCT domain) AS cnt FROM gravity`).get();
  const antiRow = db.prepare(`SELECT COUNT(DISTINCT domain) AS cnt FROM antigravity`).get();
  const adlistRow = db.prepare(`SELECT COUNT(*) AS cnt FROM adlist WHERE enabled = 1`).get();
  const allowRulesRow = db.prepare(`SELECT COUNT(*) AS cnt FROM domainlist WHERE enabled = 1 AND type IN (0,2)`).get();
  const denyRulesRow = db.prepare(`SELECT COUNT(*) AS cnt FROM domainlist WHERE enabled = 1 AND type IN (1,3)`).get();
  const groupRow = db.prepare(`SELECT COUNT(*) AS cnt FROM "group" WHERE enabled = 1`).get();
  const clientRow = db.prepare(`SELECT COUNT(*) AS cnt FROM client`).get();

  const settings = getSettings();
  const offlineCutoff = Date.now() - (Number(settings.lan.offlineMinutes || 60) * 60 * 1000);
  const lanRow = db.prepare(`
    SELECT
      COUNT(*) AS total_devices,
      SUM(CASE WHEN last_seen >= ? THEN 1 ELSE 0 END) AS online_devices,
      SUM(CASE WHEN expected = 1 THEN 1 ELSE 0 END) AS expected_devices,
      SUM(CASE WHEN expected = 0 AND last_seen >= ? THEN 1 ELSE 0 END) AS unexpected_online,
      SUM(CASE WHEN expected = 1 AND last_seen < ? THEN 1 ELSE 0 END) AS missing_expected
    FROM lan_devices
  `).get(offlineCutoff, offlineCutoff, offlineCutoff);

  let blockingEnabled = Boolean(settings.blocking?.enabled);
  const disabledUntil = settings.blocking?.disabledUntil || null;
  let remainingSeconds = 0;
  if (!blockingEnabled && disabledUntil) {
    const diff = Math.ceil((disabledUntil - Date.now()) / 1000);
    if (diff <= 0) {
      blockingEnabled = true;
      patchSettings({ blocking: { enabled: true, disabledUntil: null } });
    } else {
      remainingSeconds = diff;
    }
  }

  return {
    total_queries: totalQueries,
    blocked_queries: blockedQueries,
    percent_blocked: percentBlocked,
    cached_queries: Number(qRow?.cached_queries || 0),
    forwarded_queries: Number(qRow?.forwarded_queries || 0),
    unique_domains: Number(qRow?.unique_domains || 0),
    unique_clients: Number(qRow?.unique_clients || 0),
    domains_being_blocked: Number(gravRow?.cnt || 0),
    antigravity_domains: Number(antiRow?.cnt || 0),
    enabled_lists: Number(adlistRow?.cnt || 0),
    allow_rules: Number(allowRulesRow?.cnt || 0),
    deny_rules: Number(denyRulesRow?.cnt || 0),
    enabled_groups: Number(groupRow?.cnt || 0),
    configured_clients: Number(clientRow?.cnt || 0),
    blocking: {
      enabled: blockingEnabled,
      disabledUntil: blockingEnabled ? null : disabledUntil,
      remainingSeconds
    },
    lan: {
      total_devices: Number(lanRow?.total_devices || 0),
      online_devices: Number(lanRow?.online_devices || 0),
      expected_devices: Number(lanRow?.expected_devices || 0),
      unexpected_online: Number(lanRow?.unexpected_online || 0),
      missing_expected: Number(lanRow?.missing_expected || 0)
    }
  };
}

function getStatsOvertime({ hours = 24, bucketMinutes = 10 } = {}) {
  const db = getDb();
  const bucketMs = Math.max(1, Number(bucketMinutes) || 10) * 60 * 1000;
  const now = Date.now();
  const endBucket = Math.floor(now / bucketMs) * bucketMs;
  const totalBuckets = Math.max(1, Math.floor((hours * 3600 * 1000) / bucketMs));
  const startBucket = endBucket - (totalBuckets - 1) * bucketMs;

  const blockedListSql = BLOCKED_STATUSES.map(() => '?').join(',');
  const rows = db.prepare(`
    SELECT
      (CAST(timestamp / ? AS INTEGER) * ?) AS bucket,
      COUNT(*) AS total,
      SUM(CASE WHEN status IN (${blockedListSql}) THEN 1 ELSE 0 END) AS blocked,
      SUM(CASE WHEN status = 'CACHED' THEN 1 ELSE 0 END) AS cached
    FROM query_log
    WHERE timestamp >= ?
    GROUP BY bucket
    ORDER BY bucket ASC
  `).all(bucketMs, bucketMs, ...BLOCKED_STATUSES, startBucket);

  const byBucket = new Map();
  for (const r of rows) {
    byBucket.set(Number(r.bucket), r);
  }

  const buckets = [];
  for (let ts = startBucket; ts <= endBucket; ts += bucketMs) {
    const r = byBucket.get(ts);
    const total = Number(r?.total || 0);
    const blocked = Number(r?.blocked || 0);
    const cached = Number(r?.cached || 0);
    buckets.push({
      timestamp: ts,
      total,
      blocked,
      cached,
      permitted: Math.max(0, total - blocked)
    });
  }
  return buckets;
}

function getStatsTop({ hours = 24, limit = 10 } = {}) {
  const db = getDb();
  const since = Date.now() - hours * 3600 * 1000;
  const lim = Math.min(Math.max(Number(limit) || 10, 1), 50);
  const blockedListSql = BLOCKED_STATUSES.map(() => '?').join(',');

  const topPermitted = db.prepare(`
    SELECT domain, COUNT(*) AS count
    FROM query_log
    WHERE timestamp >= ? AND status NOT IN (${blockedListSql}) AND domain != ''
    GROUP BY domain
    ORDER BY count DESC
    LIMIT ?
  `).all(since, ...BLOCKED_STATUSES, lim).map((r) => ({ domain: r.domain, count: Number(r.count) }));

  const topBlocked = db.prepare(`
    SELECT domain, COUNT(*) AS count, MAX(status) AS status
    FROM query_log
    WHERE timestamp >= ? AND status IN (${blockedListSql}) AND domain != ''
    GROUP BY domain
    ORDER BY count DESC
    LIMIT ?
  `).all(since, ...BLOCKED_STATUSES, lim).map((r) => ({ domain: r.domain, count: Number(r.count), status: r.status }));

  const topClients = db.prepare(`
    SELECT q.client_ip,
           COUNT(*) AS total,
           SUM(CASE WHEN q.status IN (${blockedListSql}) THEN 1 ELSE 0 END) AS blocked,
           d.id AS device_id,
           COALESCE(NULLIF(d.custom_hostname, ''), NULLIF(d.hostname, ''), '') AS name,
           COALESCE(d.mac, '') AS mac,
           COALESCE(d.vendor, '') AS vendor,
           COALESCE(d.type, '') AS device_type
    FROM query_log q
    LEFT JOIN lan_devices d ON (d.ip = q.client_ip OR d.ipv6 = q.client_ip)
    WHERE q.timestamp >= ?
    GROUP BY q.client_ip
    ORDER BY total DESC
    LIMIT ?
  `).all(...BLOCKED_STATUSES, since, lim).map((r) => ({
    client_ip: r.client_ip,
    total: Number(r.total),
    blocked: Number(r.blocked),
    device_id: r.device_id || null,
    name: r.name || '',
    mac: r.mac || '',
    vendor: r.vendor || '',
    device_type: r.device_type || ''
  }));

  return { topPermitted, topBlocked, topClients };
}

function getStatsTypes({ hours = 24 } = {}) {
  const since = Date.now() - hours * 3600 * 1000;
  return getDb().prepare(`
    SELECT type, COUNT(*) AS count
    FROM query_log
    WHERE timestamp >= ?
    GROUP BY type
    ORDER BY count DESC
  `).all(since).map((r) => ({ type: r.type, count: Number(r.count) }));
}

function getStatsUpstreams({ hours = 24 } = {}) {
  const since = Date.now() - hours * 3600 * 1000;
  return getDb().prepare(`
    SELECT CASE
             WHEN status = 'CACHED' THEN 'Cache'
             WHEN status IN (${BLOCKED_STATUSES.map(() => '?').join(',')}) THEN 'Blocked (Sinkhole)'
             WHEN status = 'LOCAL_DNS' THEN 'Local DNS'
             WHEN upstream != '' THEN upstream
             ELSE 'Other'
           END AS destination,
           COUNT(*) AS count
    FROM query_log
    WHERE timestamp >= ?
    GROUP BY destination
    ORDER BY count DESC
  `).all(...BLOCKED_STATUSES, since).map((r) => ({ destination: r.destination, count: Number(r.count) }));
}

/* ===========================
 * LAN Orangutan Devices, Groups, Locations, Snapshots, Webhooks
 * =========================== */

function cleanHostnameLabel(raw) {
  return String(raw || '').trim().replace(/\.(local|lan)\.?$/i, '').trim();
}

function isGibberishDeviceName(raw) {
  const s = cleanHostnameLabel(raw);
  if (!s) return true;
  if (s.startsWith('_')) return true;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return true;
  if (/^android[_-][0-9a-z]{6,}$/i.test(s)) return true;
  if (/^chromecast[-_a-z0-9]*-[0-9a-f]{12,}$/i.test(s)) return true;
  if (/^[0-9a-f]{12,}$/i.test(s)) return true;
  return false;
}

function pickBestHostname(existingHost, incomingHost) {
  const incClean = cleanHostnameLabel(incomingHost);
  const exClean = cleanHostnameLabel(existingHost);
  if (incClean && !isGibberishDeviceName(incClean)) {
    // Prefer friendly name over empty or gibberish, or upgrade when existing is gibberish
    if (!exClean || isGibberishDeviceName(exClean)) return incClean;
    return incClean;
  }
  if (exClean && !isGibberishDeviceName(exClean)) return exClean;
  return exClean || incClean || '';
}

function parseDeviceRow(r) {
  if (!r) return null;
  let risks = [];
  let openPorts = [];
  let addressHistory = [];
  let mdnsServices = [];
  try { risks = JSON.parse(r.risks_json || '[]'); } catch { risks = []; }
  try { openPorts = JSON.parse(r.open_ports_json || '[]'); } catch { openPorts = []; }
  try { addressHistory = JSON.parse(r.address_history_json || '[]'); } catch { addressHistory = []; }
  try { mdnsServices = JSON.parse(r.mdns_services_json || '[]'); } catch { mdnsServices = []; }

  const cleanHost = cleanHostnameLabel(r.hostname);
  const friendlyHost = !isGibberishDeviceName(cleanHost) ? cleanHost : '';
  const displayName = r.custom_hostname || friendlyHost || r.vendor || r.ip;

  return {
    id: r.id,
    ip: r.ip,
    ipv6: r.ipv6 || '',
    mac: r.mac || '',
    hostname: r.hostname || '',
    custom_hostname: r.custom_hostname || '',
    display_name: displayName,
    vendor: r.vendor || '',
    type: r.type || '',
    custom_type: Boolean(r.custom_type),
    web_ui: Boolean(r.web_ui),
    risks,
    open_ports: openPorts,
    mdns_services: mdnsServices,
    label: r.label || '',
    notes: r.notes || '',
    group: r.lan_group || '',
    location: r.location || '',
    expected: Boolean(r.expected),
    custom_dns: r.custom_dns || '',
    bypass_pihole: Boolean(r.bypass_pihole),
    first_seen: r.first_seen,
    last_seen: r.last_seen,
    response_time: r.response_time,
    address_history: addressHistory,
    source: r.source || 'arp'
  };
}

function listLanDevicesRaw() {
  return getDb().prepare(`SELECT * FROM lan_devices ORDER BY last_seen DESC, ip ASC`).all().map(parseDeviceRow);
}

function getLanDeviceById(id) {
  const row = getDb().prepare(`SELECT * FROM lan_devices WHERE id = ?`).get(Number(id));
  return parseDeviceRow(row);
}

function getLanDeviceByIp(ip) {
  const row = getDb().prepare(`SELECT * FROM lan_devices WHERE ip = ? OR ipv6 = ?`).get(String(ip), String(ip));
  return parseDeviceRow(row);
}

function getLanDeviceByMac(mac) {
  if (!mac) return null;
  const row = getDb().prepare(`SELECT * FROM lan_devices WHERE lower(mac) = lower(?) LIMIT 1`).get(String(mac));
  return parseDeviceRow(row);
}

function upsertLanDevice(info) {
  const db = getDb();
  const now = info.last_seen || Date.now();
  const ip = String(info.ip || '').trim();
  if (!ip) throw new Error('Device IP is required');
  const mac = String(info.mac || '').trim().toUpperCase();

  let existing = mac ? getLanDeviceByMac(mac) : null;
  if (!existing) {
    existing = getLanDeviceByIp(ip);
  }

  if (!existing) {
    const res = db.prepare(`
      INSERT INTO lan_devices (
        ip, ipv6, mac, hostname, custom_hostname, vendor, type, custom_type,
        web_ui, risks_json, open_ports_json, label, notes, lan_group, location,
        expected, first_seen, last_seen, response_time, address_history_json, source
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      ip,
      String(info.ipv6 || ''),
      mac,
      String(info.hostname || ''),
      String(info.custom_hostname || ''),
      String(info.vendor || ''),
      String(info.type || ''),
      boolInt(info.custom_type),
      boolInt(info.web_ui),
      JSON.stringify(info.risks || []),
      JSON.stringify(info.open_ports || []),
      String(info.label || ''),
      String(info.notes || ''),
      String(info.group || ''),
      String(info.location || ''),
      boolInt(info.expected),
      info.first_seen || now,
      now,
      nullable(info.response_time),
      JSON.stringify(info.address_history || []),
      String(info.source || 'scan')
    );
    return getLanDeviceById(Number(res.lastInsertRowid));
  }

  // Merge scan data while preserving ALL user-curated metadata
  const addressHistory = [...existing.address_history];
  let nextIp = existing.ip;
  let nextCustomHostname = existing.custom_hostname || '';
  let nextLabel = existing.label || '';
  let nextNotes = existing.notes || '';
  let nextGroup = existing.group || '';
  let nextLocation = existing.location || '';
  let nextExpected = existing.expected;
  let nextCustomType = existing.custom_type;
  let nextCustomDns = existing.custom_dns || '';
  let nextBypassPihole = existing.bypass_pihole;
  let mergedType = existing.type;

  if (ip !== existing.ip && !ip.includes(':')) {
    // Device moved to a new IPv4 address (matched by MAC)
    if (!addressHistory.some((h) => h.ip === existing.ip && Math.abs(h.changed_at - now) < 5000)) {
      addressHistory.push({ ip: existing.ip, changed_at: now });
    }
    // Preserve any user metadata from a colliding row at the target IP before removing it
    const colliding = db.prepare(`SELECT * FROM lan_devices WHERE ip = ? AND id != ?`).get(ip, existing.id);
    if (colliding) {
      const col = parseDeviceRow(colliding);
      if (!nextCustomHostname && col.custom_hostname) nextCustomHostname = col.custom_hostname;
      if (!nextLabel && col.label) nextLabel = col.label;
      if (!nextNotes && col.notes) nextNotes = col.notes;
      if (!nextGroup && col.group) nextGroup = col.group;
      if (!nextLocation && col.location) nextLocation = col.location;
      if (!nextExpected && col.expected) nextExpected = true;
      if (!nextCustomType && col.custom_type) {
        nextCustomType = true;
        mergedType = col.type;
      }
      if (!nextCustomDns && col.custom_dns) nextCustomDns = col.custom_dns;
      if (!nextBypassPihole && col.bypass_pihole) nextBypassPihole = true;
      db.prepare(`DELETE FROM lan_devices WHERE id = ?`).run(col.id);
    }
    nextIp = ip;
  }

  const nextIpv6 = info.ipv6 || existing.ipv6;
  const nextMac = mac || existing.mac;
  const nextHostname = pickBestHostname(existing.hostname, info.hostname);
  const nextVendor = info.vendor || existing.vendor;
  const nextType = nextCustomType ? mergedType : (info.type || mergedType);
  const nextWebUi = info.web_ui !== undefined ? Boolean(info.web_ui) : existing.web_ui;
  const nextRisks = info.risks !== undefined ? info.risks : existing.risks;
  const nextPorts = info.open_ports !== undefined ? info.open_ports : existing.open_ports;
  const nextRtt = info.response_time !== undefined && info.response_time !== null ? info.response_time : existing.response_time;

  db.prepare(`
    UPDATE lan_devices SET
      ip = ?, ipv6 = ?, mac = ?, hostname = ?, custom_hostname = ?, vendor = ?, type = ?, custom_type = ?,
      label = ?, notes = ?, lan_group = ?, location = ?, expected = ?, custom_dns = ?, bypass_pihole = ?,
      web_ui = ?, risks_json = ?, open_ports_json = ?, last_seen = ?,
      response_time = ?, address_history_json = ?, source = ?
    WHERE id = ?
  `).run(
    nextIp,
    nextIpv6,
    nextMac,
    nextHostname,
    nextCustomHostname,
    nextVendor,
    nextType,
    boolInt(nextCustomType),
    nextLabel,
    nextNotes,
    nextGroup,
    nextLocation,
    boolInt(nextExpected),
    nextCustomDns,
    boolInt(nextBypassPihole),
    boolInt(nextWebUi),
    JSON.stringify(nextRisks),
    JSON.stringify(nextPorts),
    now,
    nullable(nextRtt),
    JSON.stringify(addressHistory.slice(-25)),
    String(info.source || existing.source || 'scan'),
    existing.id
  );

  return getLanDeviceById(existing.id);
}

function updateLanDevice(id, patch = {}) {
  const existing = getLanDeviceById(id);
  if (!existing) return null;

  const nextCustomHostname = patch.custom_hostname !== undefined ? String(patch.custom_hostname).trim() : existing.custom_hostname;
  let nextType = existing.type;
  let nextCustomType = existing.custom_type;
  if (patch.type !== undefined) {
    nextType = String(patch.type).trim();
    nextCustomType = patch.custom_type !== undefined ? Boolean(patch.custom_type) : Boolean(nextType);
  } else if (patch.custom_type !== undefined) {
    nextCustomType = Boolean(patch.custom_type);
  }

  const nextLabel = patch.label !== undefined ? String(patch.label).trim() : existing.label;
  const nextNotes = patch.notes !== undefined ? String(patch.notes) : existing.notes;
  const nextGroup = patch.group !== undefined ? String(patch.group).trim() : existing.group;
  const nextLocation = patch.location !== undefined ? String(patch.location).trim() : existing.location;
  const nextExpected = patch.expected !== undefined ? Boolean(patch.expected) : existing.expected;
  const nextCustomDns = patch.custom_dns !== undefined ? String(patch.custom_dns).trim() : existing.custom_dns;
  const nextBypassPihole = patch.bypass_pihole !== undefined ? Boolean(patch.bypass_pihole) : existing.bypass_pihole;

  if (nextCustomDns) {
    const servers = nextCustomDns.split(/[,\s]+/).filter(Boolean);
    for (const s of servers) {
      if (!/^[0-9a-fA-F.:]+(?:#\d{1,5})?$/.test(s)) {
        throw new Error(`Invalid custom DNS server IP: ${s}`);
      }
    }
  }

  getDb().prepare(`
    UPDATE lan_devices SET
      custom_hostname = ?, type = ?, custom_type = ?, label = ?, notes = ?,
      lan_group = ?, location = ?, expected = ?, custom_dns = ?, bypass_pihole = ?
    WHERE id = ?
  `).run(
    nextCustomHostname,
    nextType,
    boolInt(nextCustomType),
    nextLabel,
    nextNotes,
    nextGroup,
    nextLocation,
    boolInt(nextExpected),
    nextCustomDns,
    boolInt(nextBypassPihole),
    Number(id)
  );
  return getLanDeviceById(id);
}

function deleteLanDevice(id) {
  const res = getDb().prepare(`DELETE FROM lan_devices WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

function markAllDevicesExpected(expected = true) {
  const res = getDb().prepare(`UPDATE lan_devices SET expected = ?`).run(boolInt(expected));
  return Number(res.changes);
}

function getDeviceDnsMetrics24h() {
  const db = getDb();
  const since = Date.now() - 24 * 3600 * 1000;
  const blockedListSql = BLOCKED_STATUSES.map(() => '?').join(',');

  const rows = db.prepare(`
    SELECT
      client_ip,
      COUNT(*) AS total_queries_24h,
      SUM(CASE WHEN status IN (${blockedListSql}) THEN 1 ELSE 0 END) AS blocked_queries_24h,
      MAX(timestamp) AS last_query_at
    FROM query_log
    WHERE timestamp >= ?
    GROUP BY client_ip
  `).all(...BLOCKED_STATUSES, since);

  // Also grab most recent queried domain per client_ip
  const latestRows = db.prepare(`
    SELECT q.client_ip, q.domain, q.status, q.timestamp
    FROM query_log q
    INNER JOIN (
      SELECT client_ip, MAX(id) AS max_id
      FROM query_log
      WHERE timestamp >= ?
      GROUP BY client_ip
    ) latest ON q.id = latest.max_id
  `).all(since);

  const latestMap = new Map();
  for (const l of latestRows) {
    latestMap.set(l.client_ip, l);
  }

  const metricsMap = new Map();
  for (const r of rows) {
    const total = Number(r.total_queries_24h || 0);
    const blocked = Number(r.blocked_queries_24h || 0);
    const latest = latestMap.get(r.client_ip);
    metricsMap.set(r.client_ip, {
      total_queries_24h: total,
      blocked_queries_24h: blocked,
      block_percent_24h: total > 0 ? Number(((blocked / total) * 100).toFixed(1)) : 0,
      last_query_domain: latest ? latest.domain : '',
      last_query_status: latest ? latest.status : '',
      last_query_at: Number(r.last_query_at || 0)
    });
  }
  return metricsMap;
}

function buildIpFilter(ips) {
  const clean = [...new Set((ips || []).filter(Boolean))];
  if (clean.length === 0) return { clause: '1 = 0', params: [] };
  return {
    clause: `q.client_ip IN (${clean.map(() => '?').join(',')})`,
    params: clean
  };
}

function getDeviceQueries(ips, { status = 'all', search = '', limit = 100, offset = 0 } = {}) {
  const db = getDb();
  const ipFilter = buildIpFilter(ips);
  const where = [ipFilter.clause];
  const params = [...ipFilter.params];

  if (status === 'blocked') {
    where.push(`q.status IN (${BLOCKED_STATUSES.map(() => '?').join(',')})`);
    params.push(...BLOCKED_STATUSES);
  } else if (status === 'permitted') {
    where.push(`q.status NOT IN (${BLOCKED_STATUSES.map(() => '?').join(',')})`);
    params.push(...BLOCKED_STATUSES);
  }

  if (search) {
    where.push(`(q.domain LIKE ? OR q.cname_domain LIKE ? OR q.rule_source LIKE ?)`);
    const pat = `%${search}%`;
    params.push(pat, pat, pat);
  }

  const whereSql = `WHERE ${where.join(' AND ')}`;
  const totalRow = db.prepare(`SELECT COUNT(*) AS cnt FROM query_log q ${whereSql}`).get(...params);
  const safeLimit = Math.min(Math.max(Number(limit) || 100, 1), 500);
  const safeOffset = Math.max(Number(offset) || 0, 0);

  const rows = db.prepare(`
    SELECT q.*, a.comment AS adlist_comment, a.address AS adlist_address
    FROM query_log q
    LEFT JOIN adlist a ON a.id = q.adlist_id
    ${whereSql}
    ORDER BY q.timestamp DESC, q.id DESC
    LIMIT ? OFFSET ?
  `).all(...params, safeLimit, safeOffset);

  return {
    total: Number(totalRow?.cnt || 0),
    queries: rows.map((r) => ({ ...r, blocked: isBlockedStatus(r.status) }))
  };
}

function getDeviceBlockedDomains(ips, { hours = 168, limit = 100 } = {}) {
  const db = getDb();
  const since = Date.now() - hours * 3600 * 1000;
  const ipFilter = buildIpFilter(ips);
  const blockedListSql = BLOCKED_STATUSES.map(() => '?').join(',');
  const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);

  const rows = db.prepare(`
    SELECT q.domain,
           COUNT(*) AS hits,
           MAX(q.timestamp) AS last_seen,
           MAX(q.status) AS status,
           MAX(q.rule_source) AS rule_source,
           MAX(q.adlist_id) AS adlist_id,
           MAX(COALESCE(NULLIF(a.comment, ''), a.address, '')) AS adlist_name
    FROM query_log q
    LEFT JOIN adlist a ON a.id = q.adlist_id
    WHERE ${ipFilter.clause}
      AND q.timestamp >= ?
      AND q.status IN (${blockedListSql})
      AND q.domain != ''
    GROUP BY q.domain
    ORDER BY hits DESC, last_seen DESC
    LIMIT ?
  `).all(...ipFilter.params, since, ...BLOCKED_STATUSES, lim);

  return rows.map((r) => ({
    domain: r.domain,
    hits: Number(r.hits),
    last_seen: Number(r.last_seen),
    status: r.status,
    rule_source: r.rule_source || '',
    adlist_id: r.adlist_id || null,
    adlist_name: r.adlist_name || ''
  }));
}

function getDeviceTopDomains(ips, { hours = 24, limit = 25 } = {}) {
  const db = getDb();
  const since = Date.now() - hours * 3600 * 1000;
  const ipFilter = buildIpFilter(ips);
  const blockedListSql = BLOCKED_STATUSES.map(() => '?').join(',');
  const lim = Math.min(Math.max(Number(limit) || 25, 1), 100);

  const topDomains = db.prepare(`
    SELECT q.domain,
           COUNT(*) AS hits,
           MAX(q.timestamp) AS last_seen
    FROM query_log q
    WHERE ${ipFilter.clause}
      AND q.timestamp >= ?
      AND q.status NOT IN (${blockedListSql})
      AND q.domain != ''
    GROUP BY q.domain
    ORDER BY hits DESC, last_seen DESC
    LIMIT ?
  `).all(...ipFilter.params, since, ...BLOCKED_STATUSES, lim).map((r) => ({
    domain: r.domain,
    hits: Number(r.hits),
    last_seen: Number(r.last_seen)
  }));

  const hourMs = 3600 * 1000;
  const endHour = Math.floor(Date.now() / hourMs) * hourMs;
  const startHour = endHour - 23 * hourMs;
  const hourlyRows = db.prepare(`
    SELECT (CAST(q.timestamp / ? AS INTEGER) * ?) AS bucket,
           COUNT(*) AS total,
           SUM(CASE WHEN q.status IN (${blockedListSql}) THEN 1 ELSE 0 END) AS blocked
    FROM query_log q
    WHERE ${ipFilter.clause} AND q.timestamp >= ?
    GROUP BY bucket
    ORDER BY bucket ASC
  `).all(hourMs, hourMs, ...BLOCKED_STATUSES, ...ipFilter.params, startHour);

  const byHour = new Map();
  for (const r of hourlyRows) byHour.set(Number(r.bucket), r);
  const hourlyActivity = [];
  for (let ts = startHour; ts <= endHour; ts += hourMs) {
    const r = byHour.get(ts);
    const total = Number(r?.total || 0);
    const blocked = Number(r?.blocked || 0);
    hourlyActivity.push({ timestamp: ts, total, blocked, permitted: Math.max(0, total - blocked) });
  }

  return { topDomains, hourlyActivity };
}

/* LAN Groups & Locations */
function listLanGroups() {
  return getDb().prepare(`SELECT * FROM lan_groups ORDER BY name ASC`).all();
}
function upsertLanGroup({ name, color = '#0ea5e9', description = '' }) {
  const clean = String(name || '').trim();
  if (!clean) throw new Error('Group name is required');
  getDb().prepare(`INSERT INTO lan_groups (name, color, description) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET color = excluded.color, description = excluded.description`)
    .run(clean, String(color || '#0ea5e9'), String(description || ''));
  return getDb().prepare(`SELECT * FROM lan_groups WHERE name = ?`).get(clean);
}
function deleteLanGroup(name) {
  const clean = String(name || '').trim();
  const res = getDb().prepare(`DELETE FROM lan_groups WHERE name = ?`).run(clean);
  getDb().prepare(`UPDATE lan_devices SET lan_group = '' WHERE lan_group = ?`).run(clean);
  return Number(res.changes) > 0;
}

function listLanLocations() {
  return getDb().prepare(`SELECT * FROM lan_locations ORDER BY name ASC`).all();
}
function upsertLanLocation({ name, description = '' }) {
  const clean = String(name || '').trim();
  if (!clean) throw new Error('Location name is required');
  getDb().prepare(`INSERT INTO lan_locations (name, description) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET description = excluded.description`)
    .run(clean, String(description || ''));
  return getDb().prepare(`SELECT * FROM lan_locations WHERE name = ?`).get(clean);
}
function deleteLanLocation(name) {
  const clean = String(name || '').trim();
  const res = getDb().prepare(`DELETE FROM lan_locations WHERE name = ?`).run(clean);
  getDb().prepare(`UPDATE lan_devices SET location = '' WHERE location = ?`).run(clean);
  return Number(res.changes) > 0;
}

/* Snapshots */
function listSnapshots() {
  return getDb().prepare(`SELECT id, name, created_at, device_count FROM lan_snapshots ORDER BY created_at DESC`).all();
}
function getSnapshot(id) {
  const r = getDb().prepare(`SELECT * FROM lan_snapshots WHERE id = ?`).get(String(id));
  if (!r) return null;
  let devices = [];
  try { devices = JSON.parse(r.devices_json || '[]'); } catch { devices = []; }
  return { id: r.id, name: r.name, created_at: r.created_at, device_count: r.device_count, devices };
}
function insertSnapshot({ id, name, created_at, devices }) {
  const snapId = id || crypto.randomUUID();
  const ts = created_at || Date.now();
  const devs = Array.isArray(devices) ? devices : [];
  getDb().prepare(`INSERT INTO lan_snapshots (id, name, created_at, device_count, devices_json) VALUES (?, ?, ?, ?, ?)`)
    .run(snapId, String(name || `Snapshot ${new Date(ts).toISOString().slice(0, 16)}`), ts, devs.length, JSON.stringify(devs));
  return getSnapshot(snapId);
}
function deleteSnapshot(id) {
  const res = getDb().prepare(`DELETE FROM lan_snapshots WHERE id = ?`).run(String(id));
  return Number(res.changes) > 0;
}

/* Webhooks */
function listWebhooks() {
  return getDb().prepare(`SELECT * FROM webhooks ORDER BY name ASC`).all().map((r) => ({
    id: r.id,
    name: r.name,
    url: r.url,
    events: JSON.parse(r.events_json || '[]'),
    enabled: Boolean(r.enabled),
    last_result: r.last_result_json ? JSON.parse(r.last_result_json) : null
  }));
}
function getWebhookById(id) {
  const r = getDb().prepare(`SELECT * FROM webhooks WHERE id = ?`).get(String(id));
  if (!r) return null;
  return {
    id: r.id,
    name: r.name,
    url: r.url,
    events: JSON.parse(r.events_json || '[]'),
    enabled: Boolean(r.enabled),
    last_result: r.last_result_json ? JSON.parse(r.last_result_json) : null
  };
}
function createWebhook({ name, url, events = [], enabled = true }) {
  const id = crypto.randomUUID();
  getDb().prepare(`INSERT INTO webhooks (id, name, url, events_json, enabled) VALUES (?, ?, ?, ?, ?)`)
    .run(id, String(name || 'Webhook'), String(url || '').trim(), JSON.stringify(events), boolInt(enabled));
  return getWebhookById(id);
}
function updateWebhook(id, patch = {}) {
  const existing = getWebhookById(id);
  if (!existing) return null;
  const name = patch.name !== undefined ? String(patch.name) : existing.name;
  const url = patch.url !== undefined ? String(patch.url).trim() : existing.url;
  const events = Array.isArray(patch.events) ? patch.events : existing.events;
  const enabled = patch.enabled !== undefined ? Boolean(patch.enabled) : existing.enabled;
  const lastResult = patch.last_result !== undefined ? patch.last_result : existing.last_result;
  getDb().prepare(`UPDATE webhooks SET name = ?, url = ?, events_json = ?, enabled = ?, last_result_json = ? WHERE id = ?`)
    .run(name, url, JSON.stringify(events), boolInt(enabled), lastResult ? JSON.stringify(lastResult) : null, String(id));
  return getWebhookById(id);
}
function deleteWebhook(id) {
  const res = getDb().prepare(`DELETE FROM webhooks WHERE id = ?`).run(String(id));
  return Number(res.changes) > 0;
}

/* ===========================
 * Service / App Blockers, Schedules, SafeSearch
 * =========================== */

function listServiceBlocks(groupId = null) {
  const db = getDb();
  if (groupId !== null && groupId !== undefined && groupId !== '') {
    return db.prepare(`SELECT service_id, group_id, enabled FROM service_blocks WHERE group_id = ?`).all(Number(groupId))
      .map((r) => ({ service_id: r.service_id, group_id: r.group_id, enabled: Boolean(r.enabled) }));
  }
  return db.prepare(`SELECT service_id, group_id, enabled FROM service_blocks`).all()
    .map((r) => ({ service_id: r.service_id, group_id: r.group_id, enabled: Boolean(r.enabled) }));
}

function setServiceBlock({ service_id, group_id = 0, enabled = true }) {
  const cleanId = String(service_id || '').trim().toLowerCase();
  if (!cleanId) throw new Error('service_id is required');
  const gid = Number(group_id) || 0;
  if (enabled) {
    getDb().prepare(`INSERT INTO service_blocks (service_id, group_id, enabled) VALUES (?, ?, 1) ON CONFLICT(service_id, group_id) DO UPDATE SET enabled = 1`)
      .run(cleanId, gid);
  } else {
    getDb().prepare(`DELETE FROM service_blocks WHERE service_id = ? AND group_id = ?`).run(cleanId, gid);
  }
  return { service_id: cleanId, group_id: gid, enabled: Boolean(enabled) };
}

function getBlockedServiceIdsForGroups(groupIds) {
  if (!groupIds || groupIds.length === 0) return [];
  const ph = groupIds.map(() => '?').join(',');
  return getDb().prepare(`SELECT DISTINCT service_id FROM service_blocks WHERE enabled = 1 AND group_id IN (${ph})`).all(...groupIds)
    .map((r) => r.service_id);
}

function parseScheduleRow(r) {
  if (!r) return null;
  let days = [0, 1, 2, 3, 4, 5, 6];
  let serviceIds = [];
  try { days = JSON.parse(r.days_json || '[0,1,2,3,4,5,6]'); } catch { /* default */ }
  try { serviceIds = JSON.parse(r.service_ids_json || '[]'); } catch { /* default */ }
  return {
    id: r.id,
    name: r.name,
    group_id: r.group_id,
    days,
    start_time: r.start_time,
    end_time: r.end_time,
    mode: r.mode,
    service_ids: serviceIds,
    enabled: Boolean(r.enabled),
    comment: r.comment || ''
  };
}

function listSchedules() {
  return getDb().prepare(`SELECT * FROM dns_schedules ORDER BY id ASC`).all().map(parseScheduleRow);
}

function getScheduleById(id) {
  return parseScheduleRow(getDb().prepare(`SELECT * FROM dns_schedules WHERE id = ?`).get(Number(id)));
}

function createSchedule({ name, group_id = 0, days = [0, 1, 2, 3, 4, 5, 6], start_time = '21:00', end_time = '07:00', mode = 'services', service_ids = [], enabled = true, comment = '' }) {
  const cleanName = String(name || '').trim();
  if (!cleanName) throw new Error('Schedule name is required');
  if (!/^\d{2}:\d{2}$/.test(start_time) || !/^\d{2}:\d{2}$/.test(end_time)) {
    throw new Error('Start and end times must be in HH:MM format');
  }
  const cleanMode = mode === 'block_all' ? 'block_all' : 'services';
  const res = getDb().prepare(`
    INSERT INTO dns_schedules (name, group_id, days_json, start_time, end_time, mode, service_ids_json, enabled, comment)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    cleanName,
    Number(group_id) || 0,
    JSON.stringify(Array.isArray(days) ? days.map(Number) : [0, 1, 2, 3, 4, 5, 6]),
    start_time,
    end_time,
    cleanMode,
    JSON.stringify(Array.isArray(service_ids) ? service_ids.map(String) : []),
    boolInt(enabled),
    String(comment || '')
  );
  return getScheduleById(Number(res.lastInsertRowid));
}

function updateSchedule(id, patch = {}) {
  const existing = getScheduleById(id);
  if (!existing) return null;
  const name = patch.name !== undefined ? String(patch.name).trim() : existing.name;
  const group_id = patch.group_id !== undefined ? (Number(patch.group_id) || 0) : existing.group_id;
  const days = Array.isArray(patch.days) ? patch.days.map(Number) : existing.days;
  const start_time = patch.start_time !== undefined ? String(patch.start_time) : existing.start_time;
  const end_time = patch.end_time !== undefined ? String(patch.end_time) : existing.end_time;
  const mode = patch.mode !== undefined ? (patch.mode === 'block_all' ? 'block_all' : 'services') : existing.mode;
  const service_ids = Array.isArray(patch.service_ids) ? patch.service_ids.map(String) : existing.service_ids;
  const enabled = patch.enabled !== undefined ? Boolean(patch.enabled) : existing.enabled;
  const comment = patch.comment !== undefined ? String(patch.comment) : existing.comment;

  getDb().prepare(`
    UPDATE dns_schedules SET name = ?, group_id = ?, days_json = ?, start_time = ?, end_time = ?, mode = ?, service_ids_json = ?, enabled = ?, comment = ?
    WHERE id = ?
  `).run(name, group_id, JSON.stringify(days), start_time, end_time, mode, JSON.stringify(service_ids), boolInt(enabled), comment, Number(id));
  return getScheduleById(id);
}

function deleteSchedule(id) {
  const res = getDb().prepare(`DELETE FROM dns_schedules WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

function listSafeSearchRules() {
  return getDb().prepare(`SELECT * FROM safesearch_rules ORDER BY group_id ASC`).all().map((r) => ({
    group_id: r.group_id,
    google: Boolean(r.google),
    bing: Boolean(r.bing),
    duckduckgo: Boolean(r.duckduckgo),
    pixabay: Boolean(r.pixabay),
    youtube_mode: r.youtube_mode || 'off'
  }));
}

function getSafeSearchRuleForGroups(groupIds) {
  if (!groupIds || groupIds.length === 0) return null;
  const ph = groupIds.map(() => '?').join(',');
  const rows = getDb().prepare(`SELECT * FROM safesearch_rules WHERE group_id IN (${ph})`).all(...groupIds);
  if (rows.length === 0) return null;
  // Combine strictest setting across client's groups
  const merged = { google: false, bing: false, duckduckgo: false, pixabay: false, youtube_mode: 'off' };
  for (const r of rows) {
    if (r.google) merged.google = true;
    if (r.bing) merged.bing = true;
    if (r.duckduckgo) merged.duckduckgo = true;
    if (r.pixabay) merged.pixabay = true;
    if (r.youtube_mode === 'strict') merged.youtube_mode = 'strict';
    else if (r.youtube_mode === 'moderate' && merged.youtube_mode === 'off') merged.youtube_mode = 'moderate';
  }
  return merged;
}

function upsertSafeSearchRule({ group_id = 0, google = false, bing = false, duckduckgo = false, pixabay = false, youtube_mode = 'off' }) {
  const gid = Number(group_id) || 0;
  const yt = ['strict', 'moderate'].includes(youtube_mode) ? youtube_mode : 'off';
  getDb().prepare(`
    INSERT INTO safesearch_rules (group_id, google, bing, duckduckgo, pixabay, youtube_mode)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(group_id) DO UPDATE SET
      google = excluded.google,
      bing = excluded.bing,
      duckduckgo = excluded.duckduckgo,
      pixabay = excluded.pixabay,
      youtube_mode = excluded.youtube_mode
  `).run(gid, boolInt(google), boolInt(bing), boolInt(duckduckgo), boolInt(pixabay), yt);
  return { group_id: gid, google: Boolean(google), bing: Boolean(bing), duckduckgo: Boolean(duckduckgo), pixabay: Boolean(pixabay), youtube_mode: yt };
}

/* ===========================
 * Uptime & Latency Monitor
 * =========================== */

function listUptimeTargets() {
  return getDb().prepare(`SELECT * FROM uptime_targets ORDER BY kind DESC, id ASC`).all().map((r) => ({
    ...r,
    probe_type: r.probe_type === 'tcp' ? 'tcp' : 'ping',
    port: r.port !== null && r.port !== undefined ? Number(r.port) : null,
    enabled: Boolean(r.enabled),
    last_alive: r.last_alive === null ? null : Boolean(r.last_alive)
  }));
}

function getUptimeTargetById(id) {
  const r = getDb().prepare(`SELECT * FROM uptime_targets WHERE id = ?`).get(Number(id));
  if (!r) return null;
  return {
    ...r,
    probe_type: r.probe_type === 'tcp' ? 'tcp' : 'ping',
    port: r.port !== null && r.port !== undefined ? Number(r.port) : null,
    enabled: Boolean(r.enabled),
    last_alive: r.last_alive === null ? null : Boolean(r.last_alive)
  };
}

function createUptimeTarget({ name, host, kind = 'lan', probe_type = 'ping', port = null, enabled = true }) {
  const cleanHost = String(host || '').trim();
  if (!cleanHost) throw new Error('Target host/IP is required');
  if (!/^[a-zA-Z0-9.:_-]+$/.test(cleanHost)) throw new Error('Invalid target host/IP');
  const cleanName = String(name || cleanHost).trim();
  const cleanKind = kind === 'wan' ? 'wan' : 'lan';
  const cleanProbe = probe_type === 'tcp' ? 'tcp' : 'ping';
  let cleanPort = null;
  if (cleanProbe === 'tcp') {
    const pNum = Number(port);
    if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) {
      throw new Error('Valid TCP port (1-65535) is required for TCP service monitoring');
    }
    cleanPort = pNum;
  }
  const res = getDb().prepare(`INSERT INTO uptime_targets (name, host, kind, probe_type, port, enabled) VALUES (?, ?, ?, ?, ?, ?)`)
    .run(cleanName, cleanHost, cleanKind, cleanProbe, cleanPort, boolInt(enabled));
  return getUptimeTargetById(Number(res.lastInsertRowid));
}

function deleteUptimeTarget(id) {
  const res = getDb().prepare(`DELETE FROM uptime_targets WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

function recordUptimeSample(targetId, { alive, rtt_ms = null, packet_loss = 0, timestamp = Date.now() }) {
  const db = getDb();
  db.prepare(`INSERT INTO uptime_samples (target_id, timestamp, alive, rtt_ms, packet_loss) VALUES (?, ?, ?, ?, ?)`)
    .run(Number(targetId), timestamp, boolInt(alive), nullable(rtt_ms), Number(packet_loss || 0));
  db.prepare(`UPDATE uptime_targets SET last_alive = ?, last_rtt_ms = ?, last_loss = ?, last_checked = ? WHERE id = ?`)
    .run(boolInt(alive), nullable(rtt_ms), Number(packet_loss || 0), timestamp, Number(targetId));
}

function getUptimeHistory(targetId, hours = 24) {
  const since = Date.now() - hours * 3600 * 1000;
  const samples = getDb().prepare(`
    SELECT timestamp, alive, rtt_ms, packet_loss
    FROM uptime_samples
    WHERE target_id = ? AND timestamp >= ?
    ORDER BY timestamp ASC
    LIMIT 500
  `).all(Number(targetId), since).map((s) => ({ ...s, alive: Boolean(s.alive) }));

  const total = samples.length;
  const up = samples.filter((s) => s.alive).length;
  const rtts = samples.map((s) => s.rtt_ms).filter((v) => v !== null && v !== undefined && Number.isFinite(Number(v)));
  const avgRtt = rtts.length ? Number((rtts.reduce((a, b) => a + b, 0) / rtts.length).toFixed(2)) : null;

  return {
    uptime_percent: total > 0 ? Number(((up / total) * 100).toFixed(2)) : null,
    avg_rtt_ms: avgRtt,
    sample_count: total,
    samples
  };
}

function pruneOldUptimeSamples(retentionDays = 7) {
  const cutoff = Date.now() - Math.max(1, Number(retentionDays || 7)) * 86400 * 1000;
  const res = getDb().prepare(`DELETE FROM uptime_samples WHERE timestamp < ?`).run(cutoff);
  return Number(res.changes);
}

/* ===========================
 * DNS Bypass Events & mDNS Device Enrichment
 * =========================== */

function recordBypassEvent({ client_ip, domain, action = 'DETECTED', timestamp = Date.now() }) {
  getDb().prepare(`INSERT INTO dns_bypass_events (timestamp, client_ip, domain, action) VALUES (?, ?, ?, ?)`)
    .run(timestamp, String(client_ip || ''), String(domain || ''), String(action || 'DETECTED'));
}

function listBypassEvents(hours = 24, limit = 100) {
  const since = Date.now() - hours * 3600 * 1000;
  const rows = getDb().prepare(`
    SELECT e.client_ip,
           e.domain,
           e.action,
           COUNT(*) AS hits,
           MAX(e.timestamp) AS last_seen,
           d.id AS device_id,
           COALESCE(NULLIF(d.custom_hostname, ''), NULLIF(d.hostname, ''), '') AS device_name
    FROM dns_bypass_events e
    LEFT JOIN lan_devices d ON (d.ip = e.client_ip OR d.ipv6 = e.client_ip)
    WHERE e.timestamp >= ?
    GROUP BY e.client_ip, e.domain, e.action
    ORDER BY last_seen DESC
    LIMIT ?
  `).all(since, Math.min(Math.max(Number(limit) || 100, 1), 500));
  return rows.map((r) => ({ ...r, hits: Number(r.hits) }));
}

function clearBypassEvents() {
  getDb().prepare(`DELETE FROM dns_bypass_events`).run();
}

function mergeDeviceMdnsServices(ip, services = [], hostname = '') {
  const dev = getLanDeviceByIp(ip);
  if (!dev) return null;
  const merged = [...new Set([...(dev.mdns_services || []), ...(services || [])])].slice(0, 30);
  const nextHost = pickBestHostname(dev.hostname, hostname);
  getDb().prepare(`UPDATE lan_devices SET mdns_services_json = ?, hostname = ?, last_seen = ? WHERE id = ?`)
    .run(JSON.stringify(merged), nextHost, Date.now(), dev.id);
  return getLanDeviceById(dev.id);
}

/* ===========================
 * Speedtest.net Results
 * =========================== */

function recordSpeedtest(entry) {
  const res = getDb().prepare(`
    INSERT INTO speedtest_results (
      timestamp, download_mbps, upload_mbps, ping_ms, isp, external_ip,
      server_name, server_location, server_id, trigger, status, error
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    entry.timestamp || Date.now(),
    Number(entry.download_mbps || 0),
    Number(entry.upload_mbps || 0),
    nullable(entry.ping_ms),
    String(entry.isp || ''),
    String(entry.external_ip || ''),
    String(entry.server_name || ''),
    String(entry.server_location || ''),
    String(entry.server_id || ''),
    String(entry.trigger || 'manual'),
    String(entry.status || 'ok'),
    String(entry.error || '')
  );
  return getDb().prepare(`SELECT * FROM speedtest_results WHERE id = ?`).get(Number(res.lastInsertRowid));
}

function listSpeedtests(limit = 100) {
  const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);
  return getDb().prepare(`SELECT * FROM speedtest_results ORDER BY timestamp DESC, id DESC LIMIT ?`).all(lim);
}

function deleteSpeedtest(id) {
  const res = getDb().prepare(`DELETE FROM speedtest_results WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

function clearSpeedtests() {
  getDb().prepare(`DELETE FROM speedtest_results`).run();
}

/* ===========================
 * HTTP / SSL Monitors
 * =========================== */

function listHttpMonitors() {
  return getDb().prepare(`SELECT * FROM http_monitors ORDER BY id ASC`).all().map((r) => ({
    ...r,
    enabled: Boolean(r.enabled),
    last_ok: r.last_ok === null ? null : Boolean(r.last_ok)
  }));
}

function getHttpMonitorById(id) {
  const r = getDb().prepare(`SELECT * FROM http_monitors WHERE id = ?`).get(Number(id));
  if (!r) return null;
  return { ...r, enabled: Boolean(r.enabled), last_ok: r.last_ok === null ? null : Boolean(r.last_ok) };
}

function createHttpMonitor({ name, url, alert_days = 14, enabled = true }) {
  const cleanUrl = String(url || '').trim();
  const parsed = new URL(cleanUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Monitor URL must use http:// or https://');
  }
  const cleanName = String(name || parsed.host).trim();
  const res = getDb().prepare(`INSERT INTO http_monitors (name, url, alert_days, enabled) VALUES (?, ?, ?, ?)`)
    .run(cleanName, cleanUrl, Math.max(1, Number(alert_days) || 14), boolInt(enabled));
  return getHttpMonitorById(Number(res.lastInsertRowid));
}

function updateHttpMonitorResult(id, res) {
  getDb().prepare(`
    UPDATE http_monitors SET
      last_status = ?, last_ok = ?, last_rtt_ms = ?,
      ssl_valid_to = ?, ssl_days_left = ?, ssl_issuer = ?,
      last_error = ?, last_checked = ?
    WHERE id = ?
  `).run(
    nullable(res.status),
    boolInt(res.ok),
    nullable(res.rtt_ms),
    nullable(res.ssl_valid_to),
    nullable(res.ssl_days_left),
    String(res.ssl_issuer || ''),
    String(res.error || ''),
    res.checked_at || Date.now(),
    Number(id)
  );
  return getHttpMonitorById(id);
}

function deleteHttpMonitor(id) {
  const res = getDb().prepare(`DELETE FROM http_monitors WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

/* ===========================
 * SNMP Targets
 * =========================== */

function parseSnmpRow(r) {
  if (!r) return null;
  let interfaces = [];
  try { interfaces = JSON.parse(r.interfaces_json || '[]'); } catch { interfaces = []; }
  return { ...r, enabled: Boolean(r.enabled), interfaces };
}

function listSnmpTargets() {
  return getDb().prepare(`SELECT * FROM snmp_targets ORDER BY id ASC`).all().map(parseSnmpRow);
}

function getSnmpTargetById(id) {
  return parseSnmpRow(getDb().prepare(`SELECT * FROM snmp_targets WHERE id = ?`).get(Number(id)));
}

function createSnmpTarget({ name, host, port = 161, community = 'public', version = '2c', enabled = true }) {
  const cleanHost = String(host || '').trim();
  if (!cleanHost || !/^[a-zA-Z0-9.:_-]+$/.test(cleanHost)) throw new Error('Valid SNMP host/IP is required');
  const cleanVer = ['1', '2c'].includes(String(version)) ? String(version) : '2c';
  const res = getDb().prepare(`INSERT INTO snmp_targets (name, host, port, community, version, enabled) VALUES (?, ?, ?, ?, ?, ?)`)
    .run(String(name || cleanHost).trim(), cleanHost, Number(port) || 161, String(community || 'public'), cleanVer, boolInt(enabled));
  return getSnmpTargetById(Number(res.lastInsertRowid));
}

function updateSnmpTargetPoll(id, poll) {
  getDb().prepare(`
    UPDATE snmp_targets SET
      sys_name = ?, sys_uptime = ?, interfaces_json = ?,
      last_in_octets = ?, last_out_octets = ?, last_in_mbps = ?, last_out_mbps = ?,
      last_error = ?, last_checked = ?
    WHERE id = ?
  `).run(
    String(poll.sys_name || ''),
    String(poll.sys_uptime || ''),
    JSON.stringify(poll.interfaces || []),
    nullable(poll.last_in_octets),
    nullable(poll.last_out_octets),
    Number(poll.last_in_mbps || 0),
    Number(poll.last_out_mbps || 0),
    String(poll.error || ''),
    poll.checked_at || Date.now(),
    Number(id)
  );
  return getSnmpTargetById(id);
}

function deleteSnmpTarget(id) {
  const res = getDb().prepare(`DELETE FROM snmp_targets WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

/* ===========================
 * Dynamic DNS (DDNS)
 * =========================== */

function listDdnsConfigs() {
  return getDb().prepare(`SELECT * FROM ddns_configs ORDER BY id ASC`).all().map((r) => ({
    ...r,
    enabled: Boolean(r.enabled)
  }));
}

function getDdnsConfigById(id) {
  const r = getDb().prepare(`SELECT * FROM ddns_configs WHERE id = ?`).get(Number(id));
  return r ? { ...r, enabled: Boolean(r.enabled) } : null;
}

function createDdnsConfig({ name, provider = 'duckdns', hostname, token_or_key = '', zone_id = '', record_id = '', custom_url = '', enabled = true }) {
  const cleanHost = String(hostname || '').trim();
  if (!cleanHost) throw new Error('Hostname is required');
  const cleanProv = ['duckdns', 'cloudflare', 'custom'].includes(provider) ? provider : 'duckdns';
  const res = getDb().prepare(`
    INSERT INTO ddns_configs (name, provider, hostname, token_or_key, zone_id, record_id, custom_url, enabled)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(String(name || cleanHost).trim(), cleanProv, cleanHost, String(token_or_key || ''), String(zone_id || ''), String(record_id || ''), String(custom_url || ''), boolInt(enabled));
  return getDdnsConfigById(Number(res.lastInsertRowid));
}

function updateDdnsStatus(id, { last_ip, last_status, last_updated = Date.now() }) {
  getDb().prepare(`UPDATE ddns_configs SET last_ip = ?, last_status = ?, last_updated = ? WHERE id = ?`)
    .run(String(last_ip || ''), String(last_status || ''), last_updated, Number(id));
  return getDdnsConfigById(id);
}

function deleteDdnsConfig(id) {
  const res = getDb().prepare(`DELETE FROM ddns_configs WHERE id = ?`).run(Number(id));
  return Number(res.changes) > 0;
}

/* ===========================
 * Newly Observed Domains & Audit Log
 * =========================== */

function recordObservedDomain({ domain, client_ip, entropy = 0, suspicious = false, reason = '' }) {
  const db = getDb();
  const clean = String(domain || '').toLowerCase();
  if (!clean) return false;
  const now = Date.now();
  const existing = db.prepare(`SELECT domain FROM newly_observed_domains WHERE domain = ?`).get(clean);
  if (existing) {
    db.prepare(`UPDATE newly_observed_domains SET last_seen = ?, hits = hits + 1 WHERE domain = ?`).run(now, clean);
    return false;
  }
  db.prepare(`
    INSERT INTO newly_observed_domains (domain, first_seen, last_seen, client_ip, hits, entropy, suspicious, reason)
    VALUES (?, ?, ?, ?, 1, ?, ?, ?)
  `).run(clean, now, now, String(client_ip || ''), Number(entropy || 0), boolInt(suspicious), String(reason || ''));
  return true;
}

function listObservedDomains({ suspiciousOnly = false, limit = 150 } = {}) {
  const sql = suspiciousOnly
    ? `SELECT * FROM newly_observed_domains WHERE suspicious = 1 ORDER BY first_seen DESC LIMIT ?`
    : `SELECT * FROM newly_observed_domains ORDER BY first_seen DESC LIMIT ?`;
  return getDb().prepare(sql).all(Math.min(Math.max(Number(limit) || 150, 1), 500)).map((r) => ({
    ...r,
    suspicious: Boolean(r.suspicious)
  }));
}

function clearObservedDomains() {
  getDb().prepare(`DELETE FROM newly_observed_domains`).run();
}

function recordAudit({ actor = 'system', action, target = '', details = '', ip = '' }) {
  getDb().prepare(`INSERT INTO audit_log (timestamp, actor, action, target, details, ip) VALUES (?, ?, ?, ?, ?, ?)`)
    .run(Date.now(), String(actor || 'system'), String(action || ''), String(target || ''), String(details || ''), String(ip || ''));
}

function listAuditLog(limit = 200) {
  return getDb().prepare(`SELECT * FROM audit_log ORDER BY timestamp DESC, id DESC LIMIT ?`)
    .all(Math.min(Math.max(Number(limit) || 200, 1), 1000));
}

const DEFAULT_NOTIF_PREFS = {
  device_connected: true,
  device_new: true,
  device_offline: false,
  device_ip_changed: true,
  uptime_alert: true,
  ssl_alert: true,
  threat_domain: true,
  remote_login: true,
  container_alert: true,
  wan_incident: true,
  host_alert: true,
  web_toast: true,
  push_enabled: true
};

const NOTIF_CATALOG = [
  { key: 'device_connected', label: 'Device Connected / Reconnected', desc: 'Real-time alert when a known or offline device connects to your network' },
  { key: 'device_new', label: 'New / Unknown Device Joined', desc: 'Real-time alert when a brand-new MAC/IP joins your LAN for the first time' },
  { key: 'device_offline', label: 'Expected Device Went Offline', desc: 'Alert when an expected device disconnects from your network' },
  { key: 'device_ip_changed', label: 'Device IP Address Changed', desc: 'Alert when a device receives a different IP address' },
  { key: 'uptime_alert', label: 'Latency & Uptime Alerts', desc: 'Alert when WAN, Router, or LAN uptime targets go DOWN or recover UP' },
  { key: 'ssl_alert', label: 'HTTP / SSL Certificate Alerts', desc: 'Alert when a monitored website goes down or its SSL cert nears expiry' },
  { key: 'threat_domain', label: 'Suspicious / Threat Domain', desc: 'Alert when a high-entropy DGA or suspicious domain is queried' },
  { key: 'remote_login', label: 'Remote Login & App Access', desc: 'Alert when a user logs in via Web UI or Android App' },
  { key: 'container_alert', label: 'Docker Container Health Alerts', desc: 'Alert when a Docker container stops, crashes, or becomes unhealthy' },
  { key: 'wan_incident', label: 'WAN Outage & IP Change Alerts', desc: 'Alert when internet drops, recovers, or your public WAN IP changes' },
  { key: 'host_alert', label: 'Server Low Disk & High Temp Alerts', desc: 'Alert when server disk usage exceeds 85% or CPU temp exceeds 85°C' },
  { key: 'web_toast', label: 'Web UI Live Popups', desc: 'Show instant toast notifications in the Web interface' },
  { key: 'push_enabled', label: 'Push to Android App', desc: 'Push live notifications to your LQUID8 Network Client Android app' }
];

function insertNotification({ event_type, severity = 'info', title, message, meta = {}, created_at = Date.now() }) {
  const conn = getDb();
  const res = conn.prepare(`
    INSERT INTO notifications (event_type, severity, title, message, meta_json, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(
    String(event_type || 'system'),
    String(severity || 'info'),
    String(title || 'Notification'),
    String(message || ''),
    JSON.stringify(meta || {}),
    Number(created_at) || Date.now()
  );
  // Keep latest 500 notifications
  conn.prepare(`DELETE FROM notifications WHERE id NOT IN (SELECT id FROM notifications ORDER BY id DESC LIMIT 500)`).run();
  return {
    id: Number(res.lastInsertRowid),
    event_type: String(event_type || 'system'),
    severity: String(severity || 'info'),
    title: String(title || 'Notification'),
    message: String(message || ''),
    meta: meta || {},
    created_at: Number(created_at) || Date.now()
  };
}

function listNotifications({ limit = 60, allowedTypes = null } = {}) {
  const lim = Math.min(Math.max(Number(limit) || 60, 1), 200);
  const rows = getDb().prepare(`SELECT * FROM notifications ORDER BY id DESC LIMIT ?`).all(lim * 2);
  const parsed = rows.map((r) => {
    let meta = {};
    try { meta = JSON.parse(r.meta_json || '{}'); } catch { meta = {}; }
    return {
      id: r.id,
      event_type: r.event_type,
      severity: r.severity,
      title: r.title,
      message: r.message,
      meta,
      created_at: r.created_at
    };
  });
  const filtered = Array.isArray(allowedTypes)
    ? parsed.filter((n) => n.event_type === 'test' || allowedTypes.includes(n.event_type))
    : parsed;
  return filtered.slice(0, lim);
}

function getUserNotificationPrefs(userId) {
  const uid = String(userId ?? '0');
  const row = getDb().prepare(`SELECT prefs_json, last_read_id FROM user_notification_prefs WHERE user_id = ?`).get(uid);
  let stored = {};
  if (row?.prefs_json) {
    try { stored = JSON.parse(row.prefs_json); } catch { stored = {}; }
  }
  const prefs = { ...DEFAULT_NOTIF_PREFS };
  for (const k of Object.keys(DEFAULT_NOTIF_PREFS)) {
    if (stored[k] !== undefined) prefs[k] = Boolean(stored[k]);
  }
  return { prefs, last_read_id: Number(row?.last_read_id || 0) };
}

function saveUserNotificationPrefs(userId, patch) {
  const uid = String(userId ?? '0');
  const cur = getUserNotificationPrefs(uid);
  const next = { ...cur.prefs };
  for (const k of Object.keys(DEFAULT_NOTIF_PREFS)) {
    if (patch && patch[k] !== undefined) next[k] = Boolean(patch[k]);
  }
  getDb().prepare(`
    INSERT INTO user_notification_prefs (user_id, prefs_json, last_read_id, updated_at)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(user_id) DO UPDATE SET prefs_json = excluded.prefs_json, updated_at = excluded.updated_at
  `).run(uid, JSON.stringify(next), cur.last_read_id, Date.now());
  return { prefs: next, last_read_id: cur.last_read_id };
}

function markNotificationsRead(userId, lastReadId = null) {
  const uid = String(userId ?? '0');
  const cur = getUserNotificationPrefs(uid);
  const maxRow = getDb().prepare(`SELECT COALESCE(MAX(id), 0) AS mx FROM notifications`).get();
  const nextRead = lastReadId !== null && lastReadId !== undefined ? Math.max(cur.last_read_id, Number(lastReadId) || 0) : Number(maxRow?.mx || 0);
  getDb().prepare(`
    INSERT INTO user_notification_prefs (user_id, prefs_json, last_read_id, updated_at)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(user_id) DO UPDATE SET last_read_id = excluded.last_read_id, updated_at = excluded.updated_at
  `).run(uid, JSON.stringify(cur.prefs), nextRead, Date.now());
  return nextRead;
}

/* ===========================
 * WAN Outage & ISP Incident Timeline
 * =========================== */

function openWanIncident({ target_host = '1.1.1.1', kind = 'outage', summary = '', traceroute = '', public_ip = '', started_at = Date.now(), ended_at = null }) {
  const durationSec = ended_at ? Math.max(0, Math.round((Number(ended_at) - Number(started_at)) / 1000)) : null;
  const res = getDb().prepare(`
    INSERT INTO wan_incidents (started_at, ended_at, duration_sec, target_host, kind, summary, traceroute, public_ip)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    Number(started_at) || Date.now(),
    nullable(ended_at),
    nullable(durationSec),
    String(target_host || '1.1.1.1'),
    String(kind || 'outage'),
    String(summary || ''),
    String(traceroute || ''),
    String(public_ip || '')
  );
  return getDb().prepare(`SELECT * FROM wan_incidents WHERE id = ?`).get(Number(res.lastInsertRowid));
}

function getOpenWanOutage() {
  return getDb().prepare(`SELECT * FROM wan_incidents WHERE kind = 'outage' AND ended_at IS NULL ORDER BY id DESC LIMIT 1`).get() || null;
}

function closeWanIncident(id, ended_at = Date.now(), summaryPatch = null) {
  const row = getDb().prepare(`SELECT * FROM wan_incidents WHERE id = ?`).get(Number(id));
  if (!row) return null;
  const end = Number(ended_at) || Date.now();
  const durationSec = Math.max(1, Math.round((end - Number(row.started_at)) / 1000));
  getDb().prepare(`UPDATE wan_incidents SET ended_at = ?, duration_sec = ?, summary = ? WHERE id = ?`)
    .run(end, durationSec, summaryPatch !== null ? String(summaryPatch) : row.summary, row.id);
  return getDb().prepare(`SELECT * FROM wan_incidents WHERE id = ?`).get(row.id);
}

function listWanIncidents(limit = 100) {
  const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);
  return getDb().prepare(`SELECT * FROM wan_incidents ORDER BY started_at DESC, id DESC LIMIT ?`).all(lim);
}

function clearWanIncidents() {
  getDb().prepare(`DELETE FROM wan_incidents`).run();
}

module.exports = {
  DEFAULT_SETTINGS,
  BLOCKED_STATUSES,
  isBlockedStatus,
  initDb,
  getDb,
  closeDb,
  getPaths,
  runTransaction,
  boolInt,
  nullable,
  getSettings,
  patchSettings,
  listGroups,
  createGroup,
  getGroupById,
  updateGroup,
  deleteGroup,
  listClients,
  getClientById,
  getClientByIdentifier,
  createClient,
  updateClient,
  deleteClient,
  listDomains,
  getDomainById,
  domainToWildcardRegex,
  createDomainRule,
  updateDomainRule,
  deleteDomainRule,
  listAdlists,
  getAdlistById,
  createAdlist,
  updateAdlist,
  deleteAdlist,
  listLocalDns,
  createLocalDns,
  updateLocalDns,
  deleteLocalDns,
  listLocalCnames,
  createLocalCname,
  updateLocalCname,
  deleteLocalCname,
  listDhcpStaticLeases,
  createDhcpStaticLease,
  updateDhcpStaticLease,
  deleteDhcpStaticLease,
  addDiagnostic,
  listDiagnostics,
  resolveDiagnostic,
  deleteDiagnostic,
  logQuery,
  getQueries,
  clearQueries,
  pruneOldQueries,
  getStatsSummary,
  getStatsOvertime,
  getStatsTop,
  getStatsTypes,
  getStatsUpstreams,
  listLanDevicesRaw,
  getLanDeviceById,
  getLanDeviceByIp,
  getLanDeviceByMac,
  upsertLanDevice,
  updateLanDevice,
  deleteLanDevice,
  markAllDevicesExpected,
  getDeviceDnsMetrics24h,
  getDeviceQueries,
  getDeviceBlockedDomains,
  getDeviceTopDomains,
  listLanGroups,
  upsertLanGroup,
  deleteLanGroup,
  listLanLocations,
  upsertLanLocation,
  deleteLanLocation,
  listSnapshots,
  getSnapshot,
  insertSnapshot,
  deleteSnapshot,
  listWebhooks,
  getWebhookById,
  createWebhook,
  updateWebhook,
  deleteWebhook,
  listServiceBlocks,
  setServiceBlock,
  getBlockedServiceIdsForGroups,
  listSchedules,
  getScheduleById,
  createSchedule,
  updateSchedule,
  deleteSchedule,
  listSafeSearchRules,
  getSafeSearchRuleForGroups,
  upsertSafeSearchRule,
  listUptimeTargets,
  getUptimeTargetById,
  createUptimeTarget,
  deleteUptimeTarget,
  recordUptimeSample,
  getUptimeHistory,
  pruneOldUptimeSamples,
  recordBypassEvent,
  listBypassEvents,
  clearBypassEvents,
  mergeDeviceMdnsServices,
  recordSpeedtest,
  listSpeedtests,
  deleteSpeedtest,
  clearSpeedtests,
  listHttpMonitors,
  getHttpMonitorById,
  createHttpMonitor,
  updateHttpMonitorResult,
  deleteHttpMonitor,
  listSnmpTargets,
  getSnmpTargetById,
  createSnmpTarget,
  updateSnmpTargetPoll,
  deleteSnmpTarget,
  listDdnsConfigs,
  getDdnsConfigById,
  createDdnsConfig,
  updateDdnsStatus,
  deleteDdnsConfig,
  recordObservedDomain,
  listObservedDomains,
  clearObservedDomains,
  recordAudit,
  listAuditLog,
  DEFAULT_NOTIF_PREFS,
  NOTIF_CATALOG,
  insertNotification,
  listNotifications,
  getUserNotificationPrefs,
  saveUserNotificationPrefs,
  markNotificationsRead,
  openWanIncident,
  getOpenWanOutage,
  closeWanIncident,
  listWanIncidents,
  clearWanIncidents
};
