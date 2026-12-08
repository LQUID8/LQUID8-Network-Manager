'use strict';

const db = require('./db');

function exportTeleporter() {
  const settings = db.getSettings();
  const snapshotsMeta = db.listSnapshots();
  const snapshots = snapshotsMeta.map((m) => db.getSnapshot(m.id)).filter(Boolean);

  return {
    app: 'LQUID8 Network Manager',
    version: 1,
    exportedAt: new Date().toISOString(),
    sections: {
      groups: db.listGroups(),
      clients: db.listClients(),
      domains: db.listDomains(),
      adlists: db.listAdlists(),
      localDns: db.listLocalDns(),
      localCnames: db.listLocalCnames(),
      dhcpStaticLeases: db.listDhcpStaticLeases(),
      settings,
      lanDevices: db.listLanDevicesRaw(),
      lanGroups: db.listLanGroups(),
      lanLocations: db.listLanLocations(),
      lanSnapshots: snapshots,
      webhooks: db.listWebhooks()
    }
  };
}

function importTeleporter(payload, options = {}) {
  if (!payload || typeof payload !== 'object' || !payload.sections || typeof payload.sections !== 'object') {
    throw new Error('Invalid Teleporter backup payload');
  }

  const sections = payload.sections;
  const wanted = Array.isArray(options.sections) && options.sections.length > 0
    ? new Set(options.sections)
    : null;
  const clearExisting = Boolean(options.clearExisting);
  const want = (name) => !wanted || wanted.has(name);

  const summary = {
    groups: 0,
    clients: 0,
    domains: 0,
    adlists: 0,
    localDns: 0,
    localCnames: 0,
    dhcpStaticLeases: 0,
    lanDevices: 0,
    lanGroups: 0,
    lanLocations: 0,
    lanSnapshots: 0,
    webhooks: 0,
    settingsApplied: false
  };

  const groupIdMap = new Map(); // old group id -> new group id
  groupIdMap.set(0, 0);

  db.runTransaction((conn) => {
    if (clearExisting) {
      if (want('domains')) conn.exec('DELETE FROM domainlist;');
      if (want('adlists')) conn.exec('DELETE FROM adlist; DELETE FROM gravity; DELETE FROM antigravity;');
      if (want('clients')) conn.exec('DELETE FROM client;');
      if (want('groups')) conn.exec('DELETE FROM "group" WHERE id != 0;');
      if (want('localDns')) conn.exec('DELETE FROM local_dns;');
      if (want('localCnames')) conn.exec('DELETE FROM local_cname;');
      if (want('dhcpStaticLeases')) conn.exec('DELETE FROM dhcp_static_leases;');
      if (want('lanDevices')) conn.exec('DELETE FROM lan_devices;');
      if (want('lanGroups')) conn.exec('DELETE FROM lan_groups;');
      if (want('lanLocations')) conn.exec('DELETE FROM lan_locations;');
      if (want('lanSnapshots')) conn.exec('DELETE FROM lan_snapshots;');
      if (want('webhooks')) conn.exec('DELETE FROM webhooks;');
    }

    // 1. Groups
    if (want('groups') && Array.isArray(sections.groups)) {
      const existingByName = new Map(db.listGroups().map((g) => [g.name.toLowerCase(), g]));
      for (const g of sections.groups) {
        if (Number(g.id) === 0) {
          db.updateGroup(0, { enabled: g.enabled, description: g.description });
          groupIdMap.set(0, 0);
          continue;
        }
        const match = existingByName.get(String(g.name || '').toLowerCase());
        if (match) {
          db.updateGroup(match.id, { enabled: g.enabled, description: g.description });
          groupIdMap.set(Number(g.id), match.id);
        } else if (g.name) {
          const created = db.createGroup({ name: g.name, description: g.description || '', enabled: g.enabled !== false });
          groupIdMap.set(Number(g.id), created.id);
          summary.groups++;
        }
      }
    }

    const remapGroups = (ids) => {
      if (!Array.isArray(ids) || ids.length === 0) return [0];
      return [...new Set(ids.map((id) => groupIdMap.has(Number(id)) ? groupIdMap.get(Number(id)) : 0))];
    };

    // 2. Clients
    if (want('clients') && Array.isArray(sections.clients)) {
      for (const c of sections.clients) {
        if (!c.ip) continue;
        const existing = db.getClientByIdentifier(c.ip);
        if (existing) {
          db.updateClient(existing.id, { comment: c.comment || '', groups: remapGroups(c.groups) });
        } else {
          db.createClient({ ip: c.ip, comment: c.comment || '', groups: remapGroups(c.groups) });
        }
        summary.clients++;
      }
    }

    // 3. Domain Rules
    if (want('domains') && Array.isArray(sections.domains)) {
      for (const d of sections.domains) {
        if (!d.domain) continue;
        const existing = conn.prepare(`SELECT id FROM domainlist WHERE domain = ? AND type = ?`).get(d.domain, Number(d.type));
        if (existing) {
          db.updateDomainRule(existing.id, { enabled: d.enabled !== false, comment: d.comment || '', groups: remapGroups(d.groups) });
        } else {
          db.createDomainRule({ type: Number(d.type), domain: d.domain, enabled: d.enabled !== false, comment: d.comment || '', groups: remapGroups(d.groups) });
        }
        summary.domains++;
      }
    }

    // 4. Adlists
    if (want('adlists') && Array.isArray(sections.adlists)) {
      for (const a of sections.adlists) {
        if (!a.address) continue;
        const listType = Number(a.type) === 1 ? 1 : 0;
        const existing = conn.prepare(`SELECT id FROM adlist WHERE address = ? AND type = ?`).get(a.address, listType);
        if (existing) {
          db.updateAdlist(existing.id, { enabled: a.enabled !== false, comment: a.comment || '', groups: remapGroups(a.groups) });
        } else {
          db.createAdlist({ address: a.address, type: listType, enabled: a.enabled !== false, comment: a.comment || '', groups: remapGroups(a.groups) });
        }
        summary.adlists++;
      }
    }

    // 5. Local DNS
    if (want('localDns') && Array.isArray(sections.localDns)) {
      for (const rec of sections.localDns) {
        if (!rec.domain || !rec.ip) continue;
        const existing = conn.prepare(`SELECT id FROM local_dns WHERE domain = ? AND ip = ?`).get(rec.domain.toLowerCase(), rec.ip);
        if (!existing) {
          db.createLocalDns(rec);
        } else {
          db.updateLocalDns(existing.id, rec);
        }
        summary.localDns++;
      }
    }

    // 6. Local CNAMEs
    if (want('localCnames') && Array.isArray(sections.localCnames)) {
      for (const rec of sections.localCnames) {
        if (!rec.domain || !rec.target) continue;
        const existing = conn.prepare(`SELECT id FROM local_cname WHERE domain = ?`).get(rec.domain.toLowerCase());
        if (!existing) {
          db.createLocalCname(rec);
        } else {
          db.updateLocalCname(existing.id, rec);
        }
        summary.localCnames++;
      }
    }

    // 7. Static DHCP
    if (want('dhcpStaticLeases') && Array.isArray(sections.dhcpStaticLeases)) {
      for (const lease of sections.dhcpStaticLeases) {
        if (!lease.mac || !lease.ip) continue;
        const existing = conn.prepare(`SELECT id FROM dhcp_static_leases WHERE lower(mac) = lower(?) OR ip = ?`).get(lease.mac, lease.ip);
        if (!existing) {
          db.createDhcpStaticLease(lease);
        } else {
          db.updateDhcpStaticLease(existing.id, lease);
        }
        summary.dhcpStaticLeases++;
      }
    }

    // 8. LAN Groups & Locations
    if (want('lanGroups') && Array.isArray(sections.lanGroups)) {
      for (const g of sections.lanGroups) {
        if (g.name) {
          db.upsertLanGroup(g);
          summary.lanGroups++;
        }
      }
    }
    if (want('lanLocations') && Array.isArray(sections.lanLocations)) {
      for (const l of sections.lanLocations) {
        if (l.name) {
          db.upsertLanLocation(l);
          summary.lanLocations++;
        }
      }
    }

    // 9. LAN Devices
    if (want('lanDevices') && Array.isArray(sections.lanDevices)) {
      for (const dev of sections.lanDevices) {
        if (!dev.ip) continue;
        db.upsertLanDevice(dev);
        const saved = db.getLanDeviceByIp(dev.ip);
        if (saved) {
          db.updateLanDevice(saved.id, {
            custom_hostname: dev.custom_hostname || '',
            type: dev.type || '',
            custom_type: Boolean(dev.custom_type),
            label: dev.label || '',
            notes: dev.notes || '',
            group: dev.group || '',
            location: dev.location || '',
            expected: Boolean(dev.expected)
          });
        }
        summary.lanDevices++;
      }
    }

    // 10. Snapshots
    if (want('lanSnapshots') && Array.isArray(sections.lanSnapshots)) {
      for (const s of sections.lanSnapshots) {
        if (!s.id || !Array.isArray(s.devices)) continue;
        if (!db.getSnapshot(s.id)) {
          db.insertSnapshot(s);
          summary.lanSnapshots++;
        }
      }
    }

    // 11. Webhooks
    if (want('webhooks') && Array.isArray(sections.webhooks)) {
      for (const w of sections.webhooks) {
        if (!w.url) continue;
        db.createWebhook({ name: w.name || 'Imported Webhook', url: w.url, events: w.events || ['device.new'], enabled: w.enabled !== false });
        summary.webhooks++;
      }
    }

    // 12. Settings (preserve ui.setupCompleted so admin isn't locked into wizard)
    if (want('settings') && sections.settings && typeof sections.settings === 'object') {
      const curSetup = db.getSettings().ui?.setupCompleted;
      const incoming = { ...sections.settings };
      if (incoming.ui) incoming.ui = { ...incoming.ui, setupCompleted: curSetup ?? true };
      db.patchSettings(incoming);
      summary.settingsApplied = true;
    }
  });

  return summary;
}

module.exports = {
  exportTeleporter,
  importTeleporter
};
