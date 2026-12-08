'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const dgram = require('node:dgram');
const net = require('node:net');
const dnsPacket = require('dns-packet');

const db = require('../server/db');
const auth = require('../server/auth');
const dnsCatalog = require('../server/dnsCatalog');
const gravityEngine = require('../server/gravityEngine');
const dnsEngine = require('../server/dnsEngine');
const lanScanner = require('../server/lanScanner');
const lanSnapshots = require('../server/lanSnapshots');
const webhooks = require('../server/webhooks');
const teleporter = require('../server/teleporter');
const servicesCatalog = require('../server/servicesCatalog');
const networkTools = require('../server/networkTools');
const uptimeMonitor = require('../server/uptimeMonitor');
const passiveDiscovery = require('../server/passiveDiscovery');
const speedtestRunner = require('../server/speedtestRunner');
const toolkitService = require('../server/toolkitService');
const snmpPoller = require('../server/snmpPoller');
const threatMonitor = require('../server/threatMonitor');
const appServer = require('../server/index');

function sendUdpDns(port, name, type = 'A') {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    const query = dnsPacket.encode({
      type: 'query',
      id: Math.floor(Math.random() * 65535),
      flags: dnsPacket.RECURSION_DESIRED,
      questions: [{ type, name }]
    });
    const timer = setTimeout(() => {
      try { sock.close(); } catch { /* ignore */ }
      reject(new Error('DNS UDP test timeout'));
    }, 3000);
    sock.once('message', (msg) => {
      clearTimeout(timer);
      try { sock.close(); } catch { /* ignore */ }
      resolve(dnsPacket.decode(msg));
    });
    sock.send(query, port, '127.0.0.1');
  });
}

function sendTcpDns(port, name, type = 'A') {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port });
    const query = dnsPacket.encode({
      type: 'query',
      id: Math.floor(Math.random() * 65535),
      flags: dnsPacket.RECURSION_DESIRED,
      questions: [{ type, name }]
    });
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('TCP timeout')); }, 3000);
    sock.once('connect', () => {
      const len = Buffer.alloc(2);
      len.writeUInt16BE(query.length, 0);
      sock.write(Buffer.concat([len, query]));
    });
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length >= 2) {
        const msgLen = buf.readUInt16BE(0);
        if (buf.length >= 2 + msgLen) {
          clearTimeout(timer);
          sock.end();
          resolve(dnsPacket.decode(buf.subarray(2, 2 + msgLen)));
        }
      }
    });
    sock.once('error', reject);
  });
}

test('LQUID8 Network Manager Full Test Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lquid8-netmgr-test-'));
  const configDir = path.join(tmpDir, 'config');
  const dataDir = path.join(tmpDir, 'data');

  // Local mock upstream DNS server (for offline deterministic forwarding + CNAME inspection tests)
  const upstreamSock = dgram.createSocket('udp4');
  let upstreamPort = 0;
  await new Promise((resolve) => {
    upstreamSock.on('message', (msg, rinfo) => {
      const req = dnsPacket.decode(msg);
      const q = req.questions[0];
      const qname = q.name.toLowerCase();
      const answers = [];
      if (qname === 'cloaked.example.com') {
        answers.push({ type: 'CNAME', class: 'IN', name: q.name, ttl: 60, data: 'tracker.badads.test' });
        answers.push({ type: 'A', class: 'IN', name: 'tracker.badads.test', ttl: 60, data: '93.184.216.34' });
      } else if (q.type === 'A') {
        answers.push({ type: 'A', class: 'IN', name: q.name, ttl: 60, data: '93.184.216.34' });
      } else if (q.type === 'AAAA') {
        answers.push({ type: 'AAAA', class: 'IN', name: q.name, ttl: 60, data: '2606:2800:220:1:248:1893:25c8:1946' });
      }
      const resp = dnsPacket.encode({
        type: 'response',
        id: req.id,
        flags: dnsPacket.RECURSION_AVAILABLE,
        rcode: 'NOERROR',
        questions: [q],
        answers
      });
      upstreamSock.send(resp, rinfo.port, rinfo.address);
    });
    upstreamSock.bind(0, '127.0.0.1', () => {
      upstreamPort = upstreamSock.address().port;
      resolve();
    });
  });

  t.after(async () => {
    await appServer.stopServer();
    try { upstreamSock.close(); } catch { /* ignore */ }
    db.closeDb();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('1. DB initialization, protected Default group, and GitHub URL normalization', () => {
    db.initDb({ configDir, dataDir, forceReopen: true });
    const groups = db.listGroups();
    assert.equal(groups.length, 1);
    assert.equal(groups[0].id, 0);
    assert.equal(groups[0].name, 'Default');
    assert.throws(() => db.deleteGroup(0), /Cannot delete the Default group/);

    assert.equal(
      dnsCatalog.normalizeBlocklistUrl('https://github.com/StevenBlack/hosts/blob/master/hosts'),
      'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'
    );
    assert.equal(
      dnsCatalog.normalizeBlocklistUrl('github.com/hagezi/dns-blocklists/blob/main/adblock/multi.txt'),
      'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt'
    );
    assert.throws(() => dnsCatalog.normalizeBlocklistUrl('ftp://example.com/list.txt'), /Unsupported URL protocol/);
  });

  await t.test('2. Multi-format blocklist parser (hosts, plain, wildcard, ABP, Antigravity)', () => {
    const sample = `
      # Comment line
      ! Adblock comment
      [Adblock Plus 2.0]
      0.0.0.0 localhost
      0.0.0.0 ads.badsite.com trackers.badsite.com # inline comment
      127.0.0.1 banner.badsite.com
      ||tracker.badads.test^$third-party
      *.wildbad.test
      plainbad.test
      @@||should-be-ignored-in-blocklist.test^
      bad_ip_format 999.999.999.999
      example.com##.ad-banner
    `;
    const parsedBlock = gravityEngine.parseBlocklistText(sample, 0);
    const map = new Map(parsedBlock.entries.map((e) => [e.domain, e.is_abp]));
    assert.equal(map.get('ads.badsite.com'), 0);
    assert.equal(map.get('trackers.badsite.com'), 0);
    assert.equal(map.get('banner.badsite.com'), 0);
    assert.equal(map.get('tracker.badads.test'), 1);
    assert.equal(map.get('wildbad.test'), 1);
    assert.equal(map.get('plainbad.test'), 0);
    assert.equal(map.has('localhost'), false);
    assert.equal(map.has('should-be-ignored-in-blocklist.test'), false);

    const parsedAnti = gravityEngine.parseBlocklistText('@@||trusted-sub.badads.test^\nexact-allow.test', 1);
    const antiMap = new Map(parsedAnti.entries.map((e) => [e.domain, e.is_abp]));
    assert.equal(antiMap.get('trusted-sub.badads.test'), 1);
    assert.equal(antiMap.get('exact-allow.test'), 0);
  });

  await t.test('3. Exact Pi-hole rule precedence and per-Group client isolation', () => {
    const kidsGroup = db.createGroup({ name: 'Kids', description: 'Kids strict filter' });
    db.createClient({ ip: '10.0.0.55', comment: 'Kids Tablet', groups: [kidsGroup.id] });

    // Create a Kids-only exact deny rule
    db.createDomainRule({ type: 1, domain: 'tiktok.com', comment: 'Kids only block', groups: [kidsGroup.id] });

    // Create Default blocklist + antigravity entries directly in DB
    const blkList = db.createAdlist({ address: 'https://raw.githubusercontent.com/test/block/main/list.txt', type: 0, comment: 'Test Blocklist', groups: [0] });
    const allowList = db.createAdlist({ address: 'https://raw.githubusercontent.com/test/allow/main/list.txt', type: 1, comment: 'Test Antigravity', groups: [0] });

    const conn = db.getDb();
    conn.prepare(`INSERT INTO gravity (domain, adlist_id, is_abp) VALUES (?, ?, ?)`).run('tracker.badads.test', blkList.id, 1);
    conn.prepare(`INSERT INTO gravity (domain, adlist_id, is_abp) VALUES (?, ?, ?)`).run('overridden-by-anti.badads.test', blkList.id, 0);
    conn.prepare(`INSERT INTO gravity (domain, adlist_id, is_abp) VALUES (?, ?, ?)`).run('esni-blocked.test', blkList.id, 0);
    conn.prepare(`INSERT INTO antigravity (domain, adlist_id, is_abp) VALUES (?, ?, ?)`).run('overridden-by-anti.badads.test', allowList.id, 0);

    // Exact allowlist overrides gravity
    db.createDomainRule({ type: 0, domain: 'allowed.tracker.badads.test', comment: 'Exact allow override', groups: [0] });
    // Exact denylist overrides antigravity
    db.createDomainRule({ type: 1, domain: 'force-denied.test', comment: 'Exact deny', groups: [0] });
    // Regex allowlist
    db.createDomainRule({ type: 2, domain: '^cdn-safe-[0-9]+\\.tracker\\.badads\\.test$', groups: [0] });
    // Regex denylist
    db.createDomainRule({ type: 3, domain: '^metrics\\..*', groups: [0] });

    const settings = db.getSettings();

    // Group isolation: 10.0.0.55 (Kids) vs 127.0.0.1 (Default)
    assert.equal(dnsEngine.evaluateDomain('tiktok.com', dnsEngine.resolveClientGroups('10.0.0.55'), settings).action, 'BLOCK');
    assert.equal(dnsEngine.evaluateDomain('tiktok.com', dnsEngine.resolveClientGroups('127.0.0.1'), settings).action, 'ALLOW');

    // Exact Allow > ABP Gravity
    const resAllow = dnsEngine.evaluateDomain('allowed.tracker.badads.test', [0], settings);
    assert.equal(resAllow.action, 'ALLOW');
    assert.equal(resAllow.status, 'ALLOWLIST');

    // Subdomain blocked by ABP Gravity ||tracker.badads.test^
    const resSubGrav = dnsEngine.evaluateDomain('sub.tracker.badads.test', [0], settings);
    assert.equal(resSubGrav.action, 'BLOCK');
    assert.equal(resSubGrav.status, 'GRAVITY');

    // Regex allow beats gravity
    assert.equal(dnsEngine.evaluateDomain('cdn-safe-42.tracker.badads.test', [0], settings).status, 'REGEX_ALLOW');

    // Antigravity beats Gravity
    const resAnti = dnsEngine.evaluateDomain('overridden-by-anti.badads.test', [0], settings);
    assert.equal(resAnti.action, 'ALLOW');
    assert.equal(resAnti.status, 'ANTIGRAVITY');

    // Special domain (Apple Private Relay)
    const resSpec = dnsEngine.evaluateDomain('mask.icloud.com', [0], settings);
    assert.equal(resSpec.action, 'BLOCK');
    assert.equal(resSpec.status, 'SPECIAL_DOMAIN');
    assert.equal(resSpec.forceReply, 'NXDOMAIN');

    // Regex deny
    assert.equal(dnsEngine.evaluateDomain('metrics.anything.com', [0], settings).status, 'REGEX');

    // _esni fallback
    const resEsni = dnsEngine.evaluateDomain('_esni.esni-blocked.test', [0], settings);
    assert.equal(resEsni.action, 'BLOCK');
    assert.equal(resEsni.forceReply, 'NXDOMAIN');

    // Search lists (pihole -q)
    const searchRes = gravityEngine.queryLists('sub.tracker.badads.test');
    assert.ok(searchRes.matchCount >= 1);
    assert.equal(searchRes.matches[0].action, 'BLOCK');
  });

  await t.test('4. Live UDP & TCP DNS Server, Local DNS/PTR, Modes, CNAME Deep Inspect & Pause', async () => {
    db.patchSettings({
      dns: {
        upstreams: [`127.0.0.1#${upstreamPort}`],
        blockingMode: 'NULL',
        cnameDeepInspect: true,
        rateLimit: { count: 100, interval: 60 }
      }
    });
    db.createLocalDns({ domain: 'nas.lan', ip: '192.168.1.20' });
    db.createLocalCname({ domain: 'files.lan', target: 'nas.lan' });

    const serverInfo = await appServer.startServer({
      httpPort: 0,
      dnsPort: 0,
      dbOpts: { configDir, dataDir },
      skipDhcpStart: true,
      skipBackgroundTimers: true
    });
    const dnsPort = serverInfo.dns.port;
    assert.ok(dnsPort > 0);

    // Local DNS A & CNAME & PTR
    const rLocal = await sendUdpDns(dnsPort, 'nas.lan', 'A');
    assert.equal(rLocal.answers[0].data, '192.168.1.20');
    const rCname = await sendUdpDns(dnsPort, 'files.lan', 'A');
    assert.equal(rCname.answers[0].type, 'CNAME');
    assert.equal(rCname.answers[1].data, '192.168.1.20');
    const rPtr = await sendUdpDns(dnsPort, '20.1.168.192.in-addr.arpa', 'PTR');
    assert.equal(rPtr.answers[0].data, 'nas.lan');

    // Forwarded query via UDP & TCP
    const rPerm = await sendUdpDns(dnsPort, 'clean.example.com', 'A');
    assert.equal(rPerm.answers[0].data, '93.184.216.34');
    const rTcp = await sendTcpDns(dnsPort, 'clean-tcp.example.com', 'A');
    assert.equal(rTcp.answers[0].data, '93.184.216.34');

    // Blocked in NULL mode -> 0.0.0.0
    const rNull = await sendUdpDns(dnsPort, 'sub.tracker.badads.test', 'A');
    assert.equal(rNull.rcode, 'NOERROR');
    assert.equal(rNull.answers[0].data, '0.0.0.0');

    // Blocked in NXDOMAIN mode
    db.patchSettings({ dns: { blockingMode: 'NXDOMAIN' } });
    dnsEngine.invalidateCache();
    const rNx = await sendUdpDns(dnsPort, 'sub.tracker.badads.test', 'A');
    assert.equal(rNx.rcode, 'NXDOMAIN');
    assert.equal(rNx.answers.length, 0);

    // CNAME Deep Inspection blocks cloaked.example.com -> tracker.badads.test
    db.patchSettings({ dns: { blockingMode: 'NULL' } });
    dnsEngine.invalidateCache();
    const rCnameBlk = await sendUdpDns(dnsPort, 'cloaked.example.com', 'A');
    assert.equal(rCnameBlk.answers[0].data, '0.0.0.0');

    // Pause blocking -> cloaked/blocked domain forwards cleanly -> Re-enable
    db.patchSettings({ blocking: { enabled: false, disabledUntil: Date.now() + 60000 } });
    dnsEngine.invalidateCache();
    const rPaused = await sendUdpDns(dnsPort, 'sub.tracker.badads.test', 'A');
    assert.equal(rPaused.answers[0].data, '93.184.216.34');

    db.patchSettings({ blocking: { enabled: true, disabledUntil: null } });
    dnsEngine.invalidateCache();
    const rResumed = await sendUdpDns(dnsPort, 'sub.tracker.badads.test', 'A');
    assert.equal(rResumed.answers[0].data, '0.0.0.0');

    // Verify API & HTTP server works using serverInfo.httpPort in Step 7 below!
    t.context = { httpPort: serverInfo.httpPort, dnsPort };
  });

  await t.test('5. LAN Orangutan parsers, OUI lookup, classifier, snapshots diff, and webhooks', () => {
    const arpText = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         f0:9f:c2:11:22:33     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0`;
    const arpParsed = lanScanner.parseProcNetArp(arpText);
    assert.equal(arpParsed.length, 1);
    assert.equal(arpParsed[0].mac, 'F0:9F:C2:11:22:33');
    assert.equal(lanScanner.lookupVendor(arpParsed[0].mac), 'Ubiquiti Networks');

    const neighParsed = lanScanner.parseIpNeighJson(JSON.stringify([
      { dst: '2001:db8::10', dev: 'eth0', lladdr: 'b8:27:eb:aa:bb:cc', state: ['REACHABLE'] },
      { dst: 'fe80::1', dev: 'eth0', lladdr: 'b8:27:eb:aa:bb:cc', state: ['REACHABLE'] }
    ]));
    assert.equal(neighParsed.length, 1);
    assert.equal(neighParsed[0].ip, '2001:db8::10');

    assert.equal(lanScanner.classifyDevice('Apple', 'Johns-iPhone', []), 'Phone');
    assert.equal(lanScanner.classifyDevice('Synology', 'diskstation', [5000]), 'Server');
    assert.equal(lanScanner.classifyDevice('Seiko Epson', 'EPSON1234', [631]), 'Printer');

    // Preserving custom overrides on re-scan upsert
    const d1 = db.upsertLanDevice({ ip: '192.168.1.77', mac: 'B8:27:EB:AA:BB:CC', hostname: 'raspberrypi', vendor: 'Raspberry Pi Trading', type: 'Server' });
    db.updateLanDevice(d1.id, { custom_hostname: 'Pi-Kiosk', type: 'Media Player', custom_type: true, expected: true, location: 'Living Room' });
    // Simulate IP move + re-scan
    const d2 = db.upsertLanDevice({ ip: '192.168.1.78', mac: 'B8:27:EB:AA:BB:CC', hostname: 'raspberrypi', type: 'Server' });
    assert.equal(d2.id, d1.id);
    assert.equal(d2.ip, '192.168.1.78');
    assert.equal(d2.custom_hostname, 'Pi-Kiosk');
    assert.equal(d2.type, 'Media Player');
    assert.equal(d2.address_history.length, 1);
    assert.equal(d2.address_history[0].ip, '192.168.1.77');

    // Snapshot diff
    const snapDiff = lanSnapshots.compareSnapshots(
      [{ ip: '192.168.1.1', mac: 'AA:AA:AA:AA:AA:01', hostname: 'router', expected: true }],
      [
        { ip: '192.168.1.1', mac: 'AA:AA:AA:AA:AA:01', hostname: 'gateway', expected: true },
        { ip: '192.168.1.50', mac: 'BB:BB:BB:BB:BB:02', hostname: 'new-laptop', expected: false }
      ]
    );
    assert.equal(snapDiff.added.length, 1);
    assert.equal(snapDiff.changed.length, 1);
    assert.deepEqual(snapDiff.changed[0].fields, ['hostname']);

    // Webhooks events, masking & payload formatting
    const now = Date.now();
    const changes = webhooks.detectDeviceChanges(
      [{ ip: '192.168.1.10', mac: '11:22:33:44:55:66', expected: true, last_seen: now - 10000 }],
      [
        { ip: '192.168.1.11', mac: '11:22:33:44:55:66', expected: true, last_seen: now },
        { ip: '192.168.1.90', mac: '99:88:77:66:55:44', expected: false, last_seen: now }
      ],
      now - 10000,
      now
    );
    assert.ok(changes.some((c) => c.event === webhooks.EVENT_MOVED && c.previous_ip === '192.168.1.10'));
    assert.ok(changes.some((c) => c.event === webhooks.EVENT_NEW && c.device.ip === '192.168.1.90'));
    assert.ok(changes.some((c) => c.event === webhooks.EVENT_UNEXPECTED && c.device.ip === '192.168.1.90'));

    const missing = webhooks.detectMissingDevices(
      [{ ip: '192.168.1.20', mac: 'AA:BB:CC:11:22:33', expected: true, last_seen: now - 65 * 60000 }],
      now - 10 * 60000,
      now,
      60
    );
    assert.equal(missing.length, 1);
    assert.equal(missing[0].event, webhooks.EVENT_MISSING);

    const masked = webhooks.maskWebhookUrl('https://discord.com/api/webhooks/123456/supersecrettoken');
    assert.equal(masked.includes('supersecrettoken'), false);
    const discordReq = webhooks.formatWebhookRequest('https://discord.com/api/webhooks/123/abc', missing[0]);
    assert.ok(JSON.parse(discordReq.body).embeds.length === 1);
  });

  await t.test('6. Teleporter export & import roundtrip', () => {
    lanSnapshots.createSnapshot('Pre-Export Baseline');
    const archive = teleporter.exportTeleporter();
    assert.equal(archive.app, 'LQUID8 Network Manager');
    assert.ok(archive.sections.groups.length >= 2);
    assert.ok(archive.sections.domains.length >= 4);
    assert.ok(archive.sections.lanDevices.length >= 1);

    const summary = teleporter.importTeleporter(archive, { clearExisting: true });
    assert.ok(summary.domains >= 4);
    assert.ok(summary.lanDevices >= 1);
    assert.ok(db.listSnapshots().length >= 1);
  });

  await t.test('7. End-to-End HTTP REST API: Setup Wizard, Auth, Per-Device Queries & Blocked Domains', async () => {
    const info = await appServer.startServer({
      httpPort: 0,
      skipDnsStart: true,
      skipDhcpStart: true,
      skipBackgroundTimers: true
    });
    const base = `http://127.0.0.1:${info.httpPort}`;

    // Health check public
    const health = await fetch(`${base}/api/health`).then((r) => r.json());
    assert.equal(health.status, 'ok');
    assert.equal(health.setupRequired, true);

    // Protected endpoint blocked before setup
    const unauthResp = await fetch(`${base}/api/lan/devices`);
    assert.equal(unauthResp.status, 401);

    // Complete setup wizard via API
    const setupResp = await fetch(`${base}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'admin',
        password: 'password123',
        upstreams: ['1.1.1.1'],
        blocklists: ['https://github.com/StevenBlack/hosts/blob/master/hosts'],
        skipBackgroundSync: true
      })
    });
    assert.equal(setupResp.status, 201);
    const cookie = setupResp.headers.get('set-cookie').split(';')[0];

    // Unauthenticated without cookie now returns 401
    assert.equal((await fetch(`${base}/api/stats/summary`)).status, 401);

    // Create API Bearer Token
    const tokResp = await fetch(`${base}/api/tokens`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ name: 'Test Runner' })
    });
    assert.equal(tokResp.status, 201);
    const { token } = await tokResp.json();
    assert.ok(token.startsWith('lq8_'));

    const authHeaders = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };

    // Verify GitHub URL auto-normalized on setup
    const listsRes = await fetch(`${base}/api/lists`, { headers: authHeaders }).then((r) => r.json());
    assert.ok(listsRes.lists.some((l) => l.address === 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'));

    // Seed a LAN device + DNS queries for it and inspect via per-device endpoints
    const dev = db.upsertLanDevice({ ip: '192.168.1.155', mac: '00:11:32:AA:BB:CC', hostname: 'synology-nas', vendor: 'Synology' });
    db.logQuery({ timestamp: Date.now(), type: 'A', domain: 'telemetry.badads.test', client_ip: '192.168.1.155', status: 'GRAVITY', rule_source: 'StevenBlack' });
    db.logQuery({ timestamp: Date.now(), type: 'A', domain: 'telemetry.badads.test', client_ip: '192.168.1.155', status: 'GRAVITY', rule_source: 'StevenBlack' });
    db.logQuery({ timestamp: Date.now(), type: 'A', domain: 'updates.synology.com', client_ip: '192.168.1.155', status: 'FORWARDED', upstream: '1.1.1.1#53' });

    const devList = await fetch(`${base}/api/lan/devices`, { headers: authHeaders }).then((r) => r.json());
    const nas = devList.devices.find((d) => d.id === dev.id);
    assert.equal(nas.total_queries_24h, 3);
    assert.equal(nas.blocked_queries_24h, 2);
    assert.equal(nas.block_percent_24h, 66.7);

    const devQueries = await fetch(`${base}/api/lan/devices/${dev.id}/queries?status=all`, { headers: authHeaders }).then((r) => r.json());
    assert.equal(devQueries.total, 3);

    const devBlocked = await fetch(`${base}/api/lan/devices/${dev.id}/blocked-domains`, { headers: authHeaders }).then((r) => r.json());
    assert.equal(devBlocked.blocked_domains.length, 1);
    assert.equal(devBlocked.blocked_domains[0].domain, 'telemetry.badads.test');
    assert.equal(devBlocked.blocked_domains[0].hits, 2);

    const devTop = await fetch(`${base}/api/lan/devices/${dev.id}/top-domains`, { headers: authHeaders }).then((r) => r.json());
    assert.equal(devTop.topDomains[0].domain, 'updates.synology.com');

    // Assign Pi-hole groups directly from LAN device endpoint
    const assignRes = await fetch(`${base}/api/lan/devices/${dev.id}/pihole-groups`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ groupIds: [0] })
    });
    assert.equal(assignRes.status, 200);

    // HTML Report endpoint
    const rep = await fetch(`${base}/api/lan/report`, { headers: authHeaders });
    assert.equal(rep.status, 200);
    const repHtml = await rep.text();
    assert.ok(repHtml.includes('synology-nas'));
    assert.ok(repHtml.includes('LQUID8 Network Manager'));

    // 8. Advanced Features: 1-Click Services, Schedules, SafeSearch, DoT, Bypass Guard, WoL, Uptime, mDNS, Topology
    // Service blocker toggle & evaluation
    const svcTog = await fetch(`${base}/api/services/toggle`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ service_id: 'youtube', group_id: 0, enabled: true })
    });
    assert.equal(svcTog.status, 200);
    const ytEval = dnsEngine.evaluateDomain('m.youtube.com', [0], db.getSettings());
    assert.equal(ytEval.action, 'BLOCK');
    assert.equal(ytEval.status, 'SERVICE_BLOCK');

    // Bedtime schedule (overnight wrap 21:00 -> 07:00)
    const sched = db.createSchedule({ name: 'Bedtime', group_id: 0, days: [0, 1, 2, 3, 4, 5, 6], start_time: '21:00', end_time: '07:00', mode: 'block_all', enabled: true });
    const nightDate = new Date(2026, 11, 7, 22, 30, 0);
    const dayDate = new Date(2026, 11, 7, 14, 0, 0);
    assert.equal(dnsEngine.isScheduleActiveNow(sched, nightDate), true);
    assert.equal(dnsEngine.isScheduleActiveNow(sched, dayDate), false);
    const bedEval = dnsEngine.evaluateDomain('example.org', [0], db.getSettings(), nightDate);
    assert.equal(bedEval.status, 'SCHEDULE_BLOCK');
    db.deleteSchedule(sched.id);

    // SafeSearch target resolution
    db.upsertSafeSearchRule({ group_id: 0, google: true, bing: true, youtube_mode: 'strict' });
    const ssRule = db.getSafeSearchRuleForGroups([0]);
    assert.equal(servicesCatalog.getSafeSearchTarget('www.google.com', ssRule), 'forcesafesearch.google.com');
    assert.equal(servicesCatalog.getSafeSearchTarget('www.youtube.com', ssRule), 'restrict.youtube.com');

    // DoT upstream parsing & DoH Bypass blocking
    const dotSpec = dnsEngine.parseUpstreamSpec('tls://1.1.1.1#cloudflare-dns.com');
    assert.equal(dotSpec.kind, 'dot');
    assert.equal(dotSpec.port, 853);
    assert.equal(dotSpec.servername, 'cloudflare-dns.com');
    db.patchSettings({ dns: { blockDohBypass: true } });
    const bpEval = dnsEngine.evaluateDomain('dns.google', [0], db.getSettings());
    assert.equal(bpEval.status, 'DOH_BYPASS');
    assert.equal(bpEval.forceReply, 'NXDOMAIN');

    // Wake-on-LAN magic packet (102 bytes: 6x 0xFF + 16x MAC)
    const wolPkt = networkTools.buildMagicPacket('AA:BB:CC:DD:EE:FF');
    assert.equal(wolPkt.length, 102);
    assert.equal(wolPkt[0], 0xff);
    assert.equal(wolPkt[6], 0xaa);
    assert.equal(wolPkt[11], 0xff);

    // Uptime ping parser (iputils & BusyBox)
    const pingOk = uptimeMonitor.parsePingOutput('2 packets transmitted, 2 received, 0% packet loss\nrtt min/avg/max/mdev = 1.10/2.45/3.80/0.50 ms');
    assert.equal(pingOk.alive, true);
    assert.equal(pingOk.rtt_ms, 2.45);
    const pingDown = uptimeMonitor.parsePingOutput('2 packets transmitted, 0 received, 100% packet loss');
    assert.equal(pingDown.alive, false);

    // Passive mDNS extractor
    const mdnsInfo = passiveDiscovery.extractMdnsInfo({
      answers: [
        { type: 'PTR', name: '_airplay._tcp.local', data: 'LivingRoomTV._airplay._tcp.local' },
        { type: 'A', name: 'livingroomtv.local', data: '192.168.68.120' }
      ]
    });
    assert.ok(mdnsInfo.services.includes('AirPlay'));
    assert.equal(mdnsInfo.hostname.toLowerCase(), 'livingroomtv');

    // Verify new API endpoints respond 200
    assert.equal((await fetch(`${base}/api/services`, { headers: authHeaders })).status, 200);
    assert.equal((await fetch(`${base}/api/schedules`, { headers: authHeaders })).status, 200);
    assert.equal((await fetch(`${base}/api/safesearch`, { headers: authHeaders })).status, 200);
    assert.equal((await fetch(`${base}/api/uptime`, { headers: authHeaders })).status, 200);
    assert.equal((await fetch(`${base}/api/topology`, { headers: authHeaders })).status, 200);
    assert.equal((await fetch(`${base}/api/security/bypass`, { headers: authHeaders })).status, 200);

    // Speedtest.net JSON parser, history storage & API
    const parsedSt = speedtestRunner.parseSpeedtestJson(JSON.stringify({
      download: 452100000,
      upload: 98400000,
      ping: 11.4,
      client: { isp: 'Test Fiber', ip: '203.0.113.10' },
      server: { sponsor: 'Auckland Host', name: 'Auckland', country: 'New Zealand', id: '1234' }
    }));
    assert.equal(parsedSt.download_mbps, 452.1);
    assert.equal(parsedSt.upload_mbps, 98.4);
    assert.equal(parsedSt.ping_ms, 11.4);
    const parsedServers = speedtestRunner.parseServerList(' 2166) Internode (Canberra, Australia) [2274.82 km]\n12491) Telstra (Melbourne, Australia) [2507.39 km]');
    assert.equal(parsedServers.length, 2);
    assert.equal(parsedServers[0].id, '2166');
    assert.equal(parsedServers[0].name, 'Internode');
    db.recordSpeedtest({ ...parsedSt, trigger: 'manual', status: 'ok' });
    const stApi = await fetch(`${base}/api/speedtest`, { headers: authHeaders }).then((r) => r.json());
    assert.equal(stApi.history.length, 1);
    assert.equal(stApi.latest.download_mbps, 452.1);

    // 9. Pi-hole v6 Compatibility API (for tsutsu3/pi-hole-client)
    const v6Auth = await fetch(`${base}/api/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'password123' })
    }).then((r) => r.json());
    assert.equal(v6Auth.session.valid, true);
    assert.ok(v6Auth.session.sid);

    const v6Headers = { 'X-FTL-SID': v6Auth.session.sid, 'Content-Type': 'application/json' };
    const v6Sum = await fetch(`${base}/api/stats/summary`, { headers: v6Headers }).then((r) => r.json());
    assert.ok(v6Sum.queries && typeof v6Sum.queries.total === 'number');
    assert.ok(v6Sum.gravity && typeof v6Sum.gravity.domains_being_blocked === 'number');

    const v6Blk = await fetch(`${base}/api/dns/blocking`, { headers: v6Headers }).then((r) => r.json());
    assert.equal(v6Blk.blocking, 'enabled');

    const v6Hist = await fetch(`${base}/api/history`, { headers: v6Headers }).then((r) => r.json());
    assert.ok(Array.isArray(v6Hist.history));

    const v6Top = await fetch(`${base}/api/stats/top_domains?blocked=true`, { headers: v6Headers }).then((r) => r.json());
    assert.ok(Array.isArray(v6Top.domains));

    const v6Info = await fetch(`${base}/api/info/ftl`, { headers: v6Headers }).then((r) => r.json());
    assert.ok(v6Info.ftl && v6Info.ftl.database);

    // 10. Network Toolkit, HTTP/SSL Monitor, SNMP, DDNS, Threat/DGA, 2FA TOTP, Audit Log & CSV Exports
    const subnet = toolkitService.calcSubnet('192.168.68.100/22');
    assert.equal(subnet.network, '192.168.68.0');
    assert.equal(subnet.broadcast, '192.168.71.255');
    assert.equal(subnet.usableHosts, 1022);

    const snmpMap = snmpPoller.parseSnmpWalkOutput('.1.3.6.1.2.1.2.2.1.2.1 = STRING: lo\n.1.3.6.1.2.1.2.2.1.2.2 = STRING: eth0');
    assert.equal(snmpMap.get('1'), 'lo');
    assert.equal(snmpMap.get('2'), 'eth0');

    const cleanDom = threatMonitor.analyzeDomainThreat('www.google.com');
    assert.equal(cleanDom.suspicious, false);
    const dgaDom = threatMonitor.analyzeDomainThreat('xkq9z7m2p4v8b1n6w3r5t9y2k8j4h.top');
    assert.equal(dgaDom.suspicious, true);
    threatMonitor.observeDnsQuery('xkq9z7m2p4v8b1n6w3r5t9y2k8j4h.top', '192.168.68.105', db.getSettings());
    const obsRes = await fetch(`${base}/api/security/observed?suspicious=true`, { headers: authHeaders }).then((r) => r.json());
    assert.ok(obsRes.domains.some((d) => d.domain === 'xkq9z7m2p4v8b1n6w3r5t9y2k8j4h.top'));

    // TOTP 2FA verification
    const totpSecret = auth.generateTotpSecret();
    const totpCode = auth.computeTotpCode(totpSecret);
    assert.equal(auth.verifyTotpCode(totpSecret, totpCode), true);
    assert.equal(auth.verifyTotpCode(totpSecret, '000000'), false);

    // DDNS CRUD & masked token
    const ddnsRes = await fetch(`${base}/api/ddns`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Test Duck', provider: 'duckdns', hostname: 'myhome.duckdns.org', token_or_key: 'super-secret-ddns' })
    }).then((r) => r.json());
    assert.equal(ddnsRes.token_or_key, '••••••••');

    // Audit log & CSV export
    const auditRes = await fetch(`${base}/api/audit`, { headers: authHeaders }).then((r) => r.json());
    assert.ok(auditRes.events.some((e) => e.action === 'DDNS_ADD'));

    const csvResp = await fetch(`${base}/api/export/devices?format=csv`, { headers: authHeaders });
    assert.equal(csvResp.status, 200);
    const csvText = await csvResp.text();
    assert.ok(csvText.includes('display_name'));
    assert.ok(csvText.includes('synology-nas'));
  });
});
