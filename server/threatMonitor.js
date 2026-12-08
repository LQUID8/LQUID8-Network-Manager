'use strict';

const db = require('./db');
const notificationHub = require('./notificationHub');

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click', 'country', 'kim', 'cricket'
]);

const seenInMemory = new Set();

function shannonEntropy(str) {
  const s = String(str || '');
  if (!s.length) return 0;
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let ent = 0;
  for (const cnt of counts.values()) {
    const p = cnt / s.length;
    ent -= p * Math.log2(p);
  }
  return Number(ent.toFixed(2));
}

function analyzeDomainThreat(domain) {
  const clean = String(domain || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!clean || clean.endsWith('.local') || clean.endsWith('.lan') || clean.endsWith('.arpa')) {
    return { skip: true, entropy: 0, suspicious: false, reason: '' };
  }
  const labels = clean.split('.');
  const tld = labels[labels.length - 1] || '';
  const mainLabel = labels.length >= 2 ? labels[labels.length - 2] : labels[0];
  const longestLabel = labels.reduce((a, b) => (b.length > a.length ? b : a), '');
  const entropy = shannonEntropy(longestLabel);

  const reasons = [];
  if (longestLabel.length >= 24 && entropy >= 3.85) {
    reasons.push(`High-entropy label (${entropy} bits, len ${longestLabel.length})`);
  }
  if (labels.length >= 6 && clean.length >= 55) {
    reasons.push(`Deep subdomain chain (${labels.length} levels)`);
  }
  if (SUSPICIOUS_TLDS.has(tld) && mainLabel.length >= 14 && entropy >= 3.5) {
    reasons.push(`Suspicious TLD (.${tld}) + high-entropy name`);
  }
  if (/xn--/.test(clean)) {
    reasons.push('Punycode / IDN homograph domain');
  }

  return {
    skip: false,
    entropy,
    suspicious: reasons.length > 0,
    reason: reasons.join('; ')
  };
}

function observeDnsQuery(domain, clientIp, settings) {
  if (settings.security?.trackNewDomains === false) return;
  if (!domain || domain === '[redacted]' || domain === 'anonymous') return;

  const clean = String(domain).toLowerCase().replace(/\.+$/, '');
  if (seenInMemory.has(clean)) return;

  const info = analyzeDomainThreat(clean);
  if (info.skip) {
    seenInMemory.add(clean);
    return;
  }

  if (seenInMemory.size > 50000) seenInMemory.clear();
  seenInMemory.add(clean);

  try {
    const isNew = db.recordObservedDomain({
      domain: clean,
      client_ip: clientIp,
      entropy: info.entropy,
      suspicious: info.suspicious,
      reason: info.reason
    });
    if (isNew && info.suspicious) {
      notificationHub.emitNotification({
        event_type: 'threat_domain',
        severity: 'warning',
        title: `Suspicious Domain: ${clean}`,
        message: `${clean} queried by ${clientIp || 'LAN client'} (${info.reason}).`,
        meta: { domain: clean, clientIp: clientIp || '', entropy: info.entropy }
      });
      db.addDiagnostic('WARNING', 'THREAT_DOMAIN', `Suspicious newly observed domain "${clean}" queried by ${clientIp}: ${info.reason}`);
    }
  } catch { /* ignore */ }
}

module.exports = {
  shannonEntropy,
  analyzeDomainThreat,
  observeDnsQuery
};
