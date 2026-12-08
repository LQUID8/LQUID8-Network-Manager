'use strict';

/**
 * Upstream DNS Providers (matching Pi-hole's built-in provider matrix plus DoH endpoints).
 */
const UPSTREAM_PROVIDERS = [
  {
    id: 'cloudflare',
    name: 'Cloudflare (DNSSEC)',
    v4: ['1.1.1.1', '1.0.0.1'],
    v6: ['2606:4700:4700::1111', '2606:4700:4700::1001'],
    doh: ['https://cloudflare-dns.com/dns-query'],
    dot: ['tls://1.1.1.1#cloudflare-dns.com']
  },
  {
    id: 'google',
    name: 'Google (ECS, DNSSEC)',
    v4: ['8.8.8.8', '8.8.4.4'],
    v6: ['2001:4860:4860::8888', '2001:4860:4860::8844'],
    doh: ['https://dns.google/dns-query'],
    dot: ['tls://8.8.8.8#dns.google']
  },
  {
    id: 'quad9-filtered',
    name: 'Quad9 (Filtered, DNSSEC)',
    v4: ['9.9.9.9', '149.112.112.112'],
    v6: ['2620:fe::fe', '2620:fe::9'],
    doh: ['https://dns.quad9.net/dns-query'],
    dot: ['tls://9.9.9.9#dns.quad9.net']
  },
  {
    id: 'quad9-unfiltered',
    name: 'Quad9 (Unfiltered, No DNSSEC)',
    v4: ['9.9.9.10', '149.112.112.10'],
    v6: ['2620:fe::10', '2620:fe::fe:10'],
    doh: ['https://dns10.quad9.net/dns-query']
  },
  {
    id: 'opendns',
    name: 'OpenDNS (ECS, DNSSEC)',
    v4: ['208.67.222.222', '208.67.220.220'],
    v6: ['2620:119:35::35', '2620:119:53::53'],
    doh: ['https://doh.opendns.com/dns-query']
  },
  {
    id: 'adguard',
    name: 'AdGuard DNS (Default)',
    v4: ['94.140.14.14', '94.140.15.15'],
    v6: ['2a10:50c0::ad1:ff', '2a10:50c0::ad2:ff'],
    doh: ['https://dns.adguard-dns.com/dns-query']
  },
  {
    id: 'mullvad',
    name: 'Mullvad (Ad-Blocking)',
    v4: ['194.242.2.3'],
    v6: ['2a07:e340::3'],
    doh: ['https://adblock.dns.mullvad.net/dns-query']
  },
  {
    id: 'level3',
    name: 'Level3',
    v4: ['4.2.2.1', '4.2.2.2'],
    v6: [],
    doh: []
  },
  {
    id: 'dnswatch',
    name: 'DNS.WATCH (DNSSEC)',
    v4: ['84.200.69.80', '84.200.70.40'],
    v6: ['2001:1608:10:25::1c04:b12f', '2001:1608:10:25::9249:d69b'],
    doh: []
  },
  {
    id: 'nextdns',
    name: 'NextDNS (Anycast)',
    v4: ['45.90.28.0', '45.90.30.0'],
    v6: ['2a07:a8c0::', '2a07:a8c1::'],
    doh: ['https://dns.nextdns.io/dns-query']
  }
];

/**
 * Curated GitHub & Open-Source Blocklists and Allowlists (Antigravity).
 * type: 0 = blocklist (gravity), 1 = allowlist (antigravity)
 */
const GITHUB_BLOCKLIST_CATALOG = [
  {
    id: 'stevenblack-hosts',
    name: 'StevenBlack Unified Hosts (Default)',
    category: 'Essential',
    type: 0,
    default: true,
    format: 'hosts',
    url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
    repo: 'https://github.com/StevenBlack/hosts',
    description: 'Pi-hole default unified hosts list combining adware and malware domains with minimal false positives.'
  },
  {
    id: 'hagezi-light',
    name: 'HaGeZi Multi LIGHT',
    category: 'Essential',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt',
    repo: 'https://github.com/hagezi/dns-blocklists',
    description: 'Lightweight protection against ads, tracking, metrics, and malware without breaking apps.'
  },
  {
    id: 'hagezi-normal',
    name: 'HaGeZi Multi NORMAL',
    category: 'Ads & Trackers',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt',
    repo: 'https://github.com/hagezi/dns-blocklists',
    description: 'Recommended balanced all-round blocklist covering ads, trackers, telemetry, phishing, and malware.'
  },
  {
    id: 'hagezi-pro',
    name: 'HaGeZi Multi PRO',
    category: 'Comprehensive',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt',
    repo: 'https://github.com/hagezi/dns-blocklists',
    description: 'Extended sweeping protection against ads, affiliate trackers, telemetry, and scam domains.'
  },
  {
    id: 'oisd-small',
    name: 'OISD Small',
    category: 'Essential',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://small.oisd.nl/',
    repo: 'https://oisd.nl',
    description: 'Curated, low-false-positive list focused on common ads and mobile app trackers.'
  },
  {
    id: 'oisd-big',
    name: 'OISD Big',
    category: 'Comprehensive',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://big.oisd.nl/',
    repo: 'https://oisd.nl',
    description: 'Comprehensive merged blocklist heavily tested to minimize breakage on everyday websites.'
  },
  {
    id: 'adguard-dns',
    name: 'AdGuard DNS Filter',
    category: 'Ads & Trackers',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
    repo: 'https://github.com/AdguardTeam/AdGuardSDNSFilter',
    description: 'Official AdGuard DNS filter composed of EasyList, EasyPrivacy, and Mobile Ads rules.'
  },
  {
    id: 'adaway',
    name: 'AdAway Default Blocklist',
    category: 'Ads & Trackers',
    type: 0,
    default: false,
    format: 'hosts',
    url: 'https://adaway.org/hosts.txt',
    repo: 'https://github.com/AdAway/adaway.github.io',
    description: 'Classic mobile ad-server hosts list maintained by the AdAway project.'
  },
  {
    id: 'peter-lowe',
    name: 'Peter Lowe Ad & Tracking List',
    category: 'Ads & Trackers',
    type: 0,
    default: false,
    format: 'hosts',
    url: 'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext',
    repo: 'https://pgl.yoyo.org/adservers/',
    description: 'Long-running, tightly vetted list of advertising and tracking servers.'
  },
  {
    id: 'youtube-ads-4-pihole',
    name: 'YouTube Ads 4 Pi-hole (kboghdady)',
    category: 'Ads & Trackers',
    type: 0,
    default: false,
    format: 'domains',
    url: 'https://raw.githubusercontent.com/kboghdady/youTube_ads_4_pi-hole/refs/heads/master/youtubelist.txt',
    repo: 'https://github.com/kboghdady/youTube_ads_4_pi-hole',
    description: 'Community-maintained YouTube ad-serving domains blocklist for Pi-hole.'
  },
  {
    id: 'hagezi-tif',
    name: 'HaGeZi Threat Intelligence Feeds (TIF)',
    category: 'Malware & Phishing',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt',
    repo: 'https://github.com/hagezi/dns-blocklists',
    description: 'Aggregated malware, cryptojacking, scam, and phishing threat intelligence feed.'
  },
  {
    id: 'phishing-army',
    name: 'Phishing Army Extended',
    category: 'Malware & Phishing',
    type: 0,
    default: false,
    format: 'domains',
    url: 'https://phishing.army/download/phishing_army_blocklist_extended.txt',
    repo: 'https://phishing.army',
    description: 'Frequently updated phishing domain blocklist from verified threat feeds.'
  },
  {
    id: 'urlhaus-malware',
    name: 'URLHaus Malicious Hosts',
    category: 'Malware & Phishing',
    type: 0,
    default: false,
    format: 'hosts',
    url: 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt',
    repo: 'https://gitlab.com/malware-filter/urlhaus-filter',
    description: 'Abuse.ch URLHaus active malware distribution domains in hosts format.'
  },
  {
    id: 'hagezi-doh-bypass',
    name: 'HaGeZi Encrypted DNS / DoH Bypass',
    category: 'Malware & Phishing',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh-vpn-proxy-bypass.txt',
    repo: 'https://github.com/hagezi/dns-blocklists',
    description: 'Prevents devices/browsers from bypassing Pi-hole DNS via public DoH, DoT, or proxy endpoints.'
  },
  {
    id: 'hagezi-winoffice',
    name: 'HaGeZi Windows & Office Telemetry',
    category: 'Telemetry',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.winoffice.txt',
    repo: 'https://github.com/hagezi/dns-blocklists',
    description: 'Blocks Windows OS and Microsoft Office diagnostic and telemetry trackers.'
  },
  {
    id: 'hagezi-apple',
    name: 'HaGeZi Apple Native Tracker',
    category: 'Telemetry',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.apple.txt',
    repo: 'https://github.com/hagezi/dns-blocklists',
    description: 'Blocks Apple iOS/macOS analytics, crash reporting, and native ad telemetry.'
  },
  {
    id: 'hagezi-samsung',
    name: 'HaGeZi Samsung Native Tracker',
    category: 'Telemetry',
    type: 0,
    default: false,
    format: 'abp',
    url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.samsung.txt',
    repo: 'https://github.com/hagezi/dns-blocklists',
    description: 'Blocks Samsung Smart TV, phone, and appliance telemetry domains.'
  },
  {
    id: 'stevenblack-gambling',
    name: 'StevenBlack Unified + Gambling',
    category: 'Social & Adult',
    type: 0,
    default: false,
    format: 'hosts',
    url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling/hosts',
    repo: 'https://github.com/StevenBlack/hosts',
    description: 'Unified adware/malware hosts extended with gambling sites.'
  },
  {
    id: 'stevenblack-social',
    name: 'StevenBlack Unified + Social',
    category: 'Social & Adult',
    type: 0,
    default: false,
    format: 'hosts',
    url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social/hosts',
    repo: 'https://github.com/StevenBlack/hosts',
    description: 'Unified adware/malware hosts extended with major social network domains.'
  },
  {
    id: 'stevenblack-porn',
    name: 'StevenBlack Unified + Adult (NSFW)',
    category: 'Social & Adult',
    type: 0,
    default: false,
    format: 'hosts',
    url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts',
    repo: 'https://github.com/StevenBlack/hosts',
    description: 'Unified adware/malware hosts extended with adult content domains.'
  },
  {
    id: 'anudeep-whitelist',
    name: 'AnudeepND Commonly Whitelisted Domains',
    category: 'Allowlists (Antigravity)',
    type: 1,
    default: false,
    format: 'domains',
    url: 'https://raw.githubusercontent.com/anudeepND/whitelist/master/domains/whitelist.txt',
    repo: 'https://github.com/anudeepND/whitelist',
    description: 'Subscribed Antigravity allowlist of domains often needed for Xbox, Windows Update, Google Play, and CDN services.'
  }
];

/**
 * Normalizes a blocklist URL, automatically turning GitHub web blob URLs
 * (https://github.com/user/repo/blob/branch/path) into raw.githubusercontent.com URLs.
 */
function normalizeBlocklistUrl(rawUrl) {
  if (typeof rawUrl !== 'string') {
    throw new Error('Blocklist URL must be a string');
  }
  let trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error('Blocklist URL cannot be empty');
  }

  if (/^(github\.com|raw\.githubusercontent\.com|gist\.githubusercontent\.com)\//i.test(trimmed)) {
    trimmed = 'https://' + trimmed;
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid blocklist URL: ${rawUrl}`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol "${parsed.protocol}" — only http and https are allowed`);
  }

  // Convert https://github.com/<owner>/<repo>/blob/<branch>/<path> -> raw.githubusercontent.com
  if (parsed.hostname.toLowerCase() === 'github.com') {
    const parts = parsed.pathname.split('/').filter(Boolean);
    if (parts.length >= 5 && (parts[2] === 'blob' || parts[2] === 'raw')) {
      const owner = parts[0];
      const repo = parts[1];
      const rest = parts.slice(3).join('/');
      return `https://raw.githubusercontent.com/${owner}/${repo}/${rest}`;
    }
  }

  // Strip ?raw=1 / ?raw=true on raw.githubusercontent.com if redundant
  if (parsed.hostname.toLowerCase() === 'raw.githubusercontent.com' &&
      (parsed.search === '?raw=true' || parsed.search === '?raw=1')) {
    parsed.search = '';
  }

  return parsed.toString();
}

module.exports = {
  UPSTREAM_PROVIDERS,
  GITHUB_BLOCKLIST_CATALOG,
  normalizeBlocklistUrl
};
