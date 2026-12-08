'use strict';

/**
 * Curated 1-Click Service / App Blocker Catalog & SafeSearch / DoH Bypass definitions.
 */
const SERVICE_CATALOG = [
  {
    id: 'youtube',
    name: 'YouTube',
    category: 'Video & Streaming',
    domains: ['youtube.com', 'youtu.be', 'googlevideo.com', 'ytimg.com', 'youtube-nocookie.com', 'youtubei.googleapis.com']
  },
  {
    id: 'tiktok',
    name: 'TikTok',
    category: 'Social Media',
    domains: ['tiktok.com', 'tiktokv.com', 'tiktokcdn.com', 'tiktokcdn-us.com', 'musical.ly', 'byteoversea.com', 'ibytedtos.com']
  },
  {
    id: 'instagram',
    name: 'Instagram',
    category: 'Social Media',
    domains: ['instagram.com', 'cdninstagram.com', 'ig.me']
  },
  {
    id: 'facebook',
    name: 'Facebook',
    category: 'Social Media',
    domains: ['facebook.com', 'fb.com', 'fbcdn.net', 'fbsbx.com', 'messenger.com', 'm.me']
  },
  {
    id: 'twitter',
    name: 'X / Twitter',
    category: 'Social Media',
    domains: ['twitter.com', 'x.com', 'twimg.com', 't.co']
  },
  {
    id: 'snapchat',
    name: 'Snapchat',
    category: 'Social Media',
    domains: ['snapchat.com', 'sc-cdn.net', 'snap-dev.net', 'snapkit.co']
  },
  {
    id: 'reddit',
    name: 'Reddit',
    category: 'Social Media',
    domains: ['reddit.com', 'redd.it', 'redditmedia.com', 'redditstatic.com']
  },
  {
    id: 'discord',
    name: 'Discord',
    category: 'Messaging & Chat',
    domains: ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media']
  },
  {
    id: 'twitch',
    name: 'Twitch',
    category: 'Video & Streaming',
    domains: ['twitch.tv', 'ttvnw.net', 'jtvnw.net', 'twitchcdn.net']
  },
  {
    id: 'netflix',
    name: 'Netflix',
    category: 'Video & Streaming',
    domains: ['netflix.com', 'nflxvideo.net', 'nflximg.net', 'nflxso.net', 'nflxext.com']
  },
  {
    id: 'roblox',
    name: 'Roblox',
    category: 'Gaming',
    domains: ['roblox.com', 'rbxcdn.com', 'rbx.com']
  },
  {
    id: 'steam',
    name: 'Steam',
    category: 'Gaming',
    domains: ['steampowered.com', 'steamcommunity.com', 'steamstatic.com', 'steamcontent.com', 'steamgames.com']
  },
  {
    id: 'epicgames',
    name: 'Epic Games / Fortnite',
    category: 'Gaming',
    domains: ['epicgames.com', 'unrealengine.com', 'fortnite.com', 'epicgames.dev']
  },
  {
    id: 'minecraft',
    name: 'Minecraft',
    category: 'Gaming',
    domains: ['minecraft.net', 'mojang.com', 'minecraftservices.com']
  },
  {
    id: 'playstation',
    name: 'PlayStation Network',
    category: 'Gaming',
    domains: ['playstation.com', 'playstation.net', 'sonyentertainmentnetwork.com']
  },
  {
    id: 'xbox',
    name: 'Xbox Live',
    category: 'Gaming',
    domains: ['xboxlive.com', 'xbox.com', 'xboxservices.com']
  },
  {
    id: 'whatsapp',
    name: 'WhatsApp',
    category: 'Messaging & Chat',
    domains: ['whatsapp.com', 'whatsapp.net']
  },
  {
    id: 'telegram',
    name: 'Telegram',
    category: 'Messaging & Chat',
    domains: ['telegram.org', 't.me', 'telegram.me', 'tdesktop.com']
  },
  {
    id: 'spotify',
    name: 'Spotify',
    category: 'Audio & Media',
    domains: ['spotify.com', 'scdn.co', 'spotifycdn.com']
  },
  {
    id: 'pinterest',
    name: 'Pinterest',
    category: 'Social Media',
    domains: ['pinterest.com', 'pinimg.com']
  }
];

const SERVICE_BY_ID = new Map(SERVICE_CATALOG.map((s) => [s.id, s]));

// Reverse domain -> service lookup for O(depth) evaluation
const DOMAIN_TO_SERVICE = new Map();
for (const svc of SERVICE_CATALOG) {
  for (const d of svc.domains) {
    DOMAIN_TO_SERVICE.set(d.toLowerCase(), svc);
  }
}

/**
 * Known Public DoH / DoT / Private Relay bypass endpoints.
 */
const DOH_BYPASS_DOMAINS = new Set([
  'dns.google',
  'dns.google.com',
  'dns64.dns.google',
  'cloudflare-dns.com',
  'mozilla.cloudflare-dns.com',
  'one.one.one.one',
  'security.cloudflare-dns.com',
  'family.cloudflare-dns.com',
  'dns.quad9.net',
  'dns9.quad9.net',
  'dns10.quad9.net',
  'dns11.quad9.net',
  'doh.opendns.com',
  'doh.familyshield.opendns.com',
  'dns.adguard-dns.com',
  'dns.adguard.com',
  'dns.nextdns.io',
  'doh.dns.sb',
  'doh.cleanbrowsing.org',
  'doh.mullvad.net',
  'adblock.dns.mullvad.net',
  'dns.controld.com',
  'freedns.controld.com',
  'use-application-dns.net',
  'mask.icloud.com',
  'mask-h2.icloud.com'
]);

/**
 * SafeSearch CNAME target mappings.
 */
const SAFESEARCH_MAP = {
  google: {
    hosts: [
      'www.google.com', 'google.com', 'www.google.co.uk', 'www.google.co.nz',
      'www.google.com.au', 'www.google.ca', 'www.google.de', 'www.google.fr',
      'www.google.co.in', 'www.google.co.jp'
    ],
    target: 'forcesafesearch.google.com'
  },
  bing: {
    hosts: ['www.bing.com', 'bing.com'],
    target: 'strict.bing.com'
  },
  duckduckgo: {
    hosts: ['duckduckgo.com', 'www.duckduckgo.com', 'start.duckduckgo.com'],
    target: 'safe.duckduckgo.com'
  },
  youtube_strict: {
    hosts: ['www.youtube.com', 'm.youtube.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 'www.youtube-nocookie.com'],
    target: 'restrict.youtube.com'
  },
  youtube_moderate: {
    hosts: ['www.youtube.com', 'm.youtube.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 'www.youtube-nocookie.com'],
    target: 'restrictmoderate.youtube.com'
  },
  pixabay: {
    hosts: ['pixabay.com', 'www.pixabay.com'],
    target: 'safesearch.pixabay.com'
  }
};

function matchServiceForDomain(domain) {
  const clean = String(domain || '').toLowerCase().replace(/\.+$/, '');
  const parts = clean.split('.');
  for (let i = 0; i < parts.length; i++) {
    const suffix = parts.slice(i).join('.');
    const svc = DOMAIN_TO_SERVICE.get(suffix);
    if (svc) return svc;
  }
  return null;
}

function isDohBypassDomain(domain) {
  const clean = String(domain || '').toLowerCase().replace(/\.+$/, '');
  if (DOH_BYPASS_DOMAINS.has(clean)) return true;
  const parts = clean.split('.');
  for (let i = 1; i < parts.length - 1; i++) {
    if (DOH_BYPASS_DOMAINS.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

function getSafeSearchTarget(domain, rule) {
  if (!rule) return null;
  const clean = String(domain || '').toLowerCase().replace(/\.+$/, '');
  if (rule.google && SAFESEARCH_MAP.google.hosts.includes(clean)) return SAFESEARCH_MAP.google.target;
  if (rule.bing && SAFESEARCH_MAP.bing.hosts.includes(clean)) return SAFESEARCH_MAP.bing.target;
  if (rule.duckduckgo && SAFESEARCH_MAP.duckduckgo.hosts.includes(clean)) return SAFESEARCH_MAP.duckduckgo.target;
  if (rule.pixabay && SAFESEARCH_MAP.pixabay.hosts.includes(clean)) return SAFESEARCH_MAP.pixabay.target;
  if (rule.youtube_mode === 'strict' && SAFESEARCH_MAP.youtube_strict.hosts.includes(clean)) {
    return SAFESEARCH_MAP.youtube_strict.target;
  }
  if (rule.youtube_mode === 'moderate' && SAFESEARCH_MAP.youtube_moderate.hosts.includes(clean)) {
    return SAFESEARCH_MAP.youtube_moderate.target;
  }
  return null;
}

module.exports = {
  SERVICE_CATALOG,
  SERVICE_BY_ID,
  DOH_BYPASS_DOMAINS,
  SAFESEARCH_MAP,
  matchServiceForDomain,
  isDohBypassDomain,
  getSafeSearchTarget
};
