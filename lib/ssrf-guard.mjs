import dns from 'node:dns/promises';
import net from 'node:net';

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);
const EXPLICIT_SCHEME_RE = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//;
const FORBIDDEN_SCHEME_PREFIX_RE = /^(javascript|data|vbscript|file|about|blob|mailto|tel|chrome|chrome-extension|edge|ftp|view-source|ws|wss):/i;

/**
 * Normalizes user-entered URL or bare domain into a URL string without stripping
 * explicit dangerous schemes so the validator can reject them cleanly.
 */
export function normalizeInputUrl(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return '';
  if (EXPLICIT_SCHEME_RE.test(trimmed) || FORBIDDEN_SCHEME_PREFIX_RE.test(trimmed)) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

function stripIpv6Brackets(hostname) {
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    return hostname.slice(1, -1);
  }
  return hostname;
}

function extractMappedIpv4(ip) {
  const lower = ip.toLowerCase();
  if (lower.startsWith('::ffff:')) {
    const rest = lower.slice(7);
    if (net.isIPv4(rest)) return rest;
    const hexParts = rest.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      }
    }
  }
  return null;
}

function ipv4ToInt(ip) {
  const parts = ip.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function inCidr4(ipInt, baseStr, prefixLen) {
  const baseInt = ipv4ToInt(baseStr);
  if (baseInt === null || ipInt === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

/**
 * Classifies an IP literal into 'loopback', 'metadata', 'intranet', or 'public'.
 */
export function classifyIpAddress(rawIp) {
  const cleaned = stripIpv6Brackets(String(rawIp || '').trim()).split('%')[0];
  const mapped4 = extractMappedIpv4(cleaned);
  const ip = mapped4 || cleaned;

  if (net.isIPv4(ip)) {
    const n = ipv4ToInt(ip);
    if (inCidr4(n, '127.0.0.0', 8) || inCidr4(n, '0.0.0.0', 8)) return 'loopback';
    if (inCidr4(n, '169.254.0.0', 16)) return 'metadata';
    if (
      inCidr4(n, '10.0.0.0', 8) ||
      inCidr4(n, '172.16.0.0', 12) ||
      inCidr4(n, '192.168.0.0', 16) ||
      inCidr4(n, '100.64.0.0', 10)
    ) {
      return 'intranet';
    }
    return 'public';
  }

  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::' || lower === '0:0:0:0:0:0:0:1' || lower === '0:0:0:0:0:0:0:0') {
      return 'loopback';
    }
    if (/^fe[89ab][0-9a-f]:/i.test(lower) || lower === 'fe80::') {
      return 'metadata';
    }
    if (/^f[cd][0-9a-f]{2}:/i.test(lower)) {
      return 'intranet';
    }
    return 'public';
  }

  return 'unknown';
}

function checkIpPolicy(ip, effectivePort, options) {
  const { allowIntranet = false, allowLoopbackTest = false, blockedSelfPort = 3780 } = options;
  const kind = classifyIpAddress(ip);

  if (kind === 'loopback') {
    if (blockedSelfPort && Number(effectivePort) === Number(blockedSelfPort)) {
      return { ok: false, code: 'SELF_PORT_BLOCKED', reason: `安全拦截：禁止沙箱访问自身控制台端口 (${blockedSelfPort})` };
    }
    if (!allowLoopbackTest) {
      return { ok: false, code: 'LOOPBACK_BLOCKED', reason: `SSRF 防护拦截：禁止访问本机回环地址 (${ip})` };
    }
    return { ok: true };
  }

  if (kind === 'metadata') {
    return { ok: false, code: 'METADATA_BLOCKED', reason: `SSRF 防护拦截：禁止访问链路本地或云元数据地址 (${ip})` };
  }

  if (kind === 'intranet' && !allowIntranet) {
    return {
      ok: false,
      code: 'INTRANET_BLOCKED',
      reason: `SSRF 防护拦截：禁止访问私网/RFC1918 内网地址 (${ip})；如需测试内网业务请勾选「允许内网」`,
    };
  }

  return { ok: true };
}

async function lookupWithTimeout(hostname, timeoutMs = 2500) {
  let timer;
  try {
    return await Promise.race([
      dns.lookup(hostname, { all: true }),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('DNS_TIMEOUT')), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Validates a navigation URL against SSRF and dangerous-scheme rules.
 * Checks literal IPs, special hostnames, and DNS-resolved IPs.
 */
export async function validateNavigationUrl(rawUrl, options = {}) {
  const { allowIntranet = false, allowLoopbackTest = false, blockedSelfPort = 3780 } = options;
  const normalized = normalizeInputUrl(rawUrl);

  if (!normalized) {
    return { ok: false, code: 'EMPTY_URL', reason: '请输入目标网站 URL 或域名' };
  }

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return { ok: false, code: 'INVALID_URL', reason: `无效的 URL 格式：${rawUrl}` };
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return {
      ok: false,
      code: 'SCHEME_BLOCKED',
      reason: `安全拦截：不允许的协议 ${parsed.protocol}（仅允许 http / https）`,
    };
  }

  if (!parsed.hostname) {
    return { ok: false, code: 'INVALID_HOST', reason: 'URL 缺少合法主机名' };
  }

  const hostname = stripIpv6Brackets(parsed.hostname.toLowerCase());
  const effectivePort = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);

  if (hostname === 'metadata.google.internal' || hostname === '169.254.169.254') {
    return { ok: false, code: 'METADATA_BLOCKED', reason: `SSRF 防护拦截：禁止访问云元数据地址 (${hostname})` };
  }

  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    if (blockedSelfPort && effectivePort === Number(blockedSelfPort)) {
      return { ok: false, code: 'SELF_PORT_BLOCKED', reason: `安全拦截：禁止沙箱访问自身控制台端口 (${blockedSelfPort})` };
    }
    if (!allowLoopbackTest) {
      return { ok: false, code: 'LOOPBACK_BLOCKED', reason: `SSRF 防护拦截：禁止访问本机域名 (${hostname})` };
    }
    return { ok: true, normalizedUrl: parsed.href, host: parsed.host, hostname, resolvedIps: ['127.0.0.1'] };
  }

  if (net.isIP(hostname)) {
    const verdict = checkIpPolicy(hostname, effectivePort, { allowIntranet, allowLoopbackTest, blockedSelfPort });
    if (!verdict.ok) return verdict;
    return { ok: true, normalizedUrl: parsed.href, host: parsed.host, hostname, resolvedIps: [hostname] };
  }

  if ((hostname.endsWith('.local') || hostname.endsWith('.internal')) && !allowIntranet) {
    return {
      ok: false,
      code: 'INTRANET_BLOCKED',
      reason: `SSRF 防护拦截：禁止访问内网保留后缀域名 (${hostname})`,
    };
  }

  let resolvedIps = [];
  try {
    const records = await lookupWithTimeout(hostname, 2500);
    resolvedIps = [...new Set(records.map((r) => r.address))];
    for (const ip of resolvedIps) {
      const verdict = checkIpPolicy(ip, effectivePort, { allowIntranet, allowLoopbackTest, blockedSelfPort });
      if (!verdict.ok) {
        return {
          ok: false,
          code: verdict.code,
          reason: `${verdict.reason}（域名 ${hostname} 解析到 ${ip}）`,
        };
      }
    }
  } catch {
    // Allow external non-literal domain names to fail-open if local DNS is offline or handled by upstream proxy.
    resolvedIps = [];
  }

  return {
    ok: true,
    normalizedUrl: parsed.href,
    host: parsed.host,
    hostname,
    resolvedIps,
  };
}
