const SENSITIVE_HEADER_NAMES = new Set([
  'cookie',
  'set-cookie',
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-access-token',
  'x-session-token',
]);

const BROWSER_NOISE_EXACT = new Set([
  'update.googleapis.com',
  'clients1.google.com',
  'clients2.google.com',
  'clients4.google.com',
  'safebrowsing.googleapis.com',
  'optimizationguide-pa.googleapis.com',
  'content-autofill.googleapis.com',
  'clientservices.googleapis.com',
  'android.clients.google.com',
  'chromesync.googleapis.com',
  'edgedl.me.gvt1.com',
  'gvt1.com',
  'edge.microsoft.com',
  'config.edge.skype.com',
  'ntp.msn.com',
  'assets.msn.com',
]);

const BROWSER_NOISE_SUFFIXES = [
  '.gvt1.com',
  '.safebrowsing.apple',
  '.update.microsoft.com',
];

const ANALYTICS_EXACT_OR_SUFFIX = [
  'hm.baidu.com',
  'google-analytics.com',
  'googletagmanager.com',
  'doubleclick.net',
  'googlesyndication.com',
  'googleadservices.com',
  'cnzz.com',
  'umeng.com',
  'sentry.io',
  'clarity.ms',
  'sensorsdata.cn',
  'growingio.com',
  '51.la',
  'hotjar.com',
  'mixpanel.com',
  'segment.io',
  'segment.com',
  'matomo.org',
  'zz.bdstatic.com',
  's.union.360.cn',
];

const ANALYTICS_SUBDOMAIN_RE = /^(analytics|metrics|beacon|track|tracking|telemetry|log|logs|stat|stats|ad|ads|pixel|rum)\./i;

const MULTI_TENANT_CLOUD_SUFFIXES = [
  'aliyuncs.com',
  'myqcloud.com',
  'amazonaws.com',
  'azurewebsites.net',
  'cloudfront.net',
  'github.io',
  'pages.dev',
  'vercel.app',
  'netlify.app',
  'alicdn.com',
  'cdn.jsdelivr.net',
  'unpkg.com',
  'qiniucdn.com',
  'obs.myhuaweicloud.com',
  'bcebos.com',
  'ksyun.com',
  'workers.dev',
  'herokuapp.com',
];

const CORE_RESOURCE_TYPES = new Set([
  'Document',
  'XHR',
  'Fetch',
  'Script',
  'WebSocket',
  'EventSource',
]);

const TIER_ORDER = {
  primary: 1,
  core_dependency: 2,
  static_cdn: 3,
  analytics_optional: 4,
  failed_blocked: 5,
  noise: 6,
};

const MAX_TIMELINE_EVENTS = 1500;
const MAX_SAMPLE_PATHS = 8;

/**
 * Strips query parameters, fragments, and embedded URL credentials.
 */
export function sanitizeUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { valid: false };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) return { valid: false };

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false };
  }

  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== 'http:' && protocol !== 'https:' && protocol !== 'ws:' && protocol !== 'wss:') {
    return { valid: false, protocol, nonNetwork: true };
  }

  const hostname = parsed.hostname.toLowerCase();
  const port = parsed.port
    ? Number(parsed.port)
    : protocol === 'https:' || protocol === 'wss:'
      ? 443
      : 80;
  const pathname = parsed.pathname || '/';
  const hadQuery = Boolean(parsed.search && parsed.search.length > 0);
  const hadCredentials = Boolean(parsed.username || parsed.password);
  const sanitizedUrl = `${protocol}//${parsed.host}${pathname}`;

  return {
    valid: true,
    protocol,
    host: parsed.host.toLowerCase(),
    hostname,
    port,
    pathname,
    sanitizedUrl,
    hadQuery,
    hadCredentials,
  };
}

export function isMultiTenantCloudSuffix(hostname) {
  const lower = String(hostname || '').toLowerCase();
  for (const suffix of MULTI_TENANT_CLOUD_SUFFIXES) {
    if (lower === suffix || lower.endsWith(`.${suffix}`)) {
      return suffix;
    }
  }
  return null;
}

export function isBrowserNoiseHost(hostname, initiatorType = 'other', isPrimary = false) {
  const lower = String(hostname || '').toLowerCase();
  if (!lower) return false;
  if (BROWSER_NOISE_EXACT.has(lower)) return true;
  if (BROWSER_NOISE_SUFFIXES.some((s) => lower.endsWith(s))) return true;
  if (lower === 'accounts.google.com' && initiatorType === 'other' && !isPrimary) return true;
  return false;
}

function isAnalyticsHost(hostname) {
  const lower = String(hostname || '').toLowerCase();
  if (!lower) return false;
  if (ANALYTICS_SUBDOMAIN_RE.test(lower)) return true;
  return ANALYTICS_EXACT_OR_SUFFIX.some((d) => lower === d || lower.endsWith(`.${d}`));
}

function extractInitiatorUrl(initiator) {
  if (!initiator || typeof initiator !== 'object') return null;
  if (typeof initiator.url === 'string' && /^https?:/i.test(initiator.url)) {
    return initiator.url;
  }

  let stack = initiator.stack;
  let depth = 0;
  while (stack && depth < 4) {
    if (Array.isArray(stack.callFrames)) {
      for (const frame of stack.callFrames) {
        if (frame?.url && /^https?:/i.test(frame.url)) {
          return frame.url;
        }
      }
    }
    stack = stack.parent;
    depth += 1;
  }
  return null;
}

function getHeaderCaseInsensitive(headers, name) {
  if (!headers || typeof headers !== 'object') return undefined;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

function csvEscape(value) {
  const str = String(value ?? '');
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export class AuditEngine {
  constructor() {
    this.reset();
  }

  reset() {
    this.seq = 0;
    this.primaryHosts = new Set();
    this.domains = new Map();
    this.edges = new Map();
    this.events = [];
    this.eventsById = new Map();
    this.activeKeyByRequestId = new Map();
    this.desensitization = {
      strippedQueryCount: 0,
      strippedAuthHeaderCount: 0,
      strippedBodyCount: 0,
      strippedCredentialCount: 0,
    };
  }

  markPrimaryHost(rawUrl) {
    const info = sanitizeUrl(rawUrl);
    if (info.valid) {
      this.primaryHosts.add(info.hostname);
      const record = this.domains.get(info.hostname);
      if (record) {
        record.isPrimary = true;
      }
    }
  }

  _ensureDomain(hostname, nowIso) {
    let record = this.domains.get(hostname);
    if (!record) {
      const multiTenantSuffix = isMultiTenantCloudSuffix(hostname);
      record = {
        hostname,
        isPrimary: this.primaryHosts.has(hostname),
        isNoise: false,
        ports: new Set(),
        schemes: new Set(),
        resourceTypes: new Set(),
        statuses: new Set(),
        remoteIPs: new Set(),
        tlsProtocols: new Set(),
        tlsIssuers: new Set(),
        initiatedBy: new Set(),
        initiatorTypes: new Set(),
        refererHosts: new Set(),
        redirectFromHosts: new Set(),
        redirectToHosts: new Set(),
        samplePaths: new Set(),
        requestCount: 0,
        successCount: 0,
        failedCount: 0,
        multiTenantSuffix,
        multiTenantWarning: Boolean(multiTenantSuffix),
        firstSeenAt: nowIso,
        lastSeenAt: nowIso,
      };
      this.domains.set(hostname, record);
    } else {
      record.lastSeenAt = nowIso;
      if (this.primaryHosts.has(hostname)) {
        record.isPrimary = true;
      }
    }
    return record;
  }

  _addEdge(fromHost, toHost, via, resourceType) {
    if (!fromHost || !toHost || fromHost === toHost) return;
    const key = `${fromHost}=>${toHost}::${via}`;
    let edge = this.edges.get(key);
    if (!edge) {
      edge = {
        fromHost,
        toHost,
        via,
        resourceTypes: new Set(),
        count: 0,
      };
      this.edges.set(key, edge);
    }
    if (resourceType) edge.resourceTypes.add(resourceType);
    edge.count += 1;
  }

  _countAndStripRequestSensitive(request, targetInfo) {
    let strippedQuery = false;
    let strippedAuthHeaders = 0;
    let strippedBody = false;
    let strippedCredentials = false;

    if (targetInfo.hadQuery) {
      strippedQuery = true;
      this.desensitization.strippedQueryCount += 1;
    }
    if (targetInfo.hadCredentials) {
      strippedCredentials = true;
      this.desensitization.strippedCredentialCount += 1;
    }

    if (request?.headers && typeof request.headers === 'object') {
      for (const key of Object.keys(request.headers)) {
        if (SENSITIVE_HEADER_NAMES.has(key.toLowerCase())) {
          strippedAuthHeaders += 1;
          this.desensitization.strippedAuthHeaderCount += 1;
        }
      }
    }

    if (request?.hasPostData || request?.postData || request?.postDataEntries?.length) {
      strippedBody = true;
      this.desensitization.strippedBodyCount += 1;
    }

    return {
      strippedQuery,
      strippedAuthHeaders,
      strippedBody,
      strippedCredentials,
    };
  }

  _pushTimelineEvent(evt) {
    this.events.push(evt);
    this.eventsById.set(evt.id, evt);
    if (this.events.length > MAX_TIMELINE_EVENTS) {
      const removed = this.events.shift();
      if (removed) {
        this.eventsById.delete(removed.id);
      }
    }
  }

  recordRequestWillBeSent(params, meta = {}) {
    const request = params?.request;
    const targetInfo = sanitizeUrl(request?.url);
    if (!targetInfo.valid) return null;

    const nowIso = new Date().toISOString();
    const resourceType = params.type || 'Other';
    const requestId = params.requestId || `req-${++this.seq}`;
    const isTopLevelDoc = Boolean(resourceType === 'Document' && meta.isMainFrame);

    let redirectFromHost = null;
    if (params.redirectResponse) {
      const prevKey = this.activeKeyByRequestId.get(requestId);
      const prevEvt = prevKey ? this.eventsById.get(prevKey) : null;
      const redirResp = params.redirectResponse;
      const redirInfo = sanitizeUrl(redirResp.url || prevEvt?.sanitizedUrl);
      redirectFromHost = prevEvt?.hostname || (redirInfo.valid ? redirInfo.hostname : null);

      if (prevEvt) {
        prevEvt.status = redirResp.status ?? prevEvt.status;
        prevEvt.statusText = redirResp.statusText || '';
        prevEvt.protocol = redirResp.protocol || prevEvt.protocol;
        prevEvt.remoteIPAddress = redirResp.remoteIPAddress || prevEvt.remoteIPAddress;
        prevEvt.remotePort = redirResp.remotePort || prevEvt.remotePort;

        const prevDom = this.domains.get(prevEvt.hostname);
        if (prevDom && redirResp.status) {
          prevDom.statuses.add(redirResp.status);
          prevDom.successCount += 1;
          if (redirResp.remoteIPAddress) prevDom.remoteIPs.add(redirResp.remoteIPAddress);
          prevDom.redirectToHosts.add(targetInfo.hostname);
        }
      }

      if (redirectFromHost && redirectFromHost !== targetInfo.hostname) {
        this._addEdge(redirectFromHost, targetInfo.hostname, 'redirect', resourceType);
      }
    }

    const desensitized = this._countAndStripRequestSensitive(request, targetInfo);

    const initiatorType = params.initiator?.type || 'other';
    const rawInitUrl = extractInitiatorUrl(params.initiator);
    const initInfo = rawInitUrl ? sanitizeUrl(rawInitUrl) : { valid: false };
    if (initInfo.hadQuery) {
      desensitized.strippedQuery = true;
      this.desensitization.strippedQueryCount += 1;
    }

    const docInfo = params.documentURL ? sanitizeUrl(params.documentURL) : { valid: false };
    if (docInfo.hadQuery) {
      desensitized.strippedQuery = true;
      this.desensitization.strippedQueryCount += 1;
    }

    const rawReferer = getHeaderCaseInsensitive(request?.headers, 'referer');
    const refInfo = rawReferer ? sanitizeUrl(rawReferer) : { valid: false };
    if (refInfo.hadQuery) {
      this.desensitization.strippedQueryCount += 1;
    }
    const refererHost = refInfo.valid ? refInfo.hostname : null;

    let initiatorHost = null;
    if (redirectFromHost) {
      initiatorHost = redirectFromHost;
    } else if (initInfo.valid) {
      initiatorHost = initInfo.hostname;
    } else if (docInfo.valid && docInfo.hostname !== targetInfo.hostname) {
      initiatorHost = docInfo.hostname;
    }

    if (isTopLevelDoc && !params.redirectResponse && !meta.excludePrimaryMark) {
      this.primaryHosts.add(targetInfo.hostname);
    }

    const domain = this._ensureDomain(targetInfo.hostname, nowIso);
    if (isBrowserNoiseHost(targetInfo.hostname, initiatorType, domain.isPrimary)) {
      domain.isNoise = true;
    } else if (initiatorType !== 'other') {
      domain.isNoise = false;
    }

    domain.ports.add(targetInfo.port);
    domain.schemes.add(targetInfo.protocol.replace(':', ''));
    domain.resourceTypes.add(resourceType);
    domain.requestCount += 1;
    if (domain.samplePaths.size < MAX_SAMPLE_PATHS) {
      domain.samplePaths.add(targetInfo.pathname);
    }

    if (initiatorHost && initiatorHost !== targetInfo.hostname) {
      domain.initiatedBy.add(initiatorHost);
      domain.initiatorTypes.add(redirectFromHost ? 'redirect' : initiatorType);
      this._addEdge(initiatorHost, targetInfo.hostname, redirectFromHost ? 'redirect' : initiatorType, resourceType);
    }
    if (redirectFromHost && redirectFromHost !== targetInfo.hostname) {
      domain.redirectFromHosts.add(redirectFromHost);
    }
    if (refererHost && refererHost !== targetInfo.hostname) {
      domain.refererHosts.add(refererHost);
    }

    const seq = ++this.seq;
    const hopId = `${requestId}#${seq}`;
    this.activeKeyByRequestId.set(requestId, hopId);

    const event = {
      id: hopId,
      seq,
      requestId,
      tabId: meta.tabId || 'main',
      timestamp: nowIso,
      method: (request?.method || 'GET').toUpperCase(),
      resourceType,
      scheme: targetInfo.protocol.replace(':', ''),
      hostname: targetInfo.hostname,
      port: targetInfo.port,
      pathname: targetInfo.pathname,
      sanitizedUrl: targetInfo.sanitizedUrl,
      status: null,
      statusText: '',
      mimeType: '',
      protocol: '',
      remoteIPAddress: '',
      remotePort: null,
      failed: false,
      errorText: '',
      initiatorType: redirectFromHost ? 'redirect' : initiatorType,
      initiatorHost: initiatorHost || null,
      refererHost,
      cdpOnlyCausal: Boolean(initiatorHost && initiatorHost !== targetInfo.hostname && refererHost !== initiatorHost),
      isNoise: domain.isNoise,
      fromCache: false,
      desensitized,
    };

    this._pushTimelineEvent(event);
    return { event, domain: this._serializeDomain(domain) };
  }

  recordResponseReceived(params) {
    const requestId = params?.requestId;
    const response = params?.response;
    if (!requestId || !response) return null;

    if (response.headers && typeof response.headers === 'object') {
      for (const key of Object.keys(response.headers)) {
        if (SENSITIVE_HEADER_NAMES.has(key.toLowerCase())) {
          this.desensitization.strippedAuthHeaderCount += 1;
        }
      }
    }

    const hopId = this.activeKeyByRequestId.get(requestId);
    const evt = hopId ? this.eventsById.get(hopId) : null;
    const respInfo = sanitizeUrl(response.url);
    const hostname = evt?.hostname || (respInfo.valid ? respInfo.hostname : null);
    if (!hostname) return null;

    const status = Number(response.status) || 0;
    const domain = this._ensureDomain(hostname, new Date().toISOString());
    if (status > 0) {
      domain.statuses.add(status);
      if (status < 500) {
        domain.successCount += 1;
      }
    }
    if (response.remoteIPAddress) {
      domain.remoteIPs.add(response.remoteIPAddress);
    }
    if (response.remotePort) {
      domain.ports.add(Number(response.remotePort));
    }
    if (response.securityDetails) {
      if (response.securityDetails.protocol) domain.tlsProtocols.add(response.securityDetails.protocol);
      if (response.securityDetails.issuer) domain.tlsIssuers.add(response.securityDetails.issuer);
    }

    if (evt) {
      evt.status = status;
      evt.statusText = response.statusText || '';
      evt.mimeType = response.mimeType || '';
      evt.protocol = response.protocol || '';
      evt.remoteIPAddress = response.remoteIPAddress || '';
      evt.remotePort = response.remotePort || null;
      evt.fromCache = Boolean(response.fromDiskCache || response.fromServiceWorker);
      if (response.securityDetails) {
        evt.tls = {
          protocol: response.securityDetails.protocol || '',
          issuer: response.securityDetails.issuer || '',
          subjectName: response.securityDetails.subjectName || '',
        };
      }
    }

    return { event: evt, domain: this._serializeDomain(domain) };
  }

  recordLoadingFailed(params) {
    const requestId = params?.requestId;
    if (!requestId) return null;
    const hopId = this.activeKeyByRequestId.get(requestId);
    const evt = hopId ? this.eventsById.get(hopId) : null;
    if (!evt) return null;

    evt.failed = true;
    evt.errorText = params.errorText || params.blockedReason || (params.canceled ? 'net::ERR_ABORTED' : 'FAILED');
    if (!evt.status) {
      evt.status = 'ERR';
    }

    const domain = this.domains.get(evt.hostname);
    if (domain) {
      domain.failedCount += 1;
    }

    return { event: evt, domain: domain ? this._serializeDomain(domain) : null };
  }

  recordWebSocketCreated(params, meta = {}) {
    const targetInfo = sanitizeUrl(params?.url);
    if (!targetInfo.valid) return null;

    const nowIso = new Date().toISOString();
    const strippedQuery = targetInfo.hadQuery;
    if (strippedQuery) this.desensitization.strippedQueryCount += 1;

    const initiatorType = params.initiator?.type || 'script';
    const rawInitUrl = extractInitiatorUrl(params.initiator);
    const initInfo = rawInitUrl ? sanitizeUrl(rawInitUrl) : { valid: false };
    const initiatorHost = initInfo.valid ? initInfo.hostname : null;

    const domain = this._ensureDomain(targetInfo.hostname, nowIso);
    domain.ports.add(targetInfo.port);
    domain.schemes.add(targetInfo.protocol.replace(':', ''));
    domain.resourceTypes.add('WebSocket');
    domain.requestCount += 1;
    domain.successCount += 1;
    if (domain.samplePaths.size < MAX_SAMPLE_PATHS) {
      domain.samplePaths.add(targetInfo.pathname);
    }
    if (initiatorHost && initiatorHost !== targetInfo.hostname) {
      domain.initiatedBy.add(initiatorHost);
      domain.initiatorTypes.add('websocket');
      this._addEdge(initiatorHost, targetInfo.hostname, 'websocket', 'WebSocket');
    }

    const seq = ++this.seq;
    const event = {
      id: `${params.requestId || `ws-${seq}`}#${seq}`,
      seq,
      requestId: params.requestId || `ws-${seq}`,
      tabId: meta.tabId || 'main',
      timestamp: nowIso,
      method: 'WS',
      resourceType: 'WebSocket',
      scheme: targetInfo.protocol.replace(':', ''),
      hostname: targetInfo.hostname,
      port: targetInfo.port,
      pathname: targetInfo.pathname,
      sanitizedUrl: targetInfo.sanitizedUrl,
      status: 'OPEN',
      statusText: 'WebSocket',
      mimeType: '',
      protocol: targetInfo.protocol.replace(':', ''),
      remoteIPAddress: '',
      remotePort: null,
      failed: false,
      errorText: '',
      initiatorType: 'websocket',
      initiatorHost,
      refererHost: null,
      cdpOnlyCausal: Boolean(initiatorHost && initiatorHost !== targetInfo.hostname),
      isNoise: false,
      fromCache: false,
      desensitized: {
        strippedQuery,
        strippedAuthHeaders: 0,
        strippedBody: false,
        strippedCredentials: targetInfo.hadCredentials,
      },
    };

    this._pushTimelineEvent(event);
    return { event, domain: this._serializeDomain(domain) };
  }

  _classifyDomain(record) {
    if (record.isNoise) return 'noise';
    if (record.isPrimary) return 'primary';
    if (record.requestCount > 0 && record.failedCount >= record.requestCount && record.successCount === 0) {
      return 'failed_blocked';
    }
    const servedDocument = record.resourceTypes.has('Document');
    if (isAnalyticsHost(record.hostname) && !servedDocument) {
      return 'analytics_optional';
    }
    const hasCoreType = [...record.resourceTypes].some((t) => CORE_RESOURCE_TYPES.has(t));
    if (hasCoreType || record.redirectFromHosts.size > 0 || record.redirectToHosts.size > 0) {
      return 'core_dependency';
    }
    return 'static_cdn';
  }

  _serializeDomain(record) {
    const tier = this._classifyDomain(record);
    const recommended = tier === 'primary' || tier === 'core_dependency' || tier === 'static_cdn';
    const initiatedBy = [...record.initiatedBy];
    const refererHosts = [...record.refererHosts];
    const cdpOnlyCausal = initiatedBy.some((parent) => !record.refererHosts.has(parent));

    return {
      hostname: record.hostname,
      tier,
      recommended,
      ports: [...record.ports].sort((a, b) => a - b),
      schemes: [...record.schemes],
      resourceTypes: [...record.resourceTypes],
      statuses: [...record.statuses],
      remoteIPs: [...record.remoteIPs],
      tlsProtocols: [...record.tlsProtocols],
      tlsIssuers: [...record.tlsIssuers],
      initiatedBy,
      initiatorTypes: [...record.initiatorTypes],
      refererHosts,
      redirectFromHosts: [...record.redirectFromHosts],
      redirectToHosts: [...record.redirectToHosts],
      cdpOnlyCausal,
      multiTenantWarning: record.multiTenantWarning,
      multiTenantSuffix: record.multiTenantSuffix,
      samplePaths: [...record.samplePaths],
      requestCount: record.requestCount,
      successCount: record.successCount,
      failedCount: record.failedCount,
      firstSeenAt: record.firstSeenAt,
      lastSeenAt: record.lastSeenAt,
    };
  }

  getDomainList() {
    const list = [];
    for (const record of this.domains.values()) {
      list.push(this._serializeDomain(record));
    }
    list.sort((a, b) => {
      const tierDiff = (TIER_ORDER[a.tier] || 99) - (TIER_ORDER[b.tier] || 99);
      if (tierDiff !== 0) return tierDiff;
      if (b.requestCount !== a.requestCount) return b.requestCount - a.requestCount;
      return a.hostname.localeCompare(b.hostname);
    });
    return list;
  }

  getEdges() {
    const out = [];
    for (const edge of this.edges.values()) {
      out.push({
        fromHost: edge.fromHost,
        toHost: edge.toHost,
        via: edge.via,
        resourceTypes: [...edge.resourceTypes],
        count: edge.count,
      });
    }
    out.sort((a, b) => b.count - a.count || a.fromHost.localeCompare(b.fromHost));
    return out;
  }

  getSummary(domains = this.getDomainList()) {
    const countsByTier = {
      primary: 0,
      core_dependency: 0,
      static_cdn: 0,
      analytics_optional: 0,
      failed_blocked: 0,
      noise: 0,
    };
    let recommendedCount = 0;
    let cdpOnlyCausalDomains = 0;
    let multiTenantDomains = 0;

    for (const d of domains) {
      if (countsByTier[d.tier] !== undefined) countsByTier[d.tier] += 1;
      if (d.recommended) recommendedCount += 1;
      if (d.cdpOnlyCausal && !d.isNoise && d.tier !== 'noise') cdpOnlyCausalDomains += 1;
      if (d.multiTenantWarning) multiTenantDomains += 1;
    }

    return {
      totalRequests: this.seq,
      storedEvents: this.events.length,
      totalDomains: domains.length,
      recommendedCount,
      countsByTier,
      cdpOnlyCausalDomains,
      multiTenantDomains,
      desensitization: { ...this.desensitization },
    };
  }

  getSnapshot() {
    const domains = this.getDomainList();
    return {
      summary: this.getSummary(domains),
      domains,
      edges: this.getEdges(),
      events: this.events,
    };
  }

  _filterExportDomains({ onlyRecommended = false, selectedHosts = null } = {}) {
    let domains = this.getDomainList();
    if (Array.isArray(selectedHosts) && selectedHosts.length > 0) {
      const allowSet = new Set(selectedHosts.map((h) => String(h).toLowerCase()));
      domains = domains.filter((d) => allowSet.has(d.hostname));
    } else if (onlyRecommended) {
      domains = domains.filter((d) => d.recommended);
    } else {
      domains = domains.filter((d) => d.tier !== 'noise');
    }
    return domains;
  }

  exportJson(options = {}) {
    const domains = this._filterExportDomains(options);
    return {
      schema: 'it-sandbox-audit.whitelist-report.v1',
      exportedAt: new Date().toISOString(),
      privacyGuarantee: 'Query parameters, Cookies, Authorization headers, and Request/Response bodies are stripped prior to persistence.',
      summary: this.getSummary(this.getDomainList()),
      recommendedWhitelistHosts: domains.map((d) => d.hostname),
      domains,
      causalEdges: this.getEdges(),
    };
  }

  exportCsv(options = {}) {
    const domains = this._filterExportDomains(options);
    const header = [
      'hostname',
      'tier',
      'recommended',
      'ports',
      'schemes',
      'resource_types',
      'initiated_by',
      'referer_hosts',
      'cdp_only_causal',
      'multi_tenant_warning',
      'request_count',
      'sample_paths',
    ].join(',');

    const rows = domains.map((d) => [
      csvEscape(d.hostname),
      csvEscape(d.tier),
      csvEscape(d.recommended),
      csvEscape(d.ports.join('|')),
      csvEscape(d.schemes.join('|')),
      csvEscape(d.resourceTypes.join('|')),
      csvEscape(d.initiatedBy.join('|')),
      csvEscape(d.refererHosts.join('|')),
      csvEscape(d.cdpOnlyCausal),
      csvEscape(d.multiTenantWarning ? `YES:${d.multiTenantSuffix}` : 'NO'),
      csvEscape(d.requestCount),
      csvEscape(d.samplePaths.join(' | ')),
    ].join(','));

    return `\uFEFF${[header, ...rows].join('\r\n')}\r\n`;
  }

  exportTxt(options = {}) {
    const domains = this._filterExportDomains(options);
    const lines = [
      '# IT Sandbox Audit - 建议加白域名/SNI清单',
      `# 导出时间: ${new Date().toISOString()}`,
      '# 说明: 多租户公有云后缀域名请精确放行子域，禁止折叠成通配泛域名',
      ...domains.map((d) => d.hostname),
    ];
    return `${lines.join('\n')}\n`;
  }
}
