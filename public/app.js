(() => {
  'use strict';

  const state = {
    session: null,
    ws: null,
    summary: null,
    domains: [],
    edges: [],
    events: [],
    selectedHosts: new Set(),
    userDeselectedHosts: new Set(),
    activeTier: 'non_noise',
    searchQuery: '',
    activeAuditTab: 'domains',
    frameTimes: [],
    frameImageBusy: false,
    pendingFrame: null,
    countdownTimer: null,
    lastMouseMoveSentAt: 0,
    isComposing: false,
  };

  const el = {
    statusPill: document.getElementById('sessionStatusPill'),
    statusText: document.getElementById('sessionStatusText'),
    ttlCountdown: document.getElementById('ttlCountdown'),
    btnNewSession: document.getElementById('btnNewSession'),
    btnClearAudit: document.getElementById('btnClearAudit'),
    btnBurnSession: document.getElementById('btnBurnSession'),
    btnBack: document.getElementById('btnBack'),
    btnForward: document.getElementById('btnForward'),
    btnReload: document.getElementById('btnReload'),
    urlForm: document.getElementById('urlForm'),
    urlInput: document.getElementById('urlInput'),
    btnNavigate: document.getElementById('btnNavigate'),
    btnVpDesktop: document.getElementById('btnVpDesktop'),
    btnVpMobile: document.getElementById('btnVpMobile'),
    chkAllowIntranet: document.getElementById('chkAllowIntranet'),
    tabStrip: document.getElementById('tabStrip'),
    imeTextInput: document.getElementById('imeTextInput'),
    btnToggleSecret: document.getElementById('btnToggleSecret'),
    btnSendText: document.getElementById('btnSendText'),
    btnSendTextEnter: document.getElementById('btnSendTextEnter'),
    blockedBanner: document.getElementById('blockedBanner'),
    blockedBannerText: document.getElementById('blockedBannerText'),
    btnCloseBlocked: document.getElementById('btnCloseBlocked'),
    canvas: document.getElementById('remoteCanvas'),
    imeBridge: document.getElementById('canvasImeBridge'),
    welcomeOverlay: document.getElementById('welcomeOverlay'),
    burnedOverlay: document.getElementById('burnedOverlay'),
    burnedDetailsText: document.getElementById('burnedDetailsText'),
    btnRestartFromBurn: document.getElementById('btnRestartFromBurn'),
    footerViewport: document.getElementById('footerViewport'),
    footerFps: document.getElementById('footerFps'),
    footerIsolation: document.getElementById('footerIsolation'),
    auditLiveBadge: document.getElementById('auditLiveBadge'),
    kpiRecommended: document.getElementById('kpiRecommended'),
    kpiCore: document.getElementById('kpiCore'),
    kpiAnalytics: document.getElementById('kpiAnalytics'),
    kpiRequests: document.getElementById('kpiRequests'),
    kpiCdpOnly: document.getElementById('kpiCdpOnly'),
    statQuery: document.getElementById('statQuery'),
    statAuth: document.getElementById('statAuth'),
    statBody: document.getElementById('statBody'),
    tabCountDomains: document.getElementById('tabCountDomains'),
    tabCountEdges: document.getElementById('tabCountEdges'),
    tabCountEvents: document.getElementById('tabCountEvents'),
    domainSearch: document.getElementById('domainSearch'),
    tierPills: document.getElementById('tierPills'),
    btnSelectRecommended: document.getElementById('btnSelectRecommended'),
    btnSelectNone: document.getElementById('btnSelectNone'),
    domainListContainer: document.getElementById('domainListContainer'),
    edgeListContainer: document.getElementById('edgeListContainer'),
    chkShowNoiseEvents: document.getElementById('chkShowNoiseEvents'),
    chkAutoScroll: document.getElementById('chkAutoScroll'),
    eventsTableWrap: document.getElementById('eventsTableWrap'),
    eventsTbody: document.getElementById('eventsTbody'),
    selectedCount: document.getElementById('selectedCount'),
    btnCopyHosts: document.getElementById('btnCopyHosts'),
    btnExportJson: document.getElementById('btnExportJson'),
    btnExportCsv: document.getElementById('btnExportCsv'),
    btnExportTxt: document.getElementById('btnExportTxt'),
    toast: document.getElementById('toast'),
  };

  const ctx = el.canvas.getContext('2d');
  let toastTimer = null;

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.add('hidden'), 2800);
  }

  function showBlockedAlert(msg) {
    el.blockedBannerText.textContent = msg;
    el.blockedBanner.classList.remove('hidden');
  }

  function hideBlockedAlert() {
    el.blockedBanner.classList.add('hidden');
  }

  function formatTime(iso) {
    try {
      return new Date(iso).toTimeString().slice(0, 8);
    } catch {
      return '--:--:--';
    }
  }

  function getModifiers(e) {
    let m = 0;
    if (e.altKey) m |= 1;
    if (e.ctrlKey) m |= 2;
    if (e.metaKey) m |= 4;
    if (e.shiftKey) m |= 8;
    return m;
  }

  function mapMouseButton(btn) {
    if (btn === 0) return 'left';
    if (btn === 1) return 'middle';
    if (btn === 2) return 'right';
    return 'none';
  }

  function getRemoteCoords(e) {
    const rect = el.canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return { x: 0, y: 0 };
    const x = Math.max(0, Math.min(el.canvas.width, ((e.clientX - rect.left) * el.canvas.width) / rect.width));
    const y = Math.max(0, Math.min(el.canvas.height, ((e.clientY - rect.top) * el.canvas.height) / rect.height));
    return { x: Math.round(x), y: Math.round(y) };
  }

  function sendWs(payload) {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify(payload));
    }
  }

  function renderFrameBase64(b64) {
    if (state.frameImageBusy) {
      state.pendingFrame = b64;
      return;
    }
    state.frameImageBusy = true;
    const img = new Image();
    img.onload = () => {
      ctx.clearRect(0, 0, el.canvas.width, el.canvas.height);
      ctx.drawImage(img, 0, 0, el.canvas.width, el.canvas.height);
      state.frameImageBusy = false;

      const now = Date.now();
      state.frameTimes.push(now);
      state.frameTimes = state.frameTimes.filter((t) => now - t <= 2000);
      const fps = Math.max(1, Math.round(state.frameTimes.length / 2));
      el.footerFps.textContent = `画面推流：${fps} fps · WS 实时直连`;

      if (state.pendingFrame) {
        const next = state.pendingFrame;
        state.pendingFrame = null;
        renderFrameBase64(next);
      }
    };
    img.onerror = () => {
      state.frameImageBusy = false;
    };
    img.src = `data:image/jpeg;base64,${b64}`;
  }

  function updateSessionUi(session) {
    state.session = session;
    if (!session) return;

    el.statusPill.dataset.status = session.status;
    const isActive = session.status === 'active';
    const isBurned = session.status === 'burned';

    if (session.status === 'starting') el.statusText.textContent = '正在拉起隔离浏览器...';
    else if (isActive) el.statusText.textContent = `沙箱运行中 (${session.sessionId.slice(0, 8)})`;
    else if (isBurned) el.statusText.textContent = '已销毁 (用完即焚)';
    else el.statusText.textContent = session.status;

    el.btnClearAudit.disabled = !isActive;
    el.btnBurnSession.disabled = !isActive;
    el.btnBack.disabled = !isActive;
    el.btnForward.disabled = !isActive;
    el.btnReload.disabled = !isActive;
    el.btnSendText.disabled = !isActive;
    el.btnSendTextEnter.disabled = !isActive;

    const hasDomains = state.domains.length > 0;
    el.btnCopyHosts.disabled = !hasDomains;
    el.btnExportJson.disabled = !hasDomains;
    el.btnExportCsv.disabled = !hasDomains;
    el.btnExportTxt.disabled = !hasDomains;

    el.auditLiveBadge.textContent = isActive ? '后台实时审计中' : isBurned ? '已归档 (可导出)' : '待命';
    el.auditLiveBadge.classList.toggle('streaming', isActive);

    const vp = session.viewport || { width: 1280, height: 800 };
    if (el.canvas.width !== vp.width || el.canvas.height !== vp.height) {
      el.canvas.width = vp.width;
      el.canvas.height = vp.height;
    }
    el.btnVpDesktop.classList.toggle('active', session.viewportMode !== 'mobile');
    el.btnVpMobile.classList.toggle('active', session.viewportMode === 'mobile');
    el.chkAllowIntranet.checked = Boolean(session.allowIntranet);

    el.footerViewport.textContent = `视口：${vp.width} × ${vp.height} (${session.viewportMode === 'mobile' ? '移动H5' : 'PC'})`;
    el.footerIsolation.textContent = `临时目录：${session.tempDirHint || '--'}${isBurned && session.burnedInfo?.profileDeleted ? ' (已物理删除)' : ''}`;

    if (isActive) {
      el.welcomeOverlay.classList.add('hidden');
      el.burnedOverlay.classList.add('hidden');
    } else if (isBurned) {
      el.welcomeOverlay.classList.add('hidden');
      el.burnedOverlay.classList.remove('hidden');
      const info = session.burnedInfo || {};
      el.burnedDetailsText.textContent =
        `销毁时间：${formatTime(info.burnedAt)} · 原因：${info.reason || 'user_requested'} · ` +
        `临时目录 ${info.tempDirHint || '--'} 删除状态：${info.profileDeleted ? '已物理彻底清除' : '待系统释放'}`;
    }

    renderTabs(session.tabs || []);
    startCountdownTimer();
  }

  function startCountdownTimer() {
    clearInterval(state.countdownTimer);
    const tick = () => {
      if (!state.session || state.session.status !== 'active') {
        el.ttlCountdown.textContent = state.session?.status === 'burned' ? '00:00' : '--:--';
        return;
      }
      const remMs = Math.max(0, new Date(state.session.expiresAt).getTime() - Date.now());
      const totalSec = Math.floor(remMs / 1000);
      const min = String(Math.floor(totalSec / 60)).padStart(2, '0');
      const sec = String(totalSec % 60).padStart(2, '0');
      el.ttlCountdown.textContent = `${min}:${sec}`;
    };
    tick();
    state.countdownTimer = setInterval(tick, 1000);
  }

  function renderTabs(tabs) {
    if (!tabs || tabs.length === 0) {
      el.tabStrip.innerHTML = '<span class="tab-empty">暂无打开的浏览器标签页</span>';
      return;
    }
    el.tabStrip.innerHTML = tabs
      .map((t) => {
        const title = escapeHtml(t.title || t.url || '新标签页');
        const closeBtn = tabs.length > 1
          ? `<button type="button" class="tab-close" data-close-tab="${escapeHtml(t.tabId)}" title="关闭标签页">&times;</button>`
          : '';
        return `<div class="tab-item ${t.active ? 'active' : ''}" data-tab-id="${escapeHtml(t.tabId)}" title="${escapeHtml(t.url)}">
          <span class="tab-title">${title}</span>${closeBtn}
        </div>`;
      })
      .join('');

    const activeTab = tabs.find((t) => t.active);
    if (activeTab && activeTab.url && activeTab.url !== 'about:blank' && document.activeElement !== el.urlInput) {
      el.urlInput.value = activeTab.url;
    }
  }

  function syncSelectionsWithDomains() {
    for (const d of state.domains) {
      if (d.recommended && !state.userDeselectedHosts.has(d.hostname)) {
        state.selectedHosts.add(d.hostname);
      }
    }
    el.selectedCount.textContent = String(state.selectedHosts.size);
    const hasDomains = state.domains.length > 0;
    el.btnCopyHosts.disabled = !hasDomains;
    el.btnExportJson.disabled = !hasDomains;
    el.btnExportCsv.disabled = !hasDomains;
    el.btnExportTxt.disabled = !hasDomains;
  }

  function renderSummary() {
    const s = state.summary;
    if (!s) return;
    el.kpiRecommended.textContent = String(s.recommendedCount || 0);
    el.kpiCore.textContent = String((s.countsByTier?.primary || 0) + (s.countsByTier?.core_dependency || 0));
    el.kpiAnalytics.textContent = String(s.countsByTier?.analytics_optional || 0);
    el.kpiRequests.textContent = String(s.totalRequests || 0);
    el.kpiCdpOnly.textContent = `CDP独占因果: ${s.cdpOnlyCausalDomains || 0} 域`;

    const d = s.desensitization || {};
    el.statQuery.textContent = String(d.strippedQueryCount || 0);
    el.statAuth.textContent = String(d.strippedAuthHeaderCount || 0);
    el.statBody.textContent = String(d.strippedBodyCount || 0);

    const nonNoiseCount = state.domains.filter((item) => item.tier !== 'noise').length;
    el.tabCountDomains.textContent = String(nonNoiseCount);
    el.tabCountEdges.textContent = String(state.edges.length);
    el.tabCountEvents.textContent = String(state.events.length);
  }

  function tierLabel(tier) {
    switch (tier) {
      case 'primary': return { text: '主站入口', cls: 'badge-primary' };
      case 'core_dependency': return { text: '核心强依赖', cls: 'badge-core' };
      case 'static_cdn': return { text: '静态/CDN', cls: 'badge-static' };
      case 'analytics_optional': return { text: '疑似埋点/可选', cls: 'badge-analytics' };
      case 'failed_blocked': return { text: '失败/阻断', cls: 'badge-failed' };
      default: return { text: '浏览器噪声', cls: 'badge-noise' };
    }
  }

  function renderDomains() {
    const q = state.searchQuery.trim().toLowerCase();
    const filtered = state.domains.filter((d) => {
      if (state.activeTier === 'non_noise' && d.tier === 'noise') return false;
      else if (state.activeTier === 'recommended' && !d.recommended) return false;
      else if (state.activeTier === 'core' && d.tier !== 'primary' && d.tier !== 'core_dependency') return false;
      else if (
        state.activeTier !== 'non_noise' &&
        state.activeTier !== 'recommended' &&
        state.activeTier !== 'core' &&
        state.activeTier !== 'all' &&
        d.tier !== state.activeTier
      ) {
        return false;
      }
      if (!q) return true;
      return (
        d.hostname.toLowerCase().includes(q) ||
        d.samplePaths.some((p) => p.toLowerCase().includes(q)) ||
        d.remoteIPs.some((ip) => ip.includes(q))
      );
    });

    if (filtered.length === 0) {
      el.domainListContainer.innerHTML = '<div class="empty-state">当前筛选条件下暂无关联域名记录。</div>';
      return;
    }

    el.domainListContainer.innerHTML = filtered
      .map((d) => {
        const badge = tierLabel(d.tier);
        const checked = state.selectedHosts.has(d.hostname) ? 'checked' : '';
        const ports = d.ports.length ? d.ports.join(',') : '443';
        const statuses = d.statuses.length ? d.statuses.join(', ') : (d.failedCount ? 'ERR' : '进行中');
        const cdpBadge = d.cdpOnlyCausal
          ? '<span class="badge badge-cdp" title="HTTP Referer 缺失或被策略裁剪，仅凭后台 CDP initiator 捕获到因果源">仅 CDP 捕获因果</span>'
          : '';
        const tenantBadge = d.multiTenantWarning
          ? `<span class="badge badge-tenant" title="属于公有云多租户共享后缀，白名单策略禁止折叠为泛域名">多租户(.${escapeHtml(d.multiTenantSuffix)}) 禁泛域名</span>`
          : '';
        const initText = d.initiatedBy.length ? d.initiatedBy.join(', ') : '用户直接访问 / 根文档';
        const refText = d.refererHosts.length ? d.refererHosts.join(', ') : '无 Referer 头';
        const ips = d.remoteIPs.length ? d.remoteIPs.slice(0, 2).join(', ') : '-';
        const tls = d.tlsProtocols.length ? d.tlsProtocols[0] : '-';
        const paths = d.samplePaths.slice(0, 3).map((p) => `<code>${escapeHtml(p)}</code>`).join(' ');

        return `<div class="domain-card tier-${escapeHtml(d.tier)}">
          <div class="domain-head">
            <div class="domain-left">
              <input type="checkbox" class="domain-chk" data-host="${escapeHtml(d.hostname)}" ${checked} />
              <span class="domain-host">${escapeHtml(d.hostname)}</span>
            </div>
            <div class="domain-badges">
              <span class="badge ${badge.cls}">${badge.text}</span>
              ${cdpBadge}
              ${tenantBadge}
            </div>
          </div>
          <div class="domain-meta">
            <span><strong>端口:</strong> ${escapeHtml(ports)}</span>
            <span><strong>请求:</strong> ${d.requestCount} 次 (状态: ${escapeHtml(statuses)})</span>
            <span><strong>类型:</strong> ${escapeHtml(d.resourceTypes.join('/'))}</span>
            <span><strong>远端IP/TLS:</strong> ${escapeHtml(ips)} / ${escapeHtml(tls)}</span>
          </div>
          <div class="domain-meta">
            <span><strong>CDP 触发源:</strong> ${escapeHtml(initText)}</span>
            <span><strong>HTTP Referer:</strong> ${escapeHtml(refText)}</span>
          </div>
          <div class="domain-paths"><strong>脱敏路径示例:</strong> ${paths || '/'}</div>
        </div>`;
      })
      .join('');
  }

  function renderEdges() {
    if (!state.edges || state.edges.length === 0) {
      el.edgeListContainer.innerHTML = '<div class="empty-state">暂无跨域名调用链记录。</div>';
      return;
    }
    const grouped = new Map();
    for (const edge of state.edges) {
      if (!grouped.has(edge.fromHost)) grouped.set(edge.fromHost, []);
      grouped.get(edge.fromHost).push(edge);
    }

    const html = [];
    for (const [parent, children] of grouped.entries()) {
      const childHtml = children
        .map(
          (c) => `<div class="edge-child">
            <span>&#8627; <code>${escapeHtml(c.toHost)}</code></span>
            <span>
              <span class="badge badge-core">${escapeHtml(c.via)}</span>
              <span>${escapeHtml(c.resourceTypes.join('/'))} (${c.count} 次)</span>
            </span>
          </div>`
        )
        .join('');
      html.push(`<div class="edge-group">
        <div class="edge-parent">调用父源：${escapeHtml(parent)}</div>
        ${childHtml}
      </div>`);
    }
    el.edgeListContainer.innerHTML = html.join('');
  }

  function renderEvents() {
    const showNoise = el.chkShowNoiseEvents.checked;
    const rows = state.events.filter((ev) => showNoise || !ev.isNoise).slice(-250);
    if (rows.length === 0) {
      el.eventsTbody.innerHTML = '<tr><td colspan="5" class="empty-cell">等待后台审计事件流...</td></tr>';
      return;
    }

    el.eventsTbody.innerHTML = rows
      .map((ev) => {
        const st = ev.status ?? '...';
        const stCls =
          ev.failed || st === 'ERR' || Number(st) >= 400
            ? 'status-err'
            : Number(st) >= 300 && Number(st) < 400
              ? 'status-redir'
              : st === '...'
                ? 'status-pending'
                : 'status-ok';
        const tags = [];
        if (ev.desensitized?.strippedQuery) tags.push('去Query');
        if (ev.desensitized?.strippedAuthHeaders) tags.push('去Auth/Cookie');
        if (ev.desensitized?.strippedBody) tags.push('去Body');
        if (ev.cdpOnlyCausal) tags.push('仅CDP因果');
        const tagText = tags.length ? ` <span class="badge badge-cdp">${escapeHtml(tags.join(' · '))}</span>` : '';

        return `<tr>
          <td>${escapeHtml(formatTime(ev.timestamp))}</td>
          <td class="${stCls}">${escapeHtml(st)}</td>
          <td>${escapeHtml(ev.method)} / ${escapeHtml(ev.resourceType)}</td>
          <td><strong>${escapeHtml(ev.hostname)}</strong>:${escapeHtml(ev.port)}${escapeHtml(ev.pathname)}${tagText}</td>
          <td>${escapeHtml(ev.initiatorHost || '-')} <small>(${escapeHtml(ev.initiatorType)})</small></td>
        </tr>`;
      })
      .join('');

    if (el.chkAutoScroll.checked) {
      el.eventsTableWrap.scrollTop = el.eventsTableWrap.scrollHeight;
    }
  }

  function renderAllAudit() {
    syncSelectionsWithDomains();
    renderSummary();
    renderDomains();
    renderEdges();
    renderEvents();
  }

  function applyAuditEventDelta(msg) {
    if (msg.summary) state.summary = msg.summary;
    if (Array.isArray(msg.domains)) state.domains = msg.domains;
    if (Array.isArray(msg.edges)) state.edges = msg.edges;
    if (msg.event) {
      const idx = state.events.findIndex((item) => item.id === msg.event.id);
      if (idx >= 0) state.events[idx] = msg.event;
      else {
        state.events.push(msg.event);
        if (state.events.length > 1500) state.events.shift();
      }
    }
    renderAllAudit();
  }

  function connectWs(sessionId) {
    if (state.ws) {
      try { state.ws.close(); } catch {}
      state.ws = null;
    }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/${sessionId}`);
    state.ws = ws;

    ws.onmessage = (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === 'frame') {
        renderFrameBase64(msg.data);
      } else if (msg.type === 'session_state') {
        updateSessionUi(msg.session);
      } else if (msg.type === 'audit_snapshot') {
        state.summary = msg.summary;
        state.domains = msg.domains || [];
        state.edges = msg.edges || [];
        state.events = msg.events || [];
        renderAllAudit();
      } else if (msg.type === 'audit_event') {
        applyAuditEventDelta(msg);
      } else if (msg.type === 'navigation_blocked') {
        showBlockedAlert(msg.reason || '该跳转因安全策略被拦截');
      } else if (msg.type === 'burned') {
        updateSessionUi(msg.session);
        showToast('隔离浏览器实例已销毁，临时目录已清除');
      } else if (msg.type === 'error') {
        showToast(msg.message || '操作异常');
      }
    };

    ws.onclose = () => {
      if (state.session?.status === 'active') {
        el.footerFps.textContent = '画面推流：连接已断开';
      }
    };
  }

  async function startSession(initialUrl = '') {
    hideBlockedAlert();
    if (state.session && state.session.status === 'active') {
      await burnCurrentSession(false);
    }

    state.selectedHosts.clear();
    state.userDeselectedHosts.clear();
    state.domains = [];
    state.edges = [];
    state.events = [];
    state.summary = null;
    state.frameTimes = [];
    renderAllAudit();

    el.statusPill.dataset.status = 'starting';
    el.statusText.textContent = '正在拉起隔离浏览器...';

    const res = await fetch('/api/sessions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        initialUrl,
        viewport: el.btnVpMobile.classList.contains('active') ? 'mobile' : 'desktop',
        allowIntranet: el.chkAllowIntranet.checked,
      }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      el.statusPill.dataset.status = 'idle';
      el.statusText.textContent = '启动失败';
      showBlockedAlert(data.error || '无法启动隔离浏览器会话');
      return;
    }

    if (data.audit) {
      state.summary = data.audit.summary;
      state.domains = data.audit.domains || [];
      state.edges = data.audit.edges || [];
      state.events = data.audit.events || [];
    }
    updateSessionUi(data.session);
    renderAllAudit();
    connectWs(data.session.sessionId);
    showToast('已拉起全新隔离浏览器沙箱，可开始访问与登录');
  }

  async function burnCurrentSession(notify = true) {
    if (!state.session) return;
    const sid = state.session.sessionId;
    const res = await fetch(`/api/sessions/${sid}/burn`, { method: 'POST' });
    const data = await res.json();
    if (data?.session) {
      updateSessionUi(data.session);
    }
    if (state.ws) {
      try { state.ws.close(); } catch {}
      state.ws = null;
    }
    if (notify) showToast('已停止采集，浏览器进程与临时目录已销毁');
  }

  // Toolbar & Form Listeners
  el.urlForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const url = el.urlInput.value.trim();
    if (!url) {
      showToast('请输入要访问的网址或域名');
      return;
    }
    hideBlockedAlert();
    if (!state.session || state.session.status !== 'active') {
      await startSession(url);
    } else {
      sendWs({ type: 'navigate', url });
      el.imeBridge.focus();
    }
  });

  document.querySelectorAll('.quick-chip').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetUrl = btn.dataset.url;
      el.urlInput.value = targetUrl;
      await startSession(targetUrl);
    });
  });

  el.btnNewSession.addEventListener('click', () => startSession(''));
  el.btnRestartFromBurn.addEventListener('click', () => startSession(el.urlInput.value.trim()));
  el.btnBurnSession.addEventListener('click', () => burnCurrentSession(true));
  el.btnClearAudit.addEventListener('click', () => {
    state.selectedHosts.clear();
    state.userDeselectedHosts.clear();
    sendWs({ type: 'clear_audit' });
  });
  el.btnBack.addEventListener('click', () => sendWs({ type: 'nav_action', action: 'back' }));
  el.btnForward.addEventListener('click', () => sendWs({ type: 'nav_action', action: 'forward' }));
  el.btnReload.addEventListener('click', () => sendWs({ type: 'nav_action', action: 'reload' }));
  el.btnCloseBlocked.addEventListener('click', hideBlockedAlert);

  el.btnVpDesktop.addEventListener('click', () => {
    el.btnVpDesktop.classList.add('active');
    el.btnVpMobile.classList.remove('active');
    sendWs({ type: 'set_viewport', viewport: 'desktop' });
  });

  el.btnVpMobile.addEventListener('click', () => {
    el.btnVpMobile.classList.add('active');
    el.btnVpDesktop.classList.remove('active');
    sendWs({ type: 'set_viewport', viewport: 'mobile' });
  });

  el.chkAllowIntranet.addEventListener('change', () => {
    sendWs({ type: 'set_allow_intranet', allowIntranet: el.chkAllowIntranet.checked });
  });

  el.tabStrip.addEventListener('click', (e) => {
    const closeBtn = e.target.closest('[data-close-tab]');
    if (closeBtn) {
      e.stopPropagation();
      sendWs({ type: 'close_tab', tabId: closeBtn.dataset.closeTab });
      return;
    }
    const tabItem = e.target.closest('[data-tab-id]');
    if (tabItem) {
      sendWs({ type: 'switch_tab', tabId: tabItem.dataset.tabId });
    }
  });

  // IME / Password passthrough bar
  el.btnToggleSecret.addEventListener('click', () => {
    const isPwd = el.imeTextInput.type === 'password';
    el.imeTextInput.type = isPwd ? 'text' : 'password';
    el.btnToggleSecret.textContent = isPwd ? '隐藏明文' : '显示明文';
  });

  function flushImeInput(submitEnter) {
    const text = el.imeTextInput.value;
    if (!text) return;
    sendWs({ type: 'insert_text', text, submitEnter });
    el.imeTextInput.value = '';
    el.imeBridge.focus();
  }

  el.btnSendText.addEventListener('click', () => flushImeInput(false));
  el.btnSendTextEnter.addEventListener('click', () => flushImeInput(true));
  el.imeTextInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      flushImeInput(true);
    }
  });

  // Canvas Mouse & Wheel Forwarding
  el.canvas.addEventListener('contextmenu', (e) => e.preventDefault());

  el.canvas.addEventListener('mousedown', (e) => {
    if (!state.session || state.session.status !== 'active') return;
    el.imeBridge.focus({ preventScroll: true });
    const pos = getRemoteCoords(e);
    sendWs({
      type: 'mouse',
      eventType: 'mousePressed',
      ...pos,
      button: mapMouseButton(e.button),
      buttons: e.buttons,
      clickCount: e.detail || 1,
      modifiers: getModifiers(e),
    });
  });

  el.canvas.addEventListener('mouseup', (e) => {
    if (!state.session || state.session.status !== 'active') return;
    const pos = getRemoteCoords(e);
    sendWs({
      type: 'mouse',
      eventType: 'mouseReleased',
      ...pos,
      button: mapMouseButton(e.button),
      buttons: e.buttons,
      clickCount: e.detail || 1,
      modifiers: getModifiers(e),
    });
  });

  el.canvas.addEventListener('mousemove', (e) => {
    if (!state.session || state.session.status !== 'active') return;
    const now = Date.now();
    if (now - state.lastMouseMoveSentAt < 25) return;
    state.lastMouseMoveSentAt = now;
    const pos = getRemoteCoords(e);
    sendWs({
      type: 'mouse',
      eventType: 'mouseMoved',
      ...pos,
      button: 'none',
      buttons: e.buttons,
      modifiers: getModifiers(e),
    });
  });

  el.canvas.addEventListener('wheel', (e) => {
    if (!state.session || state.session.status !== 'active') return;
    e.preventDefault();
    const pos = getRemoteCoords(e);
    sendWs({
      type: 'mouse',
      eventType: 'mouseWheel',
      ...pos,
      deltaX: e.deltaX,
      deltaY: e.deltaY,
      modifiers: getModifiers(e),
    });
  }, { passive: false });

  // Hidden IME bridge attached to canvas focus so direct typing & Chinese IME work seamlessly
  el.imeBridge.addEventListener('compositionstart', () => {
    state.isComposing = true;
  });

  el.imeBridge.addEventListener('compositionend', (e) => {
    state.isComposing = false;
    const text = e.data || el.imeBridge.value;
    if (text && state.session?.status === 'active') {
      sendWs({ type: 'insert_text', text, submitEnter: false });
    }
    el.imeBridge.value = '';
  });

  el.imeBridge.addEventListener('input', () => {
    if (state.isComposing) return;
    const text = el.imeBridge.value;
    if (text && state.session?.status === 'active') {
      sendWs({ type: 'insert_text', text, submitEnter: false });
    }
    el.imeBridge.value = '';
  });

  el.imeBridge.addEventListener('keydown', (e) => {
    if (!state.session || state.session.status !== 'active' || state.isComposing) return;
    if (e.key === 'Process' || e.keyCode === 229) return;
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      // Let 'input' event insert printable characters reliably without double typing.
      return;
    }
    e.preventDefault();
    sendWs({
      type: 'key',
      eventType: 'keyDown',
      key: e.key,
      code: e.code,
      windowsVirtualKeyCode: e.keyCode || 0,
      modifiers: getModifiers(e),
    });
  });

  el.imeBridge.addEventListener('keyup', (e) => {
    if (!state.session || state.session.status !== 'active' || state.isComposing) return;
    if (e.key === 'Process' || e.keyCode === 229) return;
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) return;
    sendWs({
      type: 'key',
      eventType: 'keyUp',
      key: e.key,
      code: e.code,
      windowsVirtualKeyCode: e.keyCode || 0,
      modifiers: getModifiers(e),
    });
  });

  // Right Pane Tabs & Filters
  document.querySelectorAll('.audit-tab').forEach((tabBtn) => {
    tabBtn.addEventListener('click', () => {
      const target = tabBtn.dataset.tab;
      state.activeAuditTab = target;
      document.querySelectorAll('.audit-tab').forEach((b) => b.classList.toggle('active', b === tabBtn));
      document.getElementById('panelDomains').classList.toggle('active', target === 'domains');
      document.getElementById('panelEdges').classList.toggle('active', target === 'edges');
      document.getElementById('panelEvents').classList.toggle('active', target === 'events');
    });
  });

  el.domainSearch.addEventListener('input', () => {
    state.searchQuery = el.domainSearch.value;
    renderDomains();
  });

  el.tierPills.addEventListener('click', (e) => {
    const pill = e.target.closest('.pill');
    if (!pill) return;
    state.activeTier = pill.dataset.tier;
    el.tierPills.querySelectorAll('.pill').forEach((p) => p.classList.toggle('active', p === pill));
    renderDomains();
  });

  el.domainListContainer.addEventListener('change', (e) => {
    const chk = e.target.closest('.domain-chk');
    if (!chk) return;
    const host = chk.dataset.host;
    if (chk.checked) {
      state.selectedHosts.add(host);
      state.userDeselectedHosts.delete(host);
    } else {
      state.selectedHosts.delete(host);
      state.userDeselectedHosts.add(host);
    }
    el.selectedCount.textContent = String(state.selectedHosts.size);
  });

  el.btnSelectRecommended.addEventListener('click', () => {
    state.selectedHosts.clear();
    state.userDeselectedHosts.clear();
    for (const d of state.domains) {
      if (d.recommended) state.selectedHosts.add(d.hostname);
    }
    renderDomains();
    el.selectedCount.textContent = String(state.selectedHosts.size);
  });

  el.btnSelectNone.addEventListener('click', () => {
    for (const d of state.domains) {
      state.userDeselectedHosts.add(d.hostname);
    }
    state.selectedHosts.clear();
    renderDomains();
    el.selectedCount.textContent = '0';
  });

  el.chkShowNoiseEvents.addEventListener('change', renderEvents);

  // Copy & Exports
  el.btnCopyHosts.addEventListener('click', async () => {
    const hosts = [...state.selectedHosts];
    if (hosts.length === 0) {
      showToast('请至少勾选一个域名');
      return;
    }
    try {
      await navigator.clipboard.writeText(hosts.join('\n'));
      showToast(`已复制 ${hosts.length} 个 SNI / 域名到剪贴板`);
    } catch {
      showToast('剪贴板写入受限，请使用导出 TXT');
    }
  });

  function triggerExport(format) {
    if (!state.session) return;
    const hosts = [...state.selectedHosts];
    const params = new URLSearchParams({ format });
    if (hosts.length > 0) params.set('hosts', hosts.join(','));
    else params.set('onlyRecommended', '1');
    window.location.href = `/api/sessions/${state.session.sessionId}/export?${params.toString()}`;
  }

  el.btnExportJson.addEventListener('click', () => triggerExport('json'));
  el.btnExportCsv.addEventListener('click', () => triggerExport('csv'));
  el.btnExportTxt.addEventListener('click', () => triggerExport('txt'));
})();
