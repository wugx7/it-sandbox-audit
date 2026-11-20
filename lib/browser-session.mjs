import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { AuditEngine, sanitizeUrl } from './audit-engine.mjs';
import { CdpClient } from './cdp-client.mjs';
import { validateNavigationUrl } from './ssrf-guard.mjs';

const execFileAsync = promisify(execFile);

const VIEWPORTS = {
  desktop: {
    width: 1280,
    height: 800,
    mobile: false,
    userAgent: '',
  },
  mobile: {
    width: 390,
    height: 844,
    mobile: true,
    userAgent:
      'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
  },
};

export function detectBrowserExecutable() {
  const candidates = [
    process.env.CHROME_PATH,
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Google\\Chrome\\Application\\chrome.exe') : '',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function sanitizeDisplayUrl(rawUrl) {
  if (rawUrl === 'about:blank') return 'about:blank';
  return sanitizeUrl(rawUrl).sanitizedUrl || '';
}

function sanitizeTabTitle(rawTitle, safeUrl) {
  const t = String(rawTitle || '').trim();
  if (!t) return safeUrl || '新标签页';
  if (/^(https?:\/\/)?[a-zA-Z0-9.-]+(:\d+)?\/[^\s]*[?#]/i.test(t) || /[?&][a-zA-Z0-9_.-]+=/.test(t)) {
    return t.split(/[?#]/)[0] || safeUrl || '新标签页';
  }
  return t;
}

export class BrowserSession extends EventEmitter {
  constructor(options = {}) {
    super();
    this.id = options.id || crypto.randomUUID();
    this.createdAt = new Date().toISOString();
    this.ttlSeconds = Number(options.ttlSeconds || 600);
    this.expiresAt = new Date(Date.now() + this.ttlSeconds * 1000).toISOString();
    this.viewportMode = options.viewport === 'mobile' ? 'mobile' : 'desktop';
    this.allowIntranet = Boolean(options.allowIntranet);
    this.allowLoopbackTest = Boolean(options.allowLoopbackTest);
    this.serverPort = Number(options.serverPort || 3780);
    this.executablePath = options.executablePath || detectBrowserExecutable();

    this.status = 'starting'; // starting | active | burning | burned | error
    this.debugPort = null;
    this.userDataDir = null;
    this.proc = null;
    this.cdp = null;

    this.auditEngine = new AuditEngine();
    this.sessions = new Map(); // cdpSessionId -> session metadata
    this.tabs = new Map(); // targetId -> tab metadata
    this.pendingAttachPromises = new Set();
    this.activeTabId = null;
    this.screencastSessionId = null;
    this.ttlTimer = null;
    this.burnPromise = null;
    this.burnedInfo = null;
    this.lastFrameAt = 0;
    this.fallbackShotTimer = null;
  }

  getPublicState() {
    const tabs = [];
    for (const tab of this.tabs.values()) {
      const safeUrl = sanitizeDisplayUrl(tab.url);
      tabs.push({
        tabId: tab.tabId,
        title: sanitizeTabTitle(tab.title, safeUrl),
        url: safeUrl,
        active: tab.tabId === this.activeTabId,
      });
    }

    const vp = VIEWPORTS[this.viewportMode];
    return {
      sessionId: this.id,
      status: this.status,
      createdAt: this.createdAt,
      expiresAt: this.expiresAt,
      ttlSeconds: this.ttlSeconds,
      viewportMode: this.viewportMode,
      viewport: { width: vp.width, height: vp.height },
      allowIntranet: this.allowIntranet,
      browserPath: this.executablePath ? path.basename(this.executablePath) : null,
      tempDirHint: this.userDataDir ? path.basename(this.userDataDir) : null,
      activeTabId: this.activeTabId,
      tabs,
      burnedInfo: this.burnedInfo,
    };
  }

  async start({ initialUrl } = {}) {
    if (!this.executablePath) {
      this.status = 'error';
      throw new Error('本机未检测到 Chrome 或 Edge 浏览器，无法启动隔离沙箱');
    }

    let initialVerdict = null;
    if (initialUrl) {
      initialVerdict = await validateNavigationUrl(initialUrl, {
        allowIntranet: this.allowIntranet,
        allowLoopbackTest: this.allowLoopbackTest,
        blockedSelfPort: this.serverPort,
      });
      if (!initialVerdict.ok) {
        const err = new Error(initialVerdict.reason);
        err.code = initialVerdict.code;
        err.statusCode = 400;
        throw err;
      }
    }

    this.debugPort = await findFreePort();
    this.userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sandbox-audit-'));

    const args = [
      '--headless=new',
      `--remote-debugging-port=${this.debugPort}`,
      '--remote-debugging-address=127.0.0.1',
      `--user-data-dir=${this.userDataDir}`,
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-sync',
      '--metrics-recording-only',
      '--disable-default-apps',
      '--disable-extensions',
      '--disable-client-side-phishing-detection',
      '--disable-domain-reliability',
      '--safebrowsing-disable-auto-update',
      '--disable-features=OptimizationHints,MediaRouter,DialMediaRouteProvider,CalculateNativeWinOcclusion,Translate',
      '--password-store=basic',
      '--mute-audio',
      '--window-size=1280,800',
      'about:blank',
    ];

    let stderrTail = '';
    this.proc = spawn(this.executablePath, args, {
      stdio: ['ignore', 'ignore', 'pipe'],
      windowsHide: true,
    });

    this.proc.stderr?.on('data', (chunk) => {
      stderrTail = (stderrTail + chunk.toString('utf8')).slice(-2048);
    });

    this.proc.once('exit', () => {
      if (this.status === 'active') {
        this.burn('browser_exited').catch(() => {});
      }
    });

    try {
      const version = await this._waitForCdpVersion(12000);
      this.cdp = new CdpClient();
      await this.cdp.connect(version.webSocketDebuggerUrl);
      this.cdp.on('event', (method, params, sessionId) => {
        this._handleCdpEvent(method, params, sessionId);
      });

      await this.cdp.send('Target.setDiscoverTargets', { discover: true });
      await this.cdp.send('Target.setAutoAttach', {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true,
      });

      // Wait for initial page auto-attach; attach or create explicitly if needed.
      for (let i = 0; i < 40 && this.tabs.size === 0; i++) {
        await sleep(50);
      }
      if (this.pendingAttachPromises.size > 0) {
        await Promise.allSettled([...this.pendingAttachPromises]);
      }
      if (this.tabs.size === 0) {
        const { targetInfos } = await this.cdp.send('Target.getTargets');
        let pageInfo = (targetInfos || []).find((t) => t.type === 'page');
        if (!pageInfo) {
          const created = await this.cdp.send('Target.createTarget', { url: 'about:blank' });
          if (created?.targetId) {
            pageInfo = { targetId: created.targetId, type: 'page', url: 'about:blank', title: '新标签页' };
          }
        }
        if (pageInfo) {
          const attached = await this.cdp.send('Target.attachToTarget', {
            targetId: pageInfo.targetId,
            flatten: true,
          });
          if (attached?.sessionId && !this.sessions.has(attached.sessionId)) {
            await this._trackAttach({
              sessionId: attached.sessionId,
              targetInfo: pageInfo,
            });
          }
        }
      }
      if (this.pendingAttachPromises.size > 0) {
        await Promise.allSettled([...this.pendingAttachPromises]);
      }

      this.status = 'active';
      this.ttlTimer = setTimeout(() => {
        this.burn('ttl_expired').catch(() => {});
      }, this.ttlSeconds * 1000);
      this.ttlTimer.unref?.();

      if (initialVerdict?.ok) {
        await this.navigate(initialVerdict.normalizedUrl);
      } else {
        this._scheduleFallbackScreenshot();
      }

      this._emitState();
      return this.getPublicState();
    } catch (err) {
      await this.burn('startup_failed').catch(() => {});
      const detail = stderrTail ? ` (${stderrTail.trim().split('\n').pop()})` : '';
      const wrapped = new Error(`隔离浏览器启动失败: ${err.message}${detail}`);
      wrapped.code = err.code || 'BROWSER_START_FAILED';
      throw wrapped;
    }
  }

  async _waitForCdpVersion(timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (!this.proc || this.proc.exitCode !== null) {
        throw new Error('浏览器进程提前退出');
      }
      try {
        const res = await fetch(`http://127.0.0.1:${this.debugPort}/json/version`);
        if (res.ok) {
          const data = await res.json();
          if (data?.webSocketDebuggerUrl) return data;
        }
      } catch {}
      await sleep(120);
    }
    throw new Error('等待 CDP 调试端口超时');
  }

  _handleCdpEvent(method, params, cdpSessionId) {
    if (this.status === 'burned' || this.status === 'burning') return;

    if (method === 'Target.attachedToTarget') {
      this._trackAttach(params).catch(() => {});
      return;
    }

    if (method === 'Target.detachedFromTarget') {
      this._onDetachedFromTarget(params).catch(() => {});
      return;
    }

    if (method === 'Target.targetInfoChanged') {
      const info = params?.targetInfo;
      if (info && this.tabs.has(info.targetId)) {
        const tab = this.tabs.get(info.targetId);
        const safeUrl = sanitizeDisplayUrl(info.url);
        if (safeUrl) tab.url = safeUrl;
        if (info.title) tab.title = sanitizeTabTitle(info.title, tab.url);
        this._emitState();
      }
      return;
    }

    if (method === 'Page.screencastFrame') {
      if (cdpSessionId) {
        this.cdp?.send('Page.screencastFrameAck', { sessionId: params.sessionId }, cdpSessionId).catch(() => {});
      }
      const sess = this.sessions.get(cdpSessionId);
      if (sess && sess.targetId === this.activeTabId) {
        this.lastFrameAt = Date.now();
        this.emit('frame', {
          type: 'frame',
          tabId: sess.targetId,
          data: params.data,
          metadata: params.metadata || {},
          timestamp: Date.now(),
        });
      }
      return;
    }

    if (method === 'Page.frameNavigated') {
      const frame = params?.frame;
      if (frame && !frame.parentId) {
        const sess = this.sessions.get(cdpSessionId);
        const tab = sess ? this.tabs.get(sess.targetId) : null;
        if (tab) {
          tab.mainFrameId = frame.id;
          const safeUrl = sanitizeDisplayUrl(frame.url);
          if (safeUrl) tab.url = safeUrl;
          this._emitState();
        }
        if (frame.url && frame.url !== 'about:blank') {
          this._checkRuntimeUrlSsrf(frame.url, cdpSessionId);
        }
      }
      return;
    }

    if (method === 'Page.loadEventFired') {
      const sess = this.sessions.get(cdpSessionId);
      if (sess && sess.targetId === this.activeTabId) {
        this._scheduleFallbackScreenshot(250);
      }
      return;
    }

    if (method === 'Network.requestWillBeSent') {
      const sess = this.sessions.get(cdpSessionId);
      const tab = sess ? this.tabs.get(sess.targetId) : null;
      const isMainFrame = Boolean(tab && (!tab.mainFrameId || params.frameId === tab.mainFrameId));

      if (params.type === 'Document' && isMainFrame && params.request?.url && params.request.url !== 'about:blank') {
        this._checkRuntimeUrlSsrf(params.request.url, cdpSessionId);
      }

      const res = this.auditEngine.recordRequestWillBeSent(params, {
        tabId: sess?.targetId || 'main',
        isMainFrame,
      });
      if (res) {
        this._emitAuditDelta(res.event, res.domain);
      }
      return;
    }

    if (method === 'Network.responseReceived') {
      const res = this.auditEngine.recordResponseReceived(params);
      if (res) {
        this._emitAuditDelta(res.event, res.domain);
      }
      return;
    }

    if (method === 'Network.loadingFailed') {
      const res = this.auditEngine.recordLoadingFailed(params);
      if (res) {
        this._emitAuditDelta(res.event, res.domain);
      }
      return;
    }

    if (method === 'Network.webSocketCreated') {
      const sess = this.sessions.get(cdpSessionId);
      const res = this.auditEngine.recordWebSocketCreated(params, {
        tabId: sess?.targetId || 'main',
      });
      if (res) {
        this._emitAuditDelta(res.event, res.domain);
      }
    }
  }

  _trackAttach(params) {
    const p = this._onAttachedToTarget(params).finally(() => {
      this.pendingAttachPromises.delete(p);
    });
    this.pendingAttachPromises.add(p);
    return p;
  }

  async _onAttachedToTarget({ sessionId, targetInfo }) {
    if (!sessionId || !targetInfo || this.sessions.has(sessionId)) return;

    const initialSafeUrl = sanitizeDisplayUrl(targetInfo.url) || 'about:blank';
    const meta = {
      sessionId,
      targetId: targetInfo.targetId,
      type: targetInfo.type,
      url: initialSafeUrl,
      title: sanitizeTabTitle(targetInfo.title, initialSafeUrl),
    };
    this.sessions.set(sessionId, meta);

    let tab = null;
    if (targetInfo.type === 'page') {
      tab = {
        tabId: targetInfo.targetId,
        cdpSessionId: sessionId,
        url: initialSafeUrl,
        title: sanitizeTabTitle(targetInfo.title, initialSafeUrl),
        mainFrameId: null,
      };
      this.tabs.set(tab.tabId, tab);
      if (!this.activeTabId) {
        this.activeTabId = tab.tabId;
      }
    }

    await this.cdp.send(
      'Network.enable',
      { maxTotalBufferSize: 0, maxResourceBufferSize: 0, maxPostDataSize: 0 },
      sessionId
    ).catch(() => {});

    this.cdp.send('Network.setCacheDisabled', { cacheDisabled: true }, sessionId).catch(() => {});
    this.cdp.send('Network.setBypassServiceWorker', { bypass: true }, sessionId).catch(() => {});
    this.cdp.send(
      'Target.setAutoAttach',
      { autoAttach: true, waitForDebuggerOnStart: false, flatten: true },
      sessionId
    ).catch(() => {});

    if (tab) {
      await this.cdp.send('Page.enable', {}, sessionId).catch(() => {});
      const frameTreeRes = await this.cdp.send('Page.getFrameTree', {}, sessionId).catch(() => null);
      if (frameTreeRes?.frameTree?.frame?.id) {
        tab.mainFrameId = frameTreeRes.frameTree.frame.id;
      }

      await this._applyViewportToSession(sessionId);
      await this.switchTab(tab.tabId);
    }
  }

  async _onDetachedFromTarget({ sessionId }) {
    const sess = this.sessions.get(sessionId);
    if (!sess) return;
    this.sessions.delete(sessionId);

    if (sess.type === 'page' && this.tabs.has(sess.targetId)) {
      this.tabs.delete(sess.targetId);
      if (this.activeTabId === sess.targetId) {
        this.activeTabId = null;
        this.screencastSessionId = null;
        const remaining = [...this.tabs.keys()];
        if (remaining.length > 0) {
          await this.switchTab(remaining[remaining.length - 1]);
        }
      }
      this._emitState();
    }
  }

  async _applyViewportToSession(cdpSessionId) {
    const vp = VIEWPORTS[this.viewportMode];
    await this.cdp.send(
      'Emulation.setDeviceMetricsOverride',
      {
        width: vp.width,
        height: vp.height,
        deviceScaleFactor: 1,
        mobile: vp.mobile,
      },
      cdpSessionId
    ).catch(() => {});

    await this.cdp.send(
      'Emulation.setTouchEmulationEnabled',
      { enabled: vp.mobile, maxTouchPoints: vp.mobile ? 5 : 1 },
      cdpSessionId
    ).catch(() => {});

    await this.cdp.send(
      'Emulation.setUserAgentOverride',
      { userAgent: vp.userAgent },
      cdpSessionId
    ).catch(() => {});
  }

  async _startScreencastOnActive() {
    const tab = this.tabs.get(this.activeTabId);
    if (!tab || !this.cdp) return;

    if (this.screencastSessionId && this.screencastSessionId !== tab.cdpSessionId) {
      await this.cdp.send('Page.stopScreencast', {}, this.screencastSessionId).catch(() => {});
    }

    const vp = VIEWPORTS[this.viewportMode];
    this.screencastSessionId = tab.cdpSessionId;
    await this.cdp.send(
      'Page.startScreencast',
      {
        format: 'jpeg',
        quality: 65,
        maxWidth: vp.width,
        maxHeight: vp.height,
        everyNthFrame: 1,
      },
      tab.cdpSessionId
    ).catch(() => {});

    this._scheduleFallbackScreenshot(350);
  }

  _scheduleFallbackScreenshot(delayMs = 400) {
    clearTimeout(this.fallbackShotTimer);
    const scheduledAt = Date.now();
    this.fallbackShotTimer = setTimeout(async () => {
      if (this.status !== 'active' || !this.cdp) return;
      if (this.lastFrameAt >= scheduledAt) return;
      const tab = this.tabs.get(this.activeTabId);
      if (!tab) return;
      try {
        const res = await this.cdp.send(
          'Page.captureScreenshot',
          { format: 'jpeg', quality: 65 },
          tab.cdpSessionId,
          5000
        );
        if (res?.data && this.status === 'active') {
          const vp = VIEWPORTS[this.viewportMode];
          this.lastFrameAt = Date.now();
          this.emit('frame', {
            type: 'frame',
            tabId: tab.tabId,
            data: res.data,
            metadata: { deviceWidth: vp.width, deviceHeight: vp.height },
            timestamp: Date.now(),
          });
        }
      } catch {}
    }, delayMs);
    this.fallbackShotTimer.unref?.();
  }

  _checkRuntimeUrlSsrf(rawUrl, cdpSessionId) {
    if (!rawUrl || rawUrl === 'about:blank') return;
    validateNavigationUrl(rawUrl, {
      allowIntranet: this.allowIntranet,
      allowLoopbackTest: this.allowLoopbackTest,
      blockedSelfPort: this.serverPort,
    })
      .then((verdict) => {
        if (!verdict.ok && this.status === 'active' && this.cdp) {
          this.cdp.send('Page.stopLoading', {}, cdpSessionId).catch(() => {});
          this.cdp.send('Page.navigate', { url: 'about:blank' }, cdpSessionId).catch(() => {});
          const safeUrl = sanitizeUrl(rawUrl).sanitizedUrl || rawUrl.split('?')[0];
          this.emit('navigation_blocked', {
            type: 'navigation_blocked',
            url: safeUrl,
            code: verdict.code,
            reason: verdict.reason,
          });
        }
      })
      .catch(() => {});
  }

  async navigate(rawUrl) {
    if (this.status !== 'active') throw new Error('会话未处于活动状态');
    const verdict = await validateNavigationUrl(rawUrl, {
      allowIntranet: this.allowIntranet,
      allowLoopbackTest: this.allowLoopbackTest,
      blockedSelfPort: this.serverPort,
    });
    if (!verdict.ok) {
      this.emit('navigation_blocked', {
        type: 'navigation_blocked',
        url: String(rawUrl || '').split('?')[0],
        code: verdict.code,
        reason: verdict.reason,
      });
      return { ok: false, code: verdict.code, reason: verdict.reason };
    }

    const tab = this.tabs.get(this.activeTabId);
    if (!tab) throw new Error('没有可用的活动标签页');

    this.auditEngine.markPrimaryHost(verdict.normalizedUrl);
    await this.cdp.send('Page.navigate', { url: verdict.normalizedUrl }, tab.cdpSessionId);
    this._scheduleFallbackScreenshot(500);
    return { ok: true, url: verdict.normalizedUrl };
  }

  async navAction(action) {
    if (this.status !== 'active') return;
    const tab = this.tabs.get(this.activeTabId);
    if (!tab) return;

    if (action === 'reload') {
      await this.cdp.send('Page.reload', { ignoreCache: true }, tab.cdpSessionId).catch(() => {});
      this._scheduleFallbackScreenshot(400);
      return;
    }

    const hist = await this.cdp.send('Page.getNavigationHistory', {}, tab.cdpSessionId).catch(() => null);
    if (!hist || !Array.isArray(hist.entries)) return;
    const nextIdx = action === 'back' ? hist.currentIndex - 1 : action === 'forward' ? hist.currentIndex + 1 : -1;
    if (nextIdx >= 0 && nextIdx < hist.entries.length) {
      const targetEntry = hist.entries[nextIdx];
      await this.cdp.send('Page.navigateToHistoryEntry', { entryId: targetEntry.id }, tab.cdpSessionId).catch(() => {});
      this._scheduleFallbackScreenshot(400);
    }
  }

  async switchTab(tabId) {
    const tab = this.tabs.get(tabId);
    if (!tab || !this.cdp) return;
    this.activeTabId = tabId;
    await this.cdp.send('Target.activateTarget', { targetId: tabId }).catch(() => {});
    await this._applyViewportToSession(tab.cdpSessionId);
    await this._startScreencastOnActive();
    this._emitState();
  }

  async closeTab(tabId) {
    if (this.tabs.size <= 1) return;
    await this.cdp?.send('Target.closeTarget', { targetId: tabId }).catch(() => {});
  }

  async setViewport(mode) {
    this.viewportMode = mode === 'mobile' ? 'mobile' : 'desktop';
    for (const tab of this.tabs.values()) {
      await this._applyViewportToSession(tab.cdpSessionId);
    }
    await this._startScreencastOnActive();
    this._emitState();
  }

  async setAllowIntranet(flag) {
    this.allowIntranet = Boolean(flag);
    this._emitState();
  }

  async dispatchMouse(payload) {
    if (this.status !== 'active') return;
    const tab = this.tabs.get(this.activeTabId);
    if (!tab) return;

    const eventType = payload.eventType || (payload.type !== 'mouse' ? payload.type : '') || 'mouseMoved';
    const params = {
      type: eventType,
      x: Math.round(Number(payload.x) || 0),
      y: Math.round(Number(payload.y) || 0),
      modifiers: Number(payload.modifiers) || 0,
      button: payload.button || 'none',
      buttons: Number(payload.buttons) || 0,
      clickCount: Number(payload.clickCount) || 0,
    };

    if (params.type === 'mouseWheel') {
      params.deltaX = Number(payload.deltaX) || 0;
      params.deltaY = Number(payload.deltaY) || 0;
    }

    await this.cdp.send('Input.dispatchMouseEvent', params, tab.cdpSessionId).catch(() => {});
  }

  async dispatchKey(payload) {
    if (this.status !== 'active') return;
    const tab = this.tabs.get(this.activeTabId);
    if (!tab) return;

    const rawType = payload.eventType || (payload.type !== 'key' ? payload.type : '') || 'keyDown';
    const type = rawType === 'keyUp' ? 'keyUp' : rawType === 'char' ? 'char' : 'keyDown';
    const params = {
      type,
      modifiers: Number(payload.modifiers) || 0,
      key: payload.key || '',
      code: payload.code || '',
      windowsVirtualKeyCode: Number(payload.windowsVirtualKeyCode) || 0,
      nativeVirtualKeyCode: Number(payload.windowsVirtualKeyCode) || 0,
    };

    if (typeof payload.text === 'string' && payload.text.length > 0) {
      params.text = payload.text;
      params.unmodifiedText = payload.unmodifiedText || payload.text;
    } else if (type === 'keyDown' && payload.key === 'Enter') {
      params.text = '\r';
      params.unmodifiedText = '\r';
    }

    await this.cdp.send('Input.dispatchKeyEvent', params, tab.cdpSessionId).catch(() => {});
  }

  async insertText(text, submitEnter = false) {
    if (this.status !== 'active') return;
    const tab = this.tabs.get(this.activeTabId);
    if (!tab || typeof text !== 'string' || text.length === 0) return;

    // Never log text payload: may contain user passwords or PII.
    await this.cdp.send('Input.insertText', { text }, tab.cdpSessionId).catch(() => {});
    if (submitEnter) {
      await this.cdp.send(
        'Input.dispatchKeyEvent',
        { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r', unmodifiedText: '\r' },
        tab.cdpSessionId
      ).catch(() => {});
      await this.cdp.send(
        'Input.dispatchKeyEvent',
        { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 },
        tab.cdpSessionId
      ).catch(() => {});
    }
    this._scheduleFallbackScreenshot(250);
  }

  clearAudit() {
    this.auditEngine.reset();
    const activeTab = this.tabs.get(this.activeTabId);
    if (activeTab?.url && activeTab.url !== 'about:blank') {
      this.auditEngine.markPrimaryHost(activeTab.url);
    }
    this.emit('audit_snapshot', {
      type: 'audit_snapshot',
      ...this.auditEngine.getSnapshot(),
    });
  }

  _emitState() {
    this.emit('state', {
      type: 'session_state',
      session: this.getPublicState(),
    });
  }

  _emitAuditDelta(event, domain) {
    const domains = this.auditEngine.getDomainList();
    this.emit('audit_event', {
      type: 'audit_event',
      event,
      domain,
      summary: this.auditEngine.getSummary(domains),
      domains,
      edges: this.auditEngine.getEdges(),
    });
  }

  async burn(reason = 'user_requested') {
    if (this.burnPromise) return this.burnPromise;
    this.burnPromise = this._performBurn(reason);
    return this.burnPromise;
  }

  async _performBurn(reason) {
    if (this.status === 'burned' && this.burnedInfo) return this.burnedInfo;
    this.status = 'burning';
    clearTimeout(this.ttlTimer);
    clearTimeout(this.fallbackShotTimer);

    if (this.cdp) {
      if (this.screencastSessionId) {
        await this.cdp.send('Page.stopScreencast', {}, this.screencastSessionId, 1000).catch(() => {});
      }
      await this.cdp.send('Browser.close', {}, undefined, 1500).catch(() => {});
      this.cdp.close();
      this.cdp = null;
    }

    if (this.proc) {
      const pid = this.proc.pid;
      const exited = await new Promise((resolve) => {
        if (this.proc.exitCode !== null) return resolve(true);
        const timer = setTimeout(() => resolve(false), 1200);
        this.proc.once('exit', () => {
          clearTimeout(timer);
          resolve(true);
        });
      });

      if (!exited && pid) {
        if (process.platform === 'win32') {
          await execFileAsync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true }).catch(() => {});
        } else {
          try { process.kill(pid, 'SIGKILL'); } catch {}
        }
        await sleep(300);
      } else if (pid && process.platform === 'win32') {
        // Ensure any detached GPU/renderer child holding temp dir locks is also gone.
        await execFileAsync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true }).catch(() => {});
      }
      this.proc = null;
    }

    let profileDeleted = true;
    const tempDirHint = this.userDataDir ? path.basename(this.userDataDir) : null;
    if (this.userDataDir && fs.existsSync(this.userDataDir)) {
      profileDeleted = false;
      for (let attempt = 0; attempt < 8; attempt++) {
        try {
          fs.rmSync(this.userDataDir, { recursive: true, force: true });
        } catch {}
        if (!fs.existsSync(this.userDataDir)) {
          profileDeleted = true;
          break;
        }
        await sleep(250);
      }
    }

    this.tabs.clear();
    this.sessions.clear();
    this.activeTabId = null;
    this.screencastSessionId = null;
    this.status = 'burned';
    this.burnedInfo = {
      reason,
      burnedAt: new Date().toISOString(),
      profileDeleted,
      tempDirHint,
    };

    this._emitState();
    this.emit('burned', {
      type: 'burned',
      burnedInfo: this.burnedInfo,
      session: this.getPublicState(),
    });
    return this.burnedInfo;
  }
}
