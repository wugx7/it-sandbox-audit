import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BrowserSession, detectBrowserExecutable } from './lib/browser-session.mjs';
import { attachWebSocketServer } from './lib/ws-server.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function sendJson(res, statusCode, obj, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(reqPath, res) {
  const rel = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, rel);
  const publicPrefix = PUBLIC_DIR.endsWith(path.sep) ? PUBLIC_DIR : `${PUBLIC_DIR}${path.sep}`;
  if (resolved !== PUBLIC_DIR && !resolved.startsWith(publicPrefix)) {
    sendJson(res, 403, { ok: false, error: 'Forbidden' });
    return;
  }

  fs.readFile(resolved, (err, data) => {
    if (err) {
      if (err.code === 'ENOENT' || err.code === 'EISDIR') {
        sendJson(res, 404, { ok: false, error: 'Not Found' });
      } else {
        sendJson(res, 500, { ok: false, error: 'Static read error' });
      }
      return;
    }
    const ext = path.extname(resolved).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Content-Length': data.length,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(data);
  });
}

export async function createDemoServer(options = {}) {
  const host = options.host || process.env.HOST || '127.0.0.1';
  const port = options.port !== undefined ? Number(options.port) : Number(process.env.PORT || 3780);
  const maxSessions = Number(options.maxSessions || process.env.MAX_SESSIONS || 3);
  const allowLoopbackTest =
    options.allowLoopbackTest !== undefined
      ? Boolean(options.allowLoopbackTest)
      : process.env.ALLOW_LOOPBACK_TEST === '1';

  const sessions = new Map();
  let actualPort = port;

  function activeSessionCount() {
    let count = 0;
    for (const s of sessions.values()) {
      if (s.status === 'starting' || s.status === 'active' || s.status === 'burning') {
        count += 1;
      }
    }
    return count;
  }

  const httpServer = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${host}:${actualPort || 3780}`);
    const pathname = reqUrl.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          ok: true,
          browserExecutable: detectBrowserExecutable(),
          activeSessions: activeSessionCount(),
          totalSessions: sessions.size,
          maxSessions,
          port: actualPort,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/sessions') {
        if (activeSessionCount() >= maxSessions) {
          sendJson(res, 429, {
            ok: false,
            code: 'MAX_SESSIONS_REACHED',
            error: `当前并发沙箱已达上限 (${maxSessions})，请先结束并销毁已有采集会话`,
          });
          return;
        }

        const body = await readJsonBody(req);
        const session = new BrowserSession({
          viewport: body.viewport === 'mobile' ? 'mobile' : 'desktop',
          allowIntranet: Boolean(body.allowIntranet),
          ttlSeconds: Math.min(Math.max(Number(body.ttlSeconds || 600), 30), 1800),
          allowLoopbackTest,
          serverPort: actualPort,
          executablePath: options.executablePath || undefined,
        });

        sessions.set(session.id, session);
        try {
          const publicState = await session.start({ initialUrl: body.initialUrl || '' });
          sendJson(res, 201, {
            ok: true,
            session: publicState,
            audit: session.auditEngine.getSnapshot(),
          });
        } catch (err) {
          sessions.delete(session.id);
          sendJson(res, err.statusCode || 500, {
            ok: false,
            code: err.code || 'SESSION_START_FAILED',
            error: err.message,
          });
        }
        return;
      }

      const auditMatch = pathname.match(/^\/api\/sessions\/([a-zA-Z0-9-]+)\/audit$/);
      if (method === 'GET' && auditMatch) {
        const session = sessions.get(auditMatch[1]);
        if (!session) {
          sendJson(res, 404, { ok: false, error: '会话不存在或已过期' });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          session: session.getPublicState(),
          ...session.auditEngine.getSnapshot(),
        });
        return;
      }

      const burnMatch = pathname.match(/^\/api\/sessions\/([a-zA-Z0-9-]+)\/burn$/);
      if (method === 'POST' && burnMatch) {
        const session = sessions.get(burnMatch[1]);
        if (!session) {
          sendJson(res, 404, { ok: false, error: '会话不存在' });
          return;
        }
        const burnedInfo = await session.burn('user_requested');
        sendJson(res, 200, {
          ok: true,
          burnedInfo,
          session: session.getPublicState(),
        });
        return;
      }

      const exportMatch = pathname.match(/^\/api\/sessions\/([a-zA-Z0-9-]+)\/export$/);
      if (method === 'GET' && exportMatch) {
        const session = sessions.get(exportMatch[1]);
        if (!session) {
          sendJson(res, 404, { ok: false, error: '会话不存在' });
          return;
        }

        const format = String(reqUrl.searchParams.get('format') || 'json').toLowerCase();
        const onlyRecommended = reqUrl.searchParams.get('onlyRecommended') === '1';
        const hostsParam = reqUrl.searchParams.get('hosts');
        const selectedHosts = hostsParam
          ? hostsParam.split(',').map((h) => h.trim()).filter(Boolean)
          : null;
        const shortId = session.id.slice(0, 8);

        if (format === 'csv') {
          const csv = session.auditEngine.exportCsv({ onlyRecommended, selectedHosts });
          const buf = Buffer.from(csv, 'utf8');
          res.writeHead(200, {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Length': buf.length,
            'Content-Disposition': `attachment; filename="whitelist-audit-${shortId}.csv"`,
            'Cache-Control': 'no-store',
          });
          res.end(buf);
          return;
        }

        if (format === 'txt') {
          const txt = session.auditEngine.exportTxt({ onlyRecommended, selectedHosts });
          const buf = Buffer.from(txt, 'utf8');
          res.writeHead(200, {
            'Content-Type': 'text/plain; charset=utf-8',
            'Content-Length': buf.length,
            'Content-Disposition': `attachment; filename="whitelist-hosts-${shortId}.txt"`,
            'Cache-Control': 'no-store',
          });
          res.end(buf);
          return;
        }

        const payload = {
          ...session.auditEngine.exportJson({ onlyRecommended, selectedHosts }),
          session: session.getPublicState(),
        };
        sendJson(res, 200, payload, {
          'Content-Disposition': `attachment; filename="whitelist-audit-${shortId}.json"`,
        });
        return;
      }

      if (pathname.startsWith('/api/')) {
        sendJson(res, 404, { ok: false, error: 'API route not found' });
        return;
      }

      if (method === 'GET' || method === 'HEAD') {
        serveStaticFile(pathname, res);
        return;
      }

      sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: err?.message || 'Internal Server Error' });
    }
  });

  attachWebSocketServer(httpServer, {
    pathMatcher: (pathname) => {
      const m = pathname.match(/^\/ws\/([a-zA-Z0-9-]+)$/);
      return m ? { sessionId: m[1] } : null;
    },
    onConnection: (conn, _req, match) => {
      const session = sessions.get(match.sessionId);
      if (!session) {
        conn.sendJson({ type: 'error', message: '采集会话不存在或已过期' });
        conn.close(1008, 'Session not found');
        return;
      }

      conn.sendJson({ type: 'session_state', session: session.getPublicState() });
      conn.sendJson({ type: 'audit_snapshot', ...session.auditEngine.getSnapshot() });
      if (session.status === 'active') {
        session._scheduleFallbackScreenshot(50);
      }

      const onFrame = (payload) => conn.sendJson(payload, { droppable: true });
      const onState = (payload) => conn.sendJson(payload);
      const onAuditEvent = (payload) => conn.sendJson(payload);
      const onAuditSnapshot = (payload) => conn.sendJson(payload);
      const onBlocked = (payload) => conn.sendJson(payload);
      const onBurned = (payload) => conn.sendJson(payload);

      session.on('frame', onFrame);
      session.on('state', onState);
      session.on('audit_event', onAuditEvent);
      session.on('audit_snapshot', onAuditSnapshot);
      session.on('navigation_blocked', onBlocked);
      session.on('burned', onBurned);

      conn.on('message', async (raw) => {
        if (typeof raw !== 'string') return;
        let msg;
        try {
          msg = JSON.parse(raw);
        } catch {
          return;
        }

        try {
          switch (msg.type) {
            case 'navigate':
              await session.navigate(msg.url);
              break;
            case 'nav_action':
              await session.navAction(msg.action);
              break;
            case 'switch_tab':
              await session.switchTab(msg.tabId);
              break;
            case 'close_tab':
              await session.closeTab(msg.tabId);
              break;
            case 'set_viewport':
              await session.setViewport(msg.viewport);
              break;
            case 'set_allow_intranet':
              await session.setAllowIntranet(msg.allowIntranet);
              break;
            case 'mouse':
              await session.dispatchMouse(msg);
              break;
            case 'key':
              await session.dispatchKey(msg);
              break;
            case 'insert_text':
              // Strictly do not log msg.text
              await session.insertText(msg.text, Boolean(msg.submitEnter));
              break;
            case 'clear_audit':
              session.clearAudit();
              break;
            case 'burn':
              await session.burn('user_requested');
              break;
            default:
              break;
          }
        } catch (err) {
          conn.sendJson({ type: 'error', message: err?.message || '操作失败' });
        }
      });

      conn.on('close', () => {
        session.off('frame', onFrame);
        session.off('state', onState);
        session.off('audit_event', onAuditEvent);
        session.off('audit_snapshot', onAuditSnapshot);
        session.off('navigation_blocked', onBlocked);
        session.off('burned', onBurned);
      });
    },
  });

  await new Promise((resolve, reject) => {
    httpServer.once('error', reject);
    httpServer.listen(port, host, () => {
      const addr = httpServer.address();
      actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve();
    });
  });

  async function shutdown() {
    const burnJobs = [];
    for (const s of sessions.values()) {
      if (s.status !== 'burned') {
        burnJobs.push(s.burn('server_shutdown').catch(() => {}));
      }
    }
    await Promise.allSettled(burnJobs);
    await new Promise((resolve) => httpServer.close(() => resolve()));
  }

  return {
    httpServer,
    host,
    port: actualPort,
    sessions,
    shutdown,
  };
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isEntrypoint) {
  const srv = await createDemoServer();
  console.log(`IT Sandbox Audit · Web 隔离浏览器网络审计沙箱已启动: http://${srv.host}:${srv.port}`);
  console.log(`浏览器引擎: ${detectBrowserExecutable() || '未检测到'}`);

  let shuttingDown = false;
  const handleSignal = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log('\n正在销毁全部沙箱浏览器实例并退出...');
    await srv.shutdown();
    process.exit(0);
  };

  process.on('SIGINT', handleSignal);
  process.on('SIGTERM', handleSignal);
}
