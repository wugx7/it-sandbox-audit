import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { AuditEngine } from './lib/audit-engine.mjs';
import { validateNavigationUrl } from './lib/ssrf-guard.mjs';
import { attachWebSocketServer } from './lib/ws-server.mjs';
import { createDemoServer } from './server.mjs';

function buildClientMaskedFrame(opcode, payloadBuf, fin = true) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const mask = crypto.randomBytes(4);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(6);
    header[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);
    header[1] = 0x80 | len;
    mask.copy(header, 2);
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(8);
    header[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
    mask.copy(header, 4);
  } else {
    header = Buffer.allocUnsafe(14);
    header[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
    mask.copy(header, 10);
  }
  const masked = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) {
    masked[i] = payload[i] ^ mask[i & 3];
  }
  return Buffer.concat([header, masked]);
}

function parseServerFrames(buf) {
  const frames = [];
  let rest = buf;
  while (rest.length >= 2) {
    const opcode = rest[0] & 0x0f;
    let len = rest[1] & 0x7f;
    let offset = 2;
    if (len === 126) {
      if (rest.length < 4) break;
      len = rest.readUInt16BE(2);
      offset = 4;
    } else if (len === 127) {
      if (rest.length < 10) break;
      len = Number(rest.readBigUInt64BE(2));
      offset = 10;
    }
    if (rest.length < offset + len) break;
    frames.push({ opcode, payload: rest.subarray(offset, offset + len) });
    rest = rest.subarray(offset + len);
  }
  return { frames, rest };
}

async function testWsServer() {
  console.log('[1/4] Testing lib/ws-server.mjs ...');
  const httpServer = http.createServer();
  const received = [];
  const serverConnections = [];

  attachWebSocketServer(httpServer, {
    pathMatcher: (p) => (p === '/ws/test' ? { ok: true } : null),
    onConnection: (conn) => {
      serverConnections.push(conn);
      conn.on('message', (msg) => {
        received.push(msg);
        conn.sendText(`ECHO:${msg}`);
      });
    },
  });

  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const { port } = httpServer.address();

  try {
    // 1. Standard WebSocket client tests (small, medium >126, large >70KB)
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/test`);
    await new Promise((res, rej) => {
      ws.onopen = res;
      ws.onerror = rej;
    });

    const replies = [];
    ws.onmessage = (ev) => replies.push(ev.data);

    const smallMsg = 'hello-ws';
    const medMsg = 'M'.repeat(512);
    const largeMsg = 'J'.repeat(75000);
    ws.send(smallMsg);
    ws.send(medMsg);
    ws.send(largeMsg);

    for (let i = 0; i < 40 && replies.length < 3; i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.deepEqual(replies, [`ECHO:${smallMsg}`, `ECHO:${medMsg}`, `ECHO:${largeMsg}`]);
    ws.close();

    // 2. Raw TCP socket tests: coalesced packets + fragmented continuation + ping/pong
    await new Promise((resolve, reject) => {
      const sock = net.connect(port, '127.0.0.1');
      const wsKey = crypto.randomBytes(16).toString('base64');
      let rx = Buffer.alloc(0);
      let handshakeDone = false;
      const gotFrames = [];

      sock.on('connect', () => {
        sock.write(
          `GET /ws/test HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`
        );
      });

      sock.on('data', (chunk) => {
        rx = Buffer.concat([rx, chunk]);
        if (!handshakeDone) {
          const idx = rx.indexOf('\r\n\r\n');
          if (idx === -1) return;
          const headStr = rx.subarray(0, idx).toString('utf8');
          assert.ok(headStr.includes('101 Switching Protocols'));
          rx = rx.subarray(idx + 4);
          handshakeDone = true;

          // Send fragmented text + coalesced second frame + ping in ONE write!
          const f1 = buildClientMaskedFrame(0x1, Buffer.from('FRAG_1_', 'utf8'), false);
          const f2 = buildClientMaskedFrame(0x0, Buffer.from('FRAG_2', 'utf8'), true);
          const f3 = buildClientMaskedFrame(0x1, Buffer.from('COALESCED', 'utf8'), true);
          const ping = buildClientMaskedFrame(0x9, Buffer.from('ping-body', 'utf8'), true);
          sock.write(Buffer.concat([f1, f2, f3, ping]));
        }

        const parsed = parseServerFrames(rx);
        rx = parsed.rest;
        for (const f of parsed.frames) {
          gotFrames.push(f);
        }

        const texts = gotFrames.filter((f) => f.opcode === 0x1).map((f) => f.payload.toString('utf8'));
        const pongs = gotFrames.filter((f) => f.opcode === 0xa).map((f) => f.payload.toString('utf8'));
        if (texts.length >= 2 && pongs.length >= 1) {
          assert.deepEqual(texts, ['ECHO:FRAG_1_FRAG_2', 'ECHO:COALESCED']);
          assert.deepEqual(pongs, ['ping-body']);
          sock.end(buildClientMaskedFrame(0x8, Buffer.alloc(0), true));
          resolve();
        }
      });

      sock.on('error', reject);
      setTimeout(() => reject(new Error('Raw WS test timed out')), 3000);
    });
  } finally {
    for (const c of serverConnections) c.close();
    await new Promise((r) => httpServer.close(r));
  }
  console.log('      PASS');
}

async function testSsrfGuard() {
  console.log('[2/4] Testing lib/ssrf-guard.mjs ...');
  const blockedCases = [
    ['file:///etc/passwd', {}],
    ['chrome://settings', {}],
    ['javascript:alert(1)', {}],
    ['http://127.0.0.1:3780', {}],
    ['http://localhost/admin', {}],
    ['http://169.254.169.254/latest/meta-data', {}],
    ['http://10.0.0.1/oa', { allowIntranet: false }],
    ['http://192.168.1.1', { allowIntranet: false }],
    ['http://127.0.0.1:3780/self', { allowLoopbackTest: true, blockedSelfPort: 3780 }],
  ];

  for (const [url, opts] of blockedCases) {
    const res = await validateNavigationUrl(url, opts);
    assert.equal(res.ok, false, `Expected ${url} to be blocked`);
  }

  const intranetAllowed = await validateNavigationUrl('http://10.0.0.1:8080/portal', { allowIntranet: true });
  assert.equal(intranetAllowed.ok, true);
  assert.equal(intranetAllowed.normalizedUrl, 'http://10.0.0.1:8080/portal');

  const bareDomain = await validateNavigationUrl('example.com/login');
  assert.equal(bareDomain.ok, true);
  assert.equal(bareDomain.normalizedUrl, 'https://example.com/login');

  const loopbackTestAllowed = await validateNavigationUrl('http://127.0.0.1:49999/test', {
    allowLoopbackTest: true,
    blockedSelfPort: 3780,
  });
  assert.equal(loopbackTestAllowed.ok, true);
  console.log('      PASS');
}

async function testAuditEngine() {
  console.log('[3/4] Testing lib/audit-engine.mjs ...');
  const engine = new AuditEngine();
  engine.markPrimaryHost('https://portal.corp.example/home?session=PRIMARY_SECRET');

  // 1. Primary document request with 302 redirect to sso.vendor.com
  engine.recordRequestWillBeSent(
    {
      requestId: 'r1',
      type: 'Document',
      documentURL: 'https://portal.corp.example/home?session=PRIMARY_SECRET',
      initiator: { type: 'other' },
      request: {
        url: 'https://portal.corp.example/home?token=secret123&pwd=abc',
        method: 'POST',
        hasPostData: true,
        postData: 'password=SecretPostBody',
        headers: {
          Cookie: 'SID=CookieSecretValue',
          Authorization: 'Bearer SECRET_AUTH',
        },
      },
    },
    { isMainFrame: true }
  );

  engine.recordRequestWillBeSent(
    {
      requestId: 'r1',
      type: 'Document',
      documentURL: 'https://sso.vendor.com/auth',
      initiator: { type: 'other' },
      redirectResponse: {
        url: 'https://portal.corp.example/home?token=secret123&pwd=abc',
        status: 302,
        statusText: 'Found',
        remoteIPAddress: '203.0.113.10',
        protocol: 'h2',
      },
      request: {
        url: 'https://sso.vendor.com/auth?ticket=SSO_SECRET_TICKET',
        method: 'GET',
        headers: {},
      },
    },
    { isMainFrame: true }
  );
  engine.recordResponseReceived({
    requestId: 'r1',
    response: {
      url: 'https://sso.vendor.com/auth?ticket=SSO_SECRET_TICKET',
      status: 200,
      statusText: 'OK',
      remoteIPAddress: '203.0.113.20',
      remotePort: 443,
      protocol: 'h2',
      securityDetails: { protocol: 'TLS 1.3', issuer: 'DigiCert' },
    },
  });

  // 2. Script-initiated XHR without HTTP Referer -> must set cdpOnlyCausal = true
  engine.recordRequestWillBeSent({
    requestId: 'r2',
    type: 'XHR',
    documentURL: 'https://portal.corp.example/home',
    initiator: {
      type: 'script',
      stack: { callFrames: [{ url: 'https://portal.corp.example/assets/app.js?v=1' }] },
    },
    request: {
      url: 'https://api.business.example/v1/user?api_key=KEY_LEAK_TEST',
      method: 'GET',
      headers: {},
    },
  });
  engine.recordResponseReceived({
    requestId: 'r2',
    response: { url: 'https://api.business.example/v1/user', status: 200, remoteIPAddress: '203.0.113.30' },
  });

  // 3. Multi-tenant static CDN
  engine.recordRequestWillBeSent({
    requestId: 'r3',
    type: 'Image',
    documentURL: 'https://portal.corp.example/home',
    initiator: { type: 'parser', url: 'https://portal.corp.example/home' },
    request: {
      url: 'https://bucket.oss-cn-shenzhen.aliyuncs.com/static/logo.png',
      method: 'GET',
      headers: { Referer: 'https://portal.corp.example/home' },
    },
  });
  engine.recordResponseReceived({
    requestId: 'r3',
    response: { url: 'https://bucket.oss-cn-shenzhen.aliyuncs.com/static/logo.png', status: 200 },
  });

  // 4. Analytics optional domain
  engine.recordRequestWillBeSent({
    requestId: 'r4',
    type: 'Script',
    documentURL: 'https://portal.corp.example/home',
    initiator: { type: 'parser', url: 'https://portal.corp.example/home' },
    request: { url: 'https://hm.baidu.com/hm.js?site=123', method: 'GET', headers: {} },
  });
  engine.recordResponseReceived({
    requestId: 'r4',
    response: { url: 'https://hm.baidu.com/hm.js', status: 200 },
  });

  // 5. WebSocket
  engine.recordWebSocketCreated({
    requestId: 'ws1',
    url: 'wss://ws.business.example/stream?auth=WS_SECRET',
    initiator: { type: 'script', url: 'https://portal.corp.example/app.js' },
  });

  // 6. Failed domain
  engine.recordRequestWillBeSent({
    requestId: 'r5',
    type: 'XHR',
    initiator: { type: 'script', url: 'https://portal.corp.example/app.js' },
    request: { url: 'https://dead.vendor.example/ping', method: 'GET', headers: {} },
  });
  engine.recordLoadingFailed({
    requestId: 'r5',
    errorText: 'net::ERR_NAME_NOT_RESOLVED',
  });

  // 7. Browser background noise
  engine.recordRequestWillBeSent({
    requestId: 'r6',
    type: 'Other',
    initiator: { type: 'other' },
    request: { url: 'https://update.googleapis.com/service/update2', method: 'POST', headers: {} },
  });
  engine.recordResponseReceived({
    requestId: 'r6',
    response: { url: 'https://update.googleapis.com/service/update2', status: 200 },
  });

  const snapshot = engine.getSnapshot();
  const jsonExport = JSON.stringify(engine.exportJson());
  const csvExport = engine.exportCsv();
  const txtExport = engine.exportTxt();
  const allSerialized = JSON.stringify(snapshot) + jsonExport + csvExport + txtExport;

  for (const secret of ['secret123', 'pwd=abc', 'CookieSecretValue', 'SECRET_AUTH', 'SecretPostBody', 'PRIMARY_SECRET', 'SSO_SECRET_TICKET', 'KEY_LEAK_TEST', 'WS_SECRET']) {
    assert.equal(allSerialized.includes(secret), false, `Secret "${secret}" leaked in audit output!`);
  }

  const byHost = new Map(snapshot.domains.map((d) => [d.hostname, d]));
  assert.equal(byHost.get('portal.corp.example').tier, 'primary');
  assert.equal(byHost.get('sso.vendor.com').tier, 'core_dependency');
  assert.equal(byHost.get('api.business.example').tier, 'core_dependency');
  assert.equal(byHost.get('api.business.example').cdpOnlyCausal, true);
  assert.equal(byHost.get('ws.business.example').tier, 'core_dependency');
  assert.equal(byHost.get('bucket.oss-cn-shenzhen.aliyuncs.com').tier, 'static_cdn');
  assert.equal(byHost.get('bucket.oss-cn-shenzhen.aliyuncs.com').multiTenantWarning, true);
  assert.equal(byHost.get('hm.baidu.com').tier, 'analytics_optional');
  assert.equal(byHost.get('hm.baidu.com').recommended, false);
  assert.equal(byHost.get('dead.vendor.example').tier, 'failed_blocked');
  assert.equal(byHost.get('update.googleapis.com').tier, 'noise');

  const redirectEdge = snapshot.edges.find((e) => e.fromHost === 'portal.corp.example' && e.toHost === 'sso.vendor.com');
  assert.equal(redirectEdge?.via, 'redirect');
  const scriptEdge = snapshot.edges.find((e) => e.fromHost === 'portal.corp.example' && e.toHost === 'api.business.example');
  assert.equal(scriptEdge?.via, 'script');

  assert.ok(snapshot.summary.desensitization.strippedQueryCount >= 5);
  assert.ok(snapshot.summary.desensitization.strippedAuthHeaderCount >= 2);
  assert.ok(snapshot.summary.desensitization.strippedBodyCount >= 1);
  console.log('      PASS');
}

async function testEndToEndWithChrome() {
  console.log('[4/4] Running End-to-End Integration Test (Real Local Chrome + WS + CDP Audit + Burn) ...');

  // 1. Start mock target website
  const targetServer = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/login') {
      const html = `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Mock Business App</title></head>
<body>
  <h1>Mock ERP Portal</h1>
  <img src="/logo.svg" width="80" height="80" alt="logo" />
  <div id="status">loading</div>
  <script src="/app.js?api_key=SHOULD_STRIP"></script>
</body>
</html>`;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }
    if (u.pathname === '/app.js') {
      const js = `
fetch('/api/profile?uid=999', {
  method: 'POST',
  headers: { 'Authorization': 'Bearer SECRET_BEARER_XYZ', 'Content-Type': 'text/plain' },
  body: 'pwd=BODY_SECRET'
}).then(r => r.json()).then(d => {
  document.getElementById('status').textContent = 'READY:' + d.ok;
});
`;
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      res.end(js);
      return;
    }
    if (u.pathname === '/api/profile') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (u.pathname === '/logo.svg') {
      res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
      res.end('<svg xmlns="http://www.w3.org/2000/svg" width="80" height="80"><rect width="80" height="80" fill="#1147aa"/></svg>');
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });

  await new Promise((r) => targetServer.listen(0, '127.0.0.1', r));
  const targetPort = targetServer.address().port;

  // 2. Start demo server
  const demo = await createDemoServer({
    host: '127.0.0.1',
    port: 0,
    allowLoopbackTest: true,
    maxSessions: 2,
  });

  let sessionId = null;
  let tempDirPath = null;
  let ws = null;

  try {
    // Health check
    const healthRes = await fetch(`http://127.0.0.1:${demo.port}/api/health`);
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.ok(health.browserExecutable, 'Browser executable must be detected');

    // Verify self-port SSRF still blocked even in loopback test mode
    const selfBlockRes = await fetch(`http://127.0.0.1:${demo.port}/api/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ initialUrl: `http://127.0.0.1:${demo.port}/` }),
    });
    assert.equal(selfBlockRes.status, 400);
    const selfBlockData = await selfBlockRes.json();
    assert.equal(selfBlockData.code, 'SELF_PORT_BLOCKED');

    // Start real isolated Chrome session pointing at mock target
    const startRes = await fetch(`http://127.0.0.1:${demo.port}/api/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        initialUrl: `http://127.0.0.1:${targetPort}/login?secret=TOP_SECRET_123`,
        viewport: 'desktop',
      }),
    });
    assert.equal(startRes.status, 201);
    const startData = await startRes.json();
    assert.equal(startData.ok, true);
    sessionId = startData.session.sessionId;
    tempDirPath = path.join(os.tmpdir(), startData.session.tempDirHint);
    assert.equal(fs.existsSync(tempDirPath), true, 'Temp Chrome profile directory should exist while active');

    // Connect WebSocket client and observe frames + backend audit events
    ws = new WebSocket(`ws://127.0.0.1:${demo.port}/ws/${sessionId}`);
    let frameBytes = 0;
    let frameCount = 0;
    const wsEvents = new Map();

    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timed out waiting for WS frame & audit events')), 15000);
      ws.onerror = reject;
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'frame' && msg.data?.length > 1000) {
          frameCount += 1;
          frameBytes = Math.max(frameBytes, msg.data.length);
        }
        if (msg.type === 'audit_snapshot' && Array.isArray(msg.events)) {
          for (const e of msg.events) wsEvents.set(e.id, e);
        }
        if (msg.type === 'audit_event' && msg.event) {
          wsEvents.set(msg.event.id, msg.event);
        }

        const pathsDone = new Set(
          [...wsEvents.values()].filter((e) => e.status === 200).map((e) => e.pathname)
        );
        if (
          frameCount >= 1 &&
          pathsDone.has('/login') &&
          pathsDone.has('/app.js') &&
          pathsDone.has('/api/profile') &&
          pathsDone.has('/logo.svg')
        ) {
          clearTimeout(timer);
          resolve();
        }
      };
    });

    assert.ok(frameCount >= 1 && frameBytes > 1000, `Expected JPEG screencast frame >1000 b64 chars, got ${frameBytes}`);

    // Verify REST audit & exports
    const auditRes = await fetch(`http://127.0.0.1:${demo.port}/api/sessions/${sessionId}/audit`);
    const auditData = await auditRes.json();
    assert.equal(auditData.ok, true);
    assert.ok(auditData.summary.desensitization.strippedQueryCount >= 3);
    assert.ok(auditData.summary.desensitization.strippedAuthHeaderCount >= 1);
    assert.ok(auditData.summary.desensitization.strippedBodyCount >= 1);

    const apiEvent = auditData.events.find((e) => e.pathname === '/api/profile');
    assert.equal(apiEvent.status, 200);
    assert.equal(apiEvent.method, 'POST');
    assert.equal(apiEvent.initiatorHost, '127.0.0.1');

    const jsonExpRes = await fetch(`http://127.0.0.1:${demo.port}/api/sessions/${sessionId}/export?format=json`);
    const jsonExpText = await jsonExpRes.text();
    const csvExpRes = await fetch(`http://127.0.0.1:${demo.port}/api/sessions/${sessionId}/export?format=csv`);
    const csvExpText = await csvExpRes.text();
    assert.equal(jsonExpRes.status, 200);
    assert.equal(csvExpRes.status, 200);
    assert.ok(csvExpText.includes('127.0.0.1'));

    const combined = JSON.stringify(auditData) + jsonExpText + csvExpText;
    for (const secret of ['TOP_SECRET_123', 'SHOULD_STRIP', 'uid=999', 'SECRET_BEARER_XYZ', 'BODY_SECRET']) {
      assert.equal(combined.includes(secret), false, `Secret "${secret}" leaked in E2E response!`);
    }

    // Burn session and assert temp profile directory is physically removed
    const burnRes = await fetch(`http://127.0.0.1:${demo.port}/api/sessions/${sessionId}/burn`, { method: 'POST' });
    const burnData = await burnRes.json();
    assert.equal(burnData.ok, true);
    assert.equal(burnData.burnedInfo.profileDeleted, true);
    assert.equal(fs.existsSync(tempDirPath), false, 'Temp profile directory must be deleted after burn!');
  } finally {
    try { ws?.close(); } catch {}
    await demo.shutdown();
    await new Promise((r) => targetServer.close(r));
  }
  console.log('      PASS');
}

await testWsServer();
await testSsrfGuard();
await testAuditEngine();
await testEndToEndWithChrome();
console.log('\nALL TESTS PASSED');
