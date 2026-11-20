import { EventEmitter } from 'node:events';

/**
 * Minimal Chrome DevTools Protocol client over Node's global WebSocket.
 * Supports browser-level connections and flat Target sessions via sessionId.
 */
export class CdpClient extends EventEmitter {
  constructor() {
    super();
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.closed = false;
  }

  async connect(wsUrl, timeoutMs = 10000) {
    if (this.ws) throw new Error('CdpClient already connected');
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      this.ws = ws;
      let settled = false;

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try { ws.close(); } catch {}
        reject(new Error(`CDP WebSocket connect timeout (${timeoutMs}ms)`));
      }, timeoutMs);

      ws.onopen = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve();
      };

      ws.onerror = (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`CDP WebSocket connection failed: ${err?.message || 'error'}`));
        }
      };

      ws.onclose = () => {
        this._cleanupAllPending(new Error('CDP connection closed'));
        if (!this.closed) {
          this.closed = true;
          this.emit('close');
        }
      };

      ws.onmessage = (ev) => {
        this._handleRawMessage(ev.data);
      };
    });
  }

  send(method, params = {}, sessionId = undefined, timeoutMs = 15000) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error(`CDP not connected (method: ${method})`));
    }

    const id = this.nextId++;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`CDP request timeout: ${method}`));
        }
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer, method });
      try {
        this.ws.send(JSON.stringify(payload));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  close() {
    this.closed = true;
    this._cleanupAllPending(new Error('CDP client closed'));
    if (this.ws) {
      try { this.ws.close(); } catch {}
      this.ws = null;
    }
  }

  _handleRawMessage(raw) {
    let msg;
    try {
      msg = JSON.parse(typeof raw === 'string' ? raw : Buffer.from(raw).toString('utf8'));
    } catch {
      return;
    }

    if (msg.id !== undefined) {
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      this.pending.delete(msg.id);
      clearTimeout(entry.timer);
      if (msg.error) {
        const err = new Error(msg.error.message || `CDP error on ${entry.method}`);
        err.code = msg.error.code;
        entry.reject(err);
      } else {
        entry.resolve(msg.result || {});
      }
      return;
    }

    if (msg.method) {
      this.emit('event', msg.method, msg.params || {}, msg.sessionId);
    }
  }

  _cleanupAllPending(err) {
    for (const [, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    this.pending.clear();
  }
}
