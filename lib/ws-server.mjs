import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_INBOUND_FRAME_BYTES = 2 * 1024 * 1024;
const HIGH_WATER_DROPPABLE_BYTES = 512 * 1024;

function encodeServerFrame(opcode, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const len = payload.length;
  let header;

  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  return Buffer.concat([header, payload]);
}

export class WebSocketConnection extends EventEmitter {
  constructor(socket) {
    super();
    this.socket = socket;
    this.closed = false;
    this.rxBuffer = Buffer.alloc(0);
    this.fragmentOpcode = null;
    this.fragmentChunks = [];
    this.fragmentBytes = 0;

    socket.setNoDelay(true);
    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('close', () => this._handleClosed());
    socket.on('end', () => this._handleClosed());
    socket.on('error', (err) => {
      if (!this.closed) {
        this.emit('error', err);
        this.close(1006);
      }
    });

    this._pingTimer = setInterval(() => {
      if (this.closed || this.socket.destroyed) return;
      try {
        this.socket.write(encodeServerFrame(0x9, Buffer.alloc(0)));
      } catch {
        this.close(1006);
      }
    }, 25000);
    this._pingTimer.unref?.();
  }

  get isOpen() {
    return !this.closed && !this.socket.destroyed && this.socket.writable;
  }

  sendText(text, { droppable = false } = {}) {
    if (!this.isOpen) return false;
    if (droppable && this.socket.writableLength > HIGH_WATER_DROPPABLE_BYTES) {
      return false;
    }
    try {
      this.socket.write(encodeServerFrame(0x1, Buffer.from(text, 'utf8')));
      return true;
    } catch {
      return false;
    }
  }

  sendJson(obj, options = {}) {
    return this.sendText(JSON.stringify(obj), options);
  }

  close(code = 1000, reason = '') {
    if (this.closed) return;
    clearInterval(this._pingTimer);
    try {
      if (!this.socket.destroyed && this.socket.writable) {
        const reasonBuf = Buffer.from(reason, 'utf8');
        const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
        payload.writeUInt16BE(code, 0);
        reasonBuf.copy(payload, 2);
        this.socket.end(encodeServerFrame(0x8, payload));
      }
    } catch {
      this.socket.destroy();
    }
    this._handleClosed();
  }

  _handleClosed() {
    if (this.closed) return;
    this.closed = true;
    clearInterval(this._pingTimer);
    this.rxBuffer = Buffer.alloc(0);
    this.fragmentChunks = [];
    this.emit('close');
  }

  _onData(chunk) {
    if (this.closed) return;
    this.rxBuffer = this.rxBuffer.length === 0 ? chunk : Buffer.concat([this.rxBuffer, chunk]);

    while (this.rxBuffer.length >= 2) {
      const b0 = this.rxBuffer[0];
      const b1 = this.rxBuffer[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (this.rxBuffer.length < 4) return;
        payloadLen = this.rxBuffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.rxBuffer.length < 10) return;
        const bigLen = this.rxBuffer.readBigUInt64BE(2);
        if (bigLen > BigInt(MAX_INBOUND_FRAME_BYTES)) {
          this.close(1009, 'Frame too large');
          return;
        }
        payloadLen = Number(bigLen);
        offset = 10;
      }

      if (payloadLen > MAX_INBOUND_FRAME_BYTES) {
        this.close(1009, 'Frame too large');
        return;
      }

      const maskLen = masked ? 4 : 0;
      const totalLen = offset + maskLen + payloadLen;
      if (this.rxBuffer.length < totalLen) return;

      let payload;
      if (masked) {
        const maskKey = this.rxBuffer.subarray(offset, offset + 4);
        const maskedPayload = this.rxBuffer.subarray(offset + 4, totalLen);
        payload = Buffer.allocUnsafe(payloadLen);
        for (let i = 0; i < payloadLen; i++) {
          payload[i] = maskedPayload[i] ^ maskKey[i & 3];
        }
      } else {
        payload = Buffer.from(this.rxBuffer.subarray(offset, totalLen));
      }

      this.rxBuffer = this.rxBuffer.subarray(totalLen);
      this._dispatchFrame(fin, opcode, payload);
      if (this.closed) return;
    }
  }

  _dispatchFrame(fin, opcode, payload) {
    if (opcode === 0x8) {
      this.close(1000);
      return;
    }
    if (opcode === 0x9) {
      if (this.isOpen) {
        try {
          this.socket.write(encodeServerFrame(0xa, payload));
        } catch {
          this.close(1006);
        }
      }
      return;
    }
    if (opcode === 0xa) {
      this.emit('pong', payload);
      return;
    }

    if (opcode === 0x1 || opcode === 0x2) {
      if (fin) {
        this._emitMessage(opcode, payload);
      } else {
        this.fragmentOpcode = opcode;
        this.fragmentChunks = [payload];
        this.fragmentBytes = payload.length;
      }
      return;
    }

    if (opcode === 0x0) {
      if (this.fragmentOpcode === null) {
        this.close(1002, 'Unexpected continuation frame');
        return;
      }
      this.fragmentBytes += payload.length;
      if (this.fragmentBytes > MAX_INBOUND_FRAME_BYTES) {
        this.close(1009, 'Fragmented message too large');
        return;
      }
      this.fragmentChunks.push(payload);
      if (fin) {
        const full = Buffer.concat(this.fragmentChunks);
        const origOpcode = this.fragmentOpcode;
        this.fragmentOpcode = null;
        this.fragmentChunks = [];
        this.fragmentBytes = 0;
        this._emitMessage(origOpcode, full);
      }
    }
  }

  _emitMessage(opcode, payload) {
    if (opcode === 0x1) {
      this.emit('message', payload.toString('utf8'));
    } else {
      this.emit('message', payload);
    }
  }
}

/**
 * Attaches an RFC 6455 WebSocket upgrade handler onto an existing Node HTTP server.
 */
export function attachWebSocketServer(httpServer, { pathMatcher, onConnection }) {
  httpServer.on('upgrade', (req, socket, head) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const match = pathMatcher ? pathMatcher(reqUrl.pathname, req) : { matched: true };
    if (!match) {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const upgrade = String(req.headers.upgrade || '').toLowerCase();
    const key = req.headers['sec-websocket-key'];
    if (upgrade !== 'websocket' || !key) {
      socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const accept = crypto
      .createHash('sha1')
      .update(`${key}${WS_GUID}`)
      .digest('base64');

    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        '',
        '',
      ].join('\r\n')
    );

    const conn = new WebSocketConnection(socket);
    if (head && head.length > 0) {
      conn._onData(head);
    }
    onConnection(conn, req, match);
  });
}
