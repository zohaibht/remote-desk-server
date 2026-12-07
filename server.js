'use strict';

const http = require('http');
const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 8080;

// peerId -> { ws, password, failed }
const peers = new Map();
// peerId -> peerId (both directions while paired)
const sessions = new Map();

function genId() {
  let id;
  do {
    id = String(crypto.randomInt(100000000, 1000000000));
  } while (peers.has(id));
  return id;
}

function genPassword() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, '0');
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function send(ws, obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(obj));
  }
}

function endSession(id, notifyOther = true) {
  const otherId = sessions.get(id);
  sessions.delete(id);
  if (otherId) {
    sessions.delete(otherId);
    if (notifyOther) {
      const other = peers.get(otherId);
      if (other) send(other.ws, { type: 'peer-left' });
    }
  }
}

function removePeer(ws) {
  const id = ws.peerId;
  if (!id) return;
  endSession(id, true);
  const entry = peers.get(id);
  if (entry && entry.ws === ws) peers.delete(id);
  ws.peerId = null;
}

function register(ws, msg) {
  if (ws.peerId) return;

  let id = null;
  let password = null;
  const wantId = typeof msg.id === 'string' && /^[1-9]\d{8}$/.test(msg.id) ? msg.id : null;
  const wantPass = typeof msg.password === 'string' && /^\d{6}$/.test(msg.password) ? msg.password : null;

  if (wantId && wantPass) {
    const existing = peers.get(wantId);
    if (!existing) {
      id = wantId;
      password = wantPass;
    } else if (safeEqual(existing.password, wantPass)) {
      // Same owner reconnecting before the old socket was detected as dead.
      removePeer(existing.ws);
      try { existing.ws.terminate(); } catch (_) { /* ignore */ }
      id = wantId;
      password = wantPass;
    }
  }

  if (!id) {
    id = genId();
    password = genPassword();
  }

  ws.peerId = id;
  peers.set(id, { ws, password, failed: 0 });
  send(ws, { type: 'registered', id, password });
}

function handleConnect(ws, msg) {
  if (!ws.peerId) return send(ws, { type: 'error', message: 'Not registered yet' });

  // Per-connection rate limit: 10 attempts / minute
  const now = Date.now();
  ws.attempts = (ws.attempts || []).filter((t) => now - t < 60000);
  if (ws.attempts.length >= 10) {
    return send(ws, { type: 'error', message: 'Too many attempts. Wait a minute.' });
  }
  ws.attempts.push(now);

  const targetId = typeof msg.targetId === 'string' ? msg.targetId.replace(/\s+/g, '') : '';
  const password = typeof msg.password === 'string' ? msg.password : '';

  if (!/^\d{9}$/.test(targetId)) return send(ws, { type: 'error', message: 'Invalid remote ID' });
  if (targetId === ws.peerId) return send(ws, { type: 'error', message: 'You cannot connect to yourself' });

  const target = peers.get(targetId);
  if (!target) return send(ws, { type: 'error', message: 'Remote ID not found or offline' });
  if (sessions.has(ws.peerId) || sessions.has(targetId)) {
    return send(ws, { type: 'error', message: 'Remote peer is busy' });
  }

  if (!safeEqual(target.password, password)) {
    target.failed += 1;
    if (target.failed >= 5) {
      // Brute-force protection: rotate the host's password.
      target.password = genPassword();
      target.failed = 0;
      send(target.ws, { type: 'password-changed', password: target.password });
    }
    return send(ws, { type: 'error', message: 'Wrong password' });
  }

  target.failed = 0;
  sessions.set(ws.peerId, targetId);
  sessions.set(targetId, ws.peerId);

  send(target.ws, { type: 'incoming', clientId: ws.peerId });
  send(ws, { type: 'connected', hostId: targetId });
}

function handleSignal(ws, msg) {
  if (!ws.peerId) return;
  const otherId = sessions.get(ws.peerId);
  if (!otherId) return;
  const other = peers.get(otherId);
  if (!other) return;
  send(other.ws, { type: 'signal', data: msg.data });
}

const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  res.writeHead(404);
  res.end();
});

const wss = new WebSocketServer({ server, maxPayload: 64 * 1024 });

wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.peerId = null;

  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch (_) {
      return;
    }
    if (!msg || typeof msg.type !== 'string') return;

    switch (msg.type) {
      case 'register': register(ws, msg); break;
      case 'connect': handleConnect(ws, msg); break;
      case 'signal': handleSignal(ws, msg); break;
      case 'hangup': if (ws.peerId) endSession(ws.peerId, true); break;
      default: break;
    }
  });

  ws.on('close', () => removePeer(ws));
  ws.on('error', () => removePeer(ws));
});

const heartbeat = setInterval(() => {
  wss.clients.forEach((ws) => {
    if (!ws.isAlive) {
      removePeer(ws);
      return ws.terminate();
    }
    ws.isAlive = false;
    try { ws.ping(); } catch (_) { /* ignore */ }
  });
}, 30000);

wss.on('close', () => clearInterval(heartbeat));

server.listen(PORT, () => {
  console.log(`Signaling server listening on port ${PORT}`);
});

function shutdown() {
  clearInterval(heartbeat);
  wss.clients.forEach((c) => c.close());
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);