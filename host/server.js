// Nearline host — static file server + encrypted-relay WebSocket hub.
//
// Star topology: every peer connects here; the host relays ciphertext frames
// to all other peers. Run `node host/server.js`, then open the printed URL
// (the host operator chats from a browser tab like everyone else).

import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import { WebSocketServer } from 'ws';

import { makeIdentity, makeGroupKey, derivePairwiseKey, wrapGroupKey } from './crypto.js';
import { parseFrame } from './protocol.js';
import { openStore } from './store.js';
import { startBeacon, printJoinInfo } from './discovery.js';

const PORT = Number(process.env.NEARLINE_PORT ?? 7777);
const CLIENT_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'client');
const HEARTBEAT_MS = 10_000;

const identity = await makeIdentity();
const groupKey = makeGroupKey();
const store = openStore();
const hostName = os.hostname();

// ---- HTTPS: serve the single-file client -------------------------------------
// HTTPS is not optional decoration: browsers expose WebCrypto (crypto.subtle)
// only in secure contexts, and http://192.168.137.1 is not one. Self-signed
// cert means one "proceed anyway" tap per device — the price of E2E in a
// browser with zero install.

const certFile = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'nearline-cert.json');
let cert;
if (fs.existsSync(certFile)) {
  cert = JSON.parse(fs.readFileSync(certFile, 'utf8'));
} else {
  const selfsigned = await import('selfsigned');
  cert = await selfsigned.generate([{ name: 'commonName', value: 'nearline.local' }], { days: 365, keySize: 2048 });
  fs.writeFileSync(certFile, JSON.stringify({ private: cert.private, cert: cert.cert }));
}

const httpServer = https.createServer({ key: cert.private, cert: cert.cert }, (req, res) => {
  if (req.method !== 'GET' || (req.url !== '/' && req.url !== '/index.html')) {
    res.writeHead(404).end('not found');
    return;
  }
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  fs.createReadStream(path.join(CLIENT_DIR, 'index.html')).pipe(res);
});

// ---- WebSocket relay ---------------------------------------------------------

const wss = new WebSocketServer({ server: httpServer });
const peers = new Map(); // id -> {ws, name}

const send = (ws, obj) => { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj)); };
const broadcast = (obj, exceptId = null) => {
  for (const [id, p] of peers) if (id !== exceptId) send(p.ws, obj);
};

wss.on('connection', (ws) => {
  let id = null;
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', async (raw) => {
    const { ok, frame, reason } = parseFrame(raw.toString());
    if (!ok) {
      console.log(`[drop] ${reason} (peer ${id ?? 'pre-handshake'})`);
      send(ws, { type: 'error', reason });
      return;
    }

    // First frame must be hello; it completes the whole handshake in one round trip.
    if (id === null) {
      if (frame.type !== 'hello') { ws.close(4000, 'handshake required'); return; }
      try {
        const pairwise = await derivePairwiseKey(identity.pair, frame.pubkey);
        const { wrapped, iv } = await wrapGroupKey(pairwise, groupKey);
        id = randomUUID().slice(0, 8);
        peers.set(id, { ws, name: frame.name });
        send(ws, {
          type: 'welcome',
          id,
          hostPubkey: identity.pubkeyB64,
          wrappedGroupKey: wrapped,
          iv,
          sessionId: store.sessionId,
          peers: [...peers].filter(([pid]) => pid !== id).map(([pid, p]) => ({ id: pid, name: p.name })),
        });
        broadcast({ type: 'peer-join', id, name: frame.name }, id);
        console.log(`[join] ${frame.name} (${id}) — ${peers.size} connected`);
      } catch (err) {
        console.log(`[drop] handshake failed: ${err.message}`);
        ws.close(4001, 'bad public key');
      }
      return;
    }

    const me = peers.get(id);
    switch (frame.type) {
      case 'ping':
        send(ws, { type: 'pong' });
        break;
      case 'msg': {
        const ts = Date.now();
        store.logMessage(id, me.name, ts, frame.iv, frame.ciphertext);
        console.log(`[relay] ${me.name}: ${frame.ciphertext.slice(0, 44)}…  (ciphertext — host can't read it)`);
        broadcast({ type: 'msg', from: id, name: me.name, ts, mid: frame.mid, iv: frame.iv, ciphertext: frame.ciphertext }, id);
        send(ws, { type: 'ack', mid: frame.mid });
        break;
      }
      case 'file-chunk': {
        const ts = Date.now();
        broadcast({ type: 'file-chunk', from: id, name: me.name, ts, fid: frame.fid, idx: frame.idx, total: frame.total, iv: frame.iv, ciphertext: frame.ciphertext }, id);
        if (frame.idx === frame.total - 1) send(ws, { type: 'ack', mid: frame.fid });
        break;
      }
    }
  });

  ws.on('close', () => {
    if (id !== null && peers.has(id)) {
      const { name } = peers.get(id);
      peers.delete(id);
      broadcast({ type: 'peer-leave', id, name });
      console.log(`[leave] ${name} (${id}) — ${peers.size} connected`);
    }
  });

  ws.on('error', (err) => console.log(`[ws-error] ${err.message}`));
});

// Server-side liveness: protocol pings; a peer that misses two beats is dead.
setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    ws.ping();
  }
}, HEARTBEAT_MS);

// ---- Go ----------------------------------------------------------------------

httpServer.listen(PORT, '0.0.0.0', () => {
  console.log(`\nNearline host up — session ${store.sessionId}`);
  printJoinInfo(PORT);
  startBeacon(hostName, PORT);
  console.log(`\n  Laptops on the same network: node tools/discover.js\n`);
});
