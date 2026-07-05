// End-to-end protocol self-test — two simulated peers, full crypto handshake.
//
//   node tools/selftest.js
//
// Verifies: handshake, group-key unwrap, encrypted round-trip between peers,
// ack delivery, tamper detection, and that malformed frames don't kill the host.

import WebSocket from 'ws';
import { webcrypto } from 'node:crypto';
const { subtle } = webcrypto;

const URL = 'wss://localhost:7777';
const HKDF_INFO = new TextEncoder().encode('nearline-v1-pairwise');
const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

let passed = 0, failed = 0;
const check = (cond, label) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${label}`);
  cond ? passed++ : failed++;
};

async function makePeer(name) {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const spki = await subtle.exportKey('spki', pair.publicKey);
  const ws = new WebSocket(URL, { rejectUnauthorized: false });
  const inbox = [];
  const waiters = [];
  ws.on('message', (raw) => {
    const f = JSON.parse(raw.toString());
    const w = waiters.findIndex((t) => t.type === f.type);
    if (w >= 0) waiters.splice(w, 1)[0].resolve(f);
    else inbox.push(f);
  });
  const next = (type, ms = 5000) => {
    const i = inbox.findIndex((f) => f.type === type);
    if (i >= 0) return Promise.resolve(inbox.splice(i, 1)[0]);
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`timeout waiting for ${type} (${name})`)), ms);
      waiters.push({ type, resolve: (f) => { clearTimeout(t); resolve(f); } });
    });
  };
  await new Promise((res, rej) => { ws.once('open', res); ws.once('error', rej); });
  ws.send(JSON.stringify({ type: 'hello', name, pubkey: b64(spki) }));
  const welcome = await next('welcome');

  // Client side of the handshake: pairwise key -> unwrap group key.
  const hostPub = await subtle.importKey('spki', unb64(welcome.hostPubkey), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await subtle.deriveBits({ name: 'ECDH', public: hostPub }, pair.privateKey, 256);
  const hkdf = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const pairwise = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: HKDF_INFO },
    hkdf, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const rawGroup = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(welcome.iv) }, pairwise, unb64(welcome.wrappedGroupKey));
  const groupKey = await subtle.importKey('raw', rawGroup, 'AES-GCM', false, ['encrypt', 'decrypt']);

  return { name, ws, welcome, groupKey, next };
}

const seal = async (key, obj) => {
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
  return { iv: b64(iv), ciphertext: b64(ct) };
};
const open = async (key, f) => JSON.parse(new TextDecoder().decode(
  await subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, key, unb64(f.ciphertext))));

// ---- run ----------------------------------------------------------------------
try {
  const alice = await makePeer('Alice');
  check(!!alice.welcome.id && !!alice.welcome.wrappedGroupKey, 'Alice handshake: welcome with wrapped group key');

  const bob = await makePeer('Bob');
  check(bob.welcome.peers.some((p) => p.name === 'Alice'), 'Bob sees Alice in peer list');
  const join = await alice.next('peer-join');
  check(join.name === 'Bob', 'Alice notified of Bob joining');

  // Encrypted round-trip Alice -> Bob.
  const body = { kind: 'text', text: 'hello through the void' };
  const sealed = await seal(alice.groupKey, body);
  alice.ws.send(JSON.stringify({ type: 'msg', mid: 'm1', ...sealed }));
  const [ack, relayed] = await Promise.all([alice.next('ack'), bob.next('msg')]);
  check(ack.mid === 'm1', 'Alice got relay ack');
  check(relayed.name === 'Alice' && relayed.ciphertext === sealed.ciphertext, 'Host relayed ciphertext untouched');
  const decrypted = await open(bob.groupKey, relayed);
  check(decrypted.text === body.text, 'Bob decrypted with independently derived group key');

  // Tamper detection: flip one byte of ciphertext, decryption must throw.
  const bytes = unb64(sealed.ciphertext); bytes[0] ^= 0xff;
  let tamperCaught = false;
  try { await open(bob.groupKey, { iv: sealed.iv, ciphertext: b64(bytes) }); }
  catch { tamperCaught = true; }
  check(tamperCaught, 'Tampered ciphertext rejected (AES-GCM auth)');

  // Malformed frames must not kill the host.
  alice.ws.send('this is not json {{{');
  alice.ws.send(JSON.stringify({ type: 'msg', mid: 'x' })); // missing fields
  alice.ws.send(JSON.stringify({ type: 'launch-missiles' }));
  const err = await alice.next('error');
  check(!!err.reason, `Host rejected junk frame gracefully (${err.reason})`);

  // Still alive after junk? Send another real message.
  const sealed2 = await seal(alice.groupKey, { kind: 'text', text: 'still here' });
  alice.ws.send(JSON.stringify({ type: 'msg', mid: 'm2', ...sealed2 }));
  const relayed2 = await bob.next('msg');
  check((await open(bob.groupKey, relayed2)).text === 'still here', 'Host still relaying after junk frames');

  // Leave notification.
  bob.ws.close();
  const leave = await alice.next('peer-leave');
  check(leave.name === 'Bob', 'Alice notified of Bob leaving');

  alice.ws.close();
} catch (err) {
  console.error(`FATAL  ${err.message}`);
  failed++;
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
