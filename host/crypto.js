// Nearline host crypto — hand-wired key exchange, standard primitives.
//
// The host never learns the plaintext of chat messages. Its only crypto job
// is key distribution: it holds the session "group key" and hands it to each
// peer over a pairwise-encrypted channel derived via ECDH.
//
//   per peer:  ECDH(host_priv, peer_pub) --HKDF--> pairwise AES-GCM key
//   once:      random 32-byte group key, wrapped under each pairwise key
//
// Peers then encrypt every message with the group key; the host relays and
// stores ciphertext it cannot read.

import { webcrypto } from 'node:crypto';
const { subtle } = webcrypto;
const getRandomValues = webcrypto.getRandomValues.bind(webcrypto);

const HKDF_INFO = new TextEncoder().encode('nearline-v1-pairwise');

export const b64 = (buf) => Buffer.from(buf).toString('base64');
export const unb64 = (str) => new Uint8Array(Buffer.from(str, 'base64'));

// Host identity for this session: an ECDH P-256 keypair.
export async function makeIdentity() {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const spki = await subtle.exportKey('spki', pair.publicKey);
  return { pair, pubkeyB64: b64(spki) };
}

// The session group key: raw random bytes. Kept raw so it can be wrapped
// (encrypted) and shipped to each peer.
export function makeGroupKey() {
  return getRandomValues(new Uint8Array(32));
}

// ECDH with a peer's public key, then HKDF-SHA256 to a proper AES-GCM key.
// Raw ECDH output is a curve point's x-coordinate — never use it directly as
// a key; HKDF spreads it into uniform key material.
export async function derivePairwiseKey(hostPair, peerPubkeyB64) {
  const peerPub = await subtle.importKey(
    'spki', unb64(peerPubkeyB64),
    { name: 'ECDH', namedCurve: 'P-256' }, false, [],
  );
  const shared = await subtle.deriveBits({ name: 'ECDH', public: peerPub }, hostPair.privateKey, 256);
  const hkdfKey = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: HKDF_INFO },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false, ['encrypt', 'decrypt'],
  );
}

// Wrap (encrypt) the raw group key under a pairwise key for delivery.
export async function wrapGroupKey(pairwiseKey, groupKeyRaw) {
  const iv = getRandomValues(new Uint8Array(12));
  const wrapped = await subtle.encrypt({ name: 'AES-GCM', iv }, pairwiseKey, groupKeyRaw);
  return { wrapped: b64(wrapped), iv: b64(iv) };
}
