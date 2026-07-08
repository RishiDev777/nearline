// Nearline wire protocol — every WebSocket frame is one JSON envelope.
//
// Client -> host:
//   hello      {name, pubkey}                       first frame; starts handshake
//   msg        {mid, iv, ciphertext}                group-key AES-GCM ciphertext
//   file-chunk {fid, idx, total, iv, ciphertext}    chunked encrypted file
//   receipt    {mid}                                 sender learns who decrypted it
//   ping       {}                                   client liveness watchdog
//
// Host -> client:
//   welcome    {id, hostPubkey, wrappedGroupKey, iv, peers, sessionId, history}
//              history is an array of past `msg` frames from this session
//              (same shape as a live relayed msg), replayed for late joiners.
//   msg        {from, name, ts, mid, iv, ciphertext}      relayed
//   file-chunk {from, name, ts, fid, idx, total, iv, ciphertext}
//   ack        {mid | fid+idx}                      relay confirmed, sender flips "sent"
//   receipt    {mid, by, byId}                       forwarded to original sender only
//   peer-join  {id, name} / peer-leave {id, name}
//   pong       {}
//   error      {reason}
//
// Everything inside iv/ciphertext is opaque to the host. Metadata (names,
// timestamps, presence) is deliberately plaintext in v1 — that's the honest
// trade-off of a relay design, and worth knowing.

const MAX_FRAME_BYTES = 64 * 1024; // 16KB chunk -> ~22KB base64 + envelope headroom

const isStr = (v, max = 512) => typeof v === 'string' && v.length > 0 && v.length <= max;
const isB64Field = (v, max = 90_000) => typeof v === 'string' && v.length <= max;

// Parse and validate one incoming frame. Returns {ok, frame} or {ok:false, reason}.
// A malformed peer frame must never crash the host (spec: drop, log, carry on).
export function parseFrame(raw) {
  if (raw.length > MAX_FRAME_BYTES) return { ok: false, reason: 'frame too large' };
  let frame;
  try {
    frame = JSON.parse(raw);
  } catch {
    return { ok: false, reason: 'not JSON' };
  }
  if (typeof frame !== 'object' || frame === null) return { ok: false, reason: 'not an object' };

  switch (frame.type) {
    case 'hello':
      if (!isStr(frame.name, 64) || !isStr(frame.pubkey, 400)) return { ok: false, reason: 'bad hello' };
      return { ok: true, frame };
    case 'msg':
      if (!isStr(frame.mid, 64) || !isB64Field(frame.iv, 64) || !isB64Field(frame.ciphertext))
        return { ok: false, reason: 'bad msg' };
      return { ok: true, frame };
    case 'file-chunk':
      if (!isStr(frame.fid, 64) || !Number.isInteger(frame.idx) || !Number.isInteger(frame.total)
        || frame.idx < 0 || frame.total < 1 || frame.total > 400 || frame.idx >= frame.total
        || !isB64Field(frame.iv, 64) || !isB64Field(frame.ciphertext))
        return { ok: false, reason: 'bad file-chunk' };
      return { ok: true, frame };
    case 'receipt':
      if (!isStr(frame.mid, 64)) return { ok: false, reason: 'bad receipt' };
      return { ok: true, frame };
    case 'ping':
      return { ok: true, frame };
    default:
      return { ok: false, reason: `unknown type ${String(frame.type).slice(0, 32)}` };
  }
}
