# Nearline

Truly offline chat — no internet, no router, no server. One laptop creates the
network (Windows Mobile Hotspot), serves a single-file web client, and relays
end-to-end-encrypted messages it cannot read. Phones join in the browser with
zero install.

## Run it

```
npm start                 # host: HTTPS server + WebSocket relay + QR + UDP beacon
node tools/discover.js    # on another laptop: find host via UDP, open browser
node tools/selftest.js    # protocol test suite (host must be running)
```

Fully off-grid (no shared Wi-Fi at all):

```
powershell -ExecutionPolicy Bypass -File host\hotspot.ps1 on
npm start                 # laptop is now 192.168.137.1; phone joins the hotspot SSID
```

Phone: join the hotspot → scan the QR in the terminal → tap through the
self-signed-cert warning once ("Advanced → Proceed") → chat.

## How it works

```
phone A ──wss──┐
               ├── host (Node): relays ciphertext, stores ciphertext, holds the group key
laptop B ──wss─┘
```

1. **Discovery** — host broadcasts `NEARLINE|name|port` on UDP 7778 every 2 s;
   `tools/discover.js` learns the host IP from the packet's source address.
   Phones get a QR instead (browsers can't listen on UDP).
2. **Handshake** — client sends its ECDH P-256 public key in `hello`; both
   sides derive the same pairwise key (ECDH → HKDF-SHA256 → AES-GCM); host
   wraps the random session **group key** under it and ships it in `welcome`.
   Every peer also derives a **safety code** (SHA-256 of the group key) shown
   under the status pill — compare it aloud across devices; a mismatch means
   the host handed out different keys to different peers.
3. **Messages** — clients AES-GCM-encrypt with the group key; the host relays
   and logs base64 gibberish (`nearline.db` is the proof). GCM's auth tag makes
   tampering a decrypt *error*, never garbled text. Each message carries a
   client-generated `mid`; the host drops any repeat of a `mid` it's already
   relayed (replay protection) and forwards a `receipt` back to the original
   sender once a peer decrypts it (`✓✓ N got it`).
4. **Late joiners** — `welcome` includes the last 50 messages of the session
   (ciphertext, same as live traffic) so someone who joins mid-conversation
   isn't starting from a blank screen; the client decrypts and renders them
   under an "— earlier —" divider.
5. **Reliability** — server pings sockets every 10 s; clients ping every 10 s
   and force-reconnect after 25 s of silence; exponential backoff, unsent
   messages queue and flush on reconnect; malformed frames are validated in
   `host/protocol.js` and dropped, never crash the relay. The host also caps
   session size (`NEARLINE_MAX_PEERS`, default 16) and rate-limits each
   connection to blunt a flooding client.

## Honest limitations (v0.2)

- Star topology, not mesh: the host leaving ends the session.
- Metadata (names, timestamps, who-talks-when, receipts) is visible to the host.
- The host is trusted for key distribution. **Safety codes** let peers *detect*
  a host handing out split keys, but detection isn't prevention — a full fix
  needs peer-to-peer key agreement (host only relays) and ideally per-message
  ratcheting for forward secrecy (Signal's X3DH/Double Ratchet).
- Self-signed cert = one browser warning per device (now scoped to the host's
  actual IPs via SAN, so at least the warning isn't *also* a hostname mismatch).
- Past sessions live in each device's localStorage, decrypted, this-device-only.

## Where this is headed (phones-only, no laptop)

The end goal is fully phone-to-phone: no laptop, true mesh, any phone can
leave without ending the session. A browser can't do that (phones can join,
but can't host), so it needs a real installed app with phone-developer
tooling this machine doesn't have yet. See
[`docs/PHONE-MESH-ROADMAP.md`](docs/PHONE-MESH-ROADMAP.md) for the plan.

## Files

- `host/server.js` — HTTPS + WebSocket relay hub (cert SAN, peer cap, rate limit, replay-drop, receipts, history)
- `host/crypto.js` — ECDH/HKDF/group-key wrapping (Node WebCrypto)
- `host/protocol.js` — frame validation (the "never trust the wire" layer)
- `host/discovery.js` — UDP beacon + QR
- `host/store.js` — `node:sqlite` ciphertext log (+ history replay for late joiners)
- `host/hotspot.ps1` — Mobile Hotspot on/off via WinRT
- `client/index.html` — the entire client app, one file
- `tools/discover.js` — laptop-side beacon listener
- `tools/selftest.js` — 14-check protocol test suite
