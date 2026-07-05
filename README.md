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
3. **Messages** — clients AES-GCM-encrypt with the group key; the host relays
   and logs base64 gibberish (`nearline.db` is the proof). GCM's auth tag makes
   tampering a decrypt *error*, never garbled text.
4. **Reliability** — server pings sockets every 10 s; clients ping every 10 s
   and force-reconnect after 25 s of silence; exponential backoff, unsent
   messages queue and flush on reconnect; malformed frames are validated in
   `host/protocol.js` and dropped, never crash the relay.

## Honest limitations (v1)

- Star topology, not mesh: the host leaving ends the session.
- Metadata (names, timestamps, who-talks-when) is visible to the host.
- The host is trusted for key distribution — a malicious host could hand out
  its own group key (fixing this is what Signal's X3DH/ratchet is for).
- Self-signed cert = one scary browser warning per device.
- Past sessions live in each device's localStorage, decrypted, this-device-only.

## Files

- `host/server.js` — HTTPS + WebSocket relay hub
- `host/crypto.js` — ECDH/HKDF/group-key wrapping (Node WebCrypto)
- `host/protocol.js` — frame validation (the "never trust the wire" layer)
- `host/discovery.js` — UDP beacon + QR
- `host/store.js` — `node:sqlite` ciphertext log
- `host/hotspot.ps1` — Mobile Hotspot on/off via WinRT
- `client/index.html` — the entire client app, one file
- `tools/discover.js` — laptop-side beacon listener
- `tools/selftest.js` — 10-check protocol test suite
