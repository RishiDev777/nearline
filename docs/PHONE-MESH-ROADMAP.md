# Roadmap: Phones-Only Nearline (No Laptop, True Mesh)

This is a plan for later, not something built yet. Nothing in this document
changes how the current app (laptop-hosted, browser clients) works today.

## The goal, in plain words

Right now, Nearline needs one laptop to act as the "host": it creates the
Wi-Fi network and runs the program that passes messages around. Everyone else
just opens a web browser and joins — no install. That works well, but it means
one specific laptop always has to be there.

The real goal is **fully phone-to-phone**: two or more phones talking directly
to each other, with no laptop, no router, and no internet at any point — and
if any one phone walks away, the rest keep chatting. That last part is what
"mesh" means: no single device is the permanently-required host.

## Why this can't be a website

A phone's web browser is deliberately not allowed to create a Wi-Fi network or
accept an incoming connection from another device — that's a security
boundary Apple and Google both enforce. A browser can only reach *out* to a
server that's already listening somewhere. That's exactly why today's Nearline
needs a laptop: the laptop is the only participant allowed to "listen."

To remove the laptop, Nearline has to become a **real installed app** — the
same category of software as AirDrop, Bluetooth file transfer, or offline
multiplayer games. Installed apps get access to the phone's actual
peer-to-peer radios, which a browser never sees.

## What this needs that we don't have yet

- **Flutter SDK** (or React Native — see recommendation below) and **Android
  Studio / the Android SDK**. Neither is installed on the current Windows
  development machine.
- **A physical Android phone** with USB debugging enabled. Peer-to-peer radio
  features generally don't work in an emulator — this has to be tested on a
  real device.
- Rough time to get the tooling installed and a "hello world" app running on a
  phone: **half a day**, before any Nearline-specific work starts.

## The technology choice — and the one hard truth

- **Android ↔ Android:** use **Google's Nearby Connections API**. It
  automatically picks between Bluetooth, Wi-Fi Direct, and a local hotspot
  depending on range and speed needed, and it's the most mesh-friendly option
  available — multiple devices can discover and relay for each other with
  much less manual radio-management code than raw Wi-Fi Direct.
- **iPhone ↔ iPhone:** use Apple's **Multipeer Connectivity** framework — the
  same technology AirDrop and multiplayer games are built on.
- **The hard truth: Android ↔ iPhone, fully offline, does not exist off the
  shelf.** Nearby Connections and Multipeer Connectivity are separate,
  incompatible systems built by competing companies — they cannot talk to each
  other with no internet in between. If cross-platform is a hard requirement,
  the only two options are: (a) hand-write a protocol on top of raw Wi-Fi
  Direct (which iOS restricts far more than Android), or (b) fall back to
  Bluetooth Low Energy, which works cross-platform but is very slow (fine for
  text, painful for the file-sharing feature). **Flag this early** — it's the
  single biggest risk in the whole plan, and it's worth deciding up front
  whether "Android-only for v1" is an acceptable answer.
- **App framework:** recommend **Flutter** (this matches the original Nearline
  spec before we pivoted to the laptop version). Community plugins already
  exist for this exact use case: `nearby_connections` for Android and
  `flutter_nearby_connections`/native bridging for iOS's Multipeer. React
  Native is a viable alternative but has thinner community support for these
  specific peer-to-peer APIs.

## What carries over from this repo (don't rebuild this part)

About half of the current app is protocol *design*, not website plumbing —
that thinking transfers directly:

- **The crypto handshake** in `host/crypto.js` (ECDH P-256 → HKDF-SHA256 →
  AES-GCM group key, wrapped per-peer) — same math, just re-implemented in
  Dart using a Dart crypto package instead of Node's WebCrypto.
- **The message envelope design** in `host/protocol.js` — the `hello` / `msg`
  / `file-chunk` / `receipt` / `ping` shapes and the "never trust the wire,
  validate everything, drop don't crash" rule.
- **The client-side reliability model and safety-code idea** in
  `client/index.html` — message states (sending/sent/failed), the
  reconnect-with-backoff pattern, and the safety-number concept (deriving a
  short human-comparable code from the shared key to detect a
  key-distribution attack) all apply to a mesh with no changes needed.
- **The honest-limitations habit** from `README.md` — keep writing down what
  the current version doesn't do, same as this repo does.

What does **not** carry over: `host/server.js` (the whole idea of a single
relay hub disappears in a mesh) and `client/index.html`'s UI code (rebuilt
natively, though the screens/flows it defines are a good reference).

## Build phases

Each phase is a checkpoint you can stop at — nothing requires finishing the
whole roadmap to get value.

1. **Port the brain, no radio yet.** Rewrite the crypto and protocol logic
   from `crypto.js`/`protocol.js` in Dart. Test it entirely on the laptop with
   zero phones involved, using two in-memory fake peers.
   *Checkpoint:* two fake peers complete the handshake and exchange encrypted
   messages correctly — this is the Dart equivalent of what
   `tools/selftest.js` proves today for the web version.

2. **One-hop transport (Android only).** Wire the ported protocol onto Nearby
   Connections between exactly two Android phones.
   *Checkpoint:* two phones in airplane mode, no Wi-Fi, no router, chat
   successfully.

3. **The UI.** Rebuild the join screen, status pill, chat bubbles, message
   states, and safety-code display as native Flutter screens, using the
   current `client/index.html` as the design reference.

4. **Real mesh (multi-hop).** Add relaying so a message can hop through an
   intermediate phone to reach one that's out of direct range, and so the
   group keeps working if any single phone leaves. This is the point where
   the "star topology, host leaving ends the session" limitation — called out
   honestly in the current README — actually goes away.

5. **iOS + the cross-platform decision.** Add Multipeer Connectivity for
   iPhone-to-iPhone. Make the deliberate call on Android↔iPhone: accept
   Android-only for now, or invest in the raw Wi-Fi Direct / BLE fallback
   described above.

## Known hard parts (so future work isn't surprised)

- **Range** is the same physics as any local Wi-Fi/Bluetooth radio: roughly
  tens of metres indoors, less through walls and floors.
- **Battery drain** — an app that keeps a peer-to-peer radio active and
  scanning in the background will cost noticeably more battery than normal
  use; this needs deliberate handling (e.g., pause discovery when the app is
  backgrounded).
- **iOS background restrictions** are strict — Multipeer Connectivity
  sessions can be suspended when the app isn't in the foreground, which
  affects how "always on" the mesh can really be on iPhone.
- **The cross-platform gap** described above is the biggest open risk in this
  entire roadmap and should be decided early, not discovered late.
