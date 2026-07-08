// Discovery — how peers find the host with zero configuration.
//
// Phones can't listen on UDP from a browser, so they get a QR code pointing
// at the host's hotspot IP. Laptops run tools/discover.js, which listens for
// the UDP broadcast beacon this module sends every 2 seconds.
//
// Beacon format (UDP broadcast, port 7778):  NEARLINE|<hostName>|<httpPort>

import dgram from 'node:dgram';
import os from 'node:os';
import qrcode from 'qrcode-terminal';

export const BEACON_PORT = 7778;
const BEACON_INTERVAL_MS = 2000;

// Windows Mobile Hotspot always puts the host at 192.168.137.1 — prefer it.
export function localAddresses() {
  const addrs = [];
  for (const ifaces of Object.values(os.networkInterfaces())) {
    for (const i of ifaces ?? []) {
      if (i.family === 'IPv4' && !i.internal) addrs.push(i.address);
    }
  }
  addrs.sort((a, b) => (b === '192.168.137.1') - (a === '192.168.137.1'));
  return addrs;
}

export function startBeacon(hostName, httpPort) {
  const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  const payload = Buffer.from(`NEARLINE|${hostName}|${httpPort}`);
  sock.bind(() => sock.setBroadcast(true));
  const timer = setInterval(() => {
    sock.send(payload, BEACON_PORT, '255.255.255.255', () => {});
  }, BEACON_INTERVAL_MS);
  return () => { clearInterval(timer); sock.close(); };
}

export function printJoinInfo(httpPort) {
  const addrs = localAddresses();
  if (addrs.length === 0) {
    console.log('\n  No network interface found. Turn on Mobile Hotspot (host/hotspot.ps1) or join a Wi-Fi network.');
    return;
  }
  const best = addrs[0];
  const url = `https://${best}:${httpPort}`;
  console.log(`\n  1) Join this laptop's hotspot/network on the phone`);
  console.log(`  2) Scan this QR code:\n`);
  qrcode.generate(url, { small: true });
  console.log(`  3) Tap "Advanced" -> "Proceed" on the certificate warning (once per device)\n`);
  console.log(`  ${url}`);
  if (addrs.length > 1) {
    console.log(`  (other interfaces: ${addrs.slice(1).map((a) => `https://${a}:${httpPort}`).join('  ')})`);
  }
  if (best !== '192.168.137.1') {
    console.log('\n  Tip: for true off-grid use, run  powershell -File host/hotspot.ps1 on');
    console.log('  then restart — the hotspot puts this laptop at 192.168.137.1.');
  }
}
