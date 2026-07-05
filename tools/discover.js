// Laptop-side discovery: listen for the host's UDP beacon and open the chat.
//
//   node tools/discover.js
//
// The host broadcasts `NEARLINE|<name>|<port>` on UDP 7778 every 2s. We bind
// that port, wait for the first beacon, print the URL, and launch the browser.
// The sender's IP comes for free from the UDP packet's source address — that's
// the trick that makes zero-config discovery work.

import dgram from 'node:dgram';
import { exec } from 'node:child_process';

const BEACON_PORT = 7778;
const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
const seen = new Set();

console.log('Listening for Nearline hosts (UDP 7778)… Ctrl+C to stop.');

sock.on('message', (buf, rinfo) => {
  const parts = buf.toString().split('|');
  if (parts[0] !== 'NEARLINE' || parts.length !== 3) return;
  const [, name, port] = parts;
  const url = `https://${rinfo.address}:${port}`;
  if (seen.has(url)) return;
  seen.add(url);
  console.log(`\nFound host "${name}" -> ${url}`);
  console.log('Opening browser (accept the self-signed cert warning once)…');
  const opener = process.platform === 'win32' ? 'start ""' : process.platform === 'darwin' ? 'open' : 'xdg-open';
  exec(`${opener} "${url}"`, { shell: true });
});

sock.on('error', (err) => {
  console.error(`UDP error: ${err.message}`);
  process.exit(1);
});

sock.bind(BEACON_PORT);
