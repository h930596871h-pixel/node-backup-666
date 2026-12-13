// Zero-dependency VLESS over WebSocket server (Node.js built-ins only).
// Env: UUID (required), PORT (default 3000), WS_PATH (default /)
const http = require('http');
const net = require('net');
const crypto = require('crypto');

const UUID = (process.env.UUID || '').trim().toLowerCase();
const PORT = process.env.PORT || 3000;
const WS_PATH = process.env.WS_PATH || '/';
if (!UUID) { console.error('UUID env is required'); process.exit(1); }
const uuidBytes = Buffer.from(UUID.replace(/-/g, ''), 'hex');
if (uuidBytes.length !== 16) { console.error('UUID format invalid'); process.exit(1); }

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('ok\n');
});

function encodeFrame(data, opcode = 0x2) {
  const len = data.length;
  let header;
  if (len < 126) { header = Buffer.alloc(2); header[1] = len; }
  else if (len < 65536) { header = Buffer.alloc(4); header[1] = 126; header.writeUInt16BE(len, 2); }
  else { header = Buffer.alloc(10); header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2); }
  header[0] = 0x80 | opcode;
  return Buffer.concat([header, data]);
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname !== WS_PATH || !req.headers['sec-websocket-key']) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1')
    .update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);

  let buf = Buffer.alloc(0);
  let remote = null;
  let headerDone = false;
  let fragments = [];

  function handlePayload(payload) {
    if (headerDone) { if (remote) remote.write(payload); return; }
    // VLESS header: version(1) uuid(16) addonLen(1) addon cmd(1) port(2) addrType(1) addr
    if (payload.length < 24) { socket.destroy(); return; }
    if (!payload.subarray(1, 17).equals(uuidBytes)) { socket.destroy(); return; }
    let off = 17;
    const addonLen = payload[off]; off += 1 + addonLen;
    const cmd = payload[off]; off += 1;
    if (cmd !== 1) { socket.destroy(); return; } // TCP only
    const port = payload.readUInt16BE(off); off += 2;
    const addrType = payload[off]; off += 1;
    let host;
    if (addrType === 1) { host = [...payload.subarray(off, off + 4)].join('.'); off += 4; }
    else if (addrType === 2) { const l = payload[off]; off += 1; host = payload.subarray(off, off + l).toString(); off += l; }
    else if (addrType === 3) {
      const parts = [];
      for (let i = 0; i < 8; i++) parts.push(payload.readUInt16BE(off + i * 2).toString(16));
      host = parts.join(':'); off += 16;
    } else { socket.destroy(); return; }

    headerDone = true;
    const rest = payload.subarray(off);
    remote = net.connect(port, host, () => {
      socket.write(encodeFrame(Buffer.from([0, 0]))); // VLESS response: version + addonLen
      if (rest.length) remote.write(rest);
    });
    remote.on('data', d => { if (!socket.destroyed) socket.write(encodeFrame(d)); });
    remote.on('error', () => socket.destroy());
    remote.on('close', () => socket.destroy());
  }

  socket.on('data', chunk => {
    buf = Buffer.concat([buf, chunk]);
    while (true) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) { if (buf.length < off + 2) return; len = buf.readUInt16BE(off); off += 2; }
      else if (len === 127) { if (buf.length < off + 8) return; len = Number(buf.readBigUInt64BE(off)); off += 8; }
      let mask = null;
      if (masked) { if (buf.length < off + 4) return; mask = buf.subarray(off, off + 4); off += 4; }
      if (buf.length < off + len) return;
      let payload = Buffer.from(buf.subarray(off, off + len));
      buf = buf.subarray(off + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      if (opcode === 0x8) { socket.end(); return; }
      if (opcode === 0x9) { socket.write(encodeFrame(payload, 0xA)); continue; }
      if (opcode === 0xA) continue;
      fragments.push(payload);
      if (fin) { const full = Buffer.concat(fragments); fragments = []; handlePayload(full); }
    }
  });
  socket.on('error', () => { if (remote) remote.destroy(); });
  socket.on('close', () => { if (remote) remote.destroy(); });
});

server.listen(PORT, '0.0.0.0', () => console.log(`listening on ${PORT}, ws path ${WS_PATH}`));
