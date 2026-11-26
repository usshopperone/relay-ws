// VLESS over WebSocket relay for Layero (Russia) — single-file Node service.
//
//  - GET /                 -> "layero-proxy ok" (launch / health probe)
//  - GET /generate_204     -> 204 (acceptance check)
//  - GET /flclash.yaml     -> full Clash/FlClash subscription (host from Host header)
//  - GET /sub              -> same subscription (alias)
//  - GET /vless            -> plain vless:// URI
//  - WS  /vless            -> VLESS (TCP only) relay
//
// Auth = the UUID carried in the VLESS header. Listens on 0.0.0.0:$PORT.

const http = require('http');
const net = require('net');
const dgram = require('dgram');
const { WebSocketServer } = require('ws');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = '0.0.0.0';
const WS_PATH = process.env.VLESS_PATH || '/vless';
const UUID = (process.env.VLESS_UUID || '11111111-2222-3333-4444-555555555555').toLowerCase();
const UUID_BYTES = Buffer.from(UUID.replace(/-/g, ''), 'hex');
const NODE_NAME = process.env.VLESS_NAME || 'Layero-RU';

// ---------- subscription helpers ----------
function vlessUri(host) {
  const q = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: host,
    fp: 'chrome',
    type: 'ws',
    host: host,
    path: WS_PATH,
  });
  return `vless://${UUID}@${host}:443?${q.toString()}#${encodeURIComponent(NODE_NAME)}`;
}

function clashYaml(host) {
  return `# Layero VLESS-WS — generated from request Host
mixed-port: 7890
allow-lan: true
mode: rule
log-level: info
ipv6: false

proxies:
  - name: ${NODE_NAME}
    type: vless
    server: ${host}
    port: 443
    uuid: ${UUID}
    udp: true
    tls: true
    servername: ${host}
    client-fingerprint: chrome
    network: ws
    ws-opts:
      path: ${WS_PATH}
      headers:
        Host: ${host}

proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - ${NODE_NAME}
      - DIRECT

rules:
  - MATCH,Proxy
`;
}

// ---------- HTTP endpoints ----------
const server = http.createServer((req, res) => {
  const url = (req.url || '/').split('?')[0];
  const host = (req.headers.host || '').split(':')[0] || 'localhost';

  if (url === '/' || url === '/health') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('layero-proxy ok\n');
    return;
  }
  if (url === '/generate_204') {
    res.writeHead(204);
    res.end();
    return;
  }
  if (url === '/flclash.yaml' || url === '/sub' || url === '/clash.yaml') {
    res.writeHead(200, { 'content-type': 'text/yaml; charset=utf-8' });
    res.end(clashYaml(host));
    return;
  }
  if (url === '/vless') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    res.end(vlessUri(host) + '\n');
    return;
  }
  res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
  res.end('not found\n');
});

// ---------- VLESS over WS ----------
const wss = new WebSocketServer({ server, path: WS_PATH, perMessageDeflate: false });

// VLESS UDP over WS: after the request header every datagram is framed as
// [2-byte big-endian length][payload], in both directions.
function makeUdpRelay(ws, isClosed) {
  let sock = null;
  let targetPort = 0;
  let targetHost = null;
  let frame = Buffer.alloc(0);

  const sendFrame = (buf) => {
    if (isClosed() || ws.readyState !== ws.OPEN) return;
    const head = Buffer.alloc(2);
    head.writeUInt16BE(buf.length, 0);
    try { ws.send(Buffer.concat([head, buf])); } catch (e) {}
  };

  const open = () => {
    if (sock) return;
    const family = net.isIPv6(targetHost) ? 'udp6' : 'udp4';
    sock = dgram.createSocket(family);
    sock.on('message', (msg) => sendFrame(msg));
    sock.on('error', () => {});
  };

  return {
    setTarget(host, port) { targetHost = host; targetPort = port; },
    push(chunk) {
      frame = Buffer.concat([frame, chunk]);
      while (frame.length >= 2) {
        const len = frame.readUInt16BE(0);
        if (frame.length < 2 + len) break;
        const payload = frame.subarray(2, 2 + len);
        frame = frame.subarray(2 + len);
        if (!payload.length) continue;
        open();
        try { sock.send(payload, targetPort, targetHost); } catch (e) {}
      }
      if (frame.length > 65535) frame = Buffer.alloc(0);
    },
    close() { if (sock) { try { sock.close(); } catch (e) {} sock = null; } },
  };
}

wss.on('connection', (ws) => {
  let target = null;
  let udp = null;
  let buf = Buffer.alloc(0);
  let headerDone = false;
  let pending = [];
  let closed = false;

  const closeAll = () => {
    if (closed) return;
    closed = true;
    try { ws.close(); } catch (e) {}
    if (target) { try { target.destroy(); } catch (e) {} }
    if (udp) { try { udp.close(); } catch (e) {} }
  };

  const fail = () => closeAll();

  const parseHeader = () => {
    if (buf.length < 18) return false;
    if (buf[0] !== 0) return false;
    const uuid = buf.subarray(1, 17);
    if (!uuid.equals(UUID_BYTES)) { fail(); return false; }
    const addonLen = buf[17];
    let off = 18 + addonLen;
    if (buf.length < off + 4) return false;
    const cmd = buf[off];
    const port = buf.readUInt16BE(off + 1);
    const atyp = buf[off + 3];
    off += 4;
    let addr;
    if (atyp === 0x01) {
      if (buf.length < off + 4) return false;
      addr = Array.from(buf.subarray(off, off + 4)).join('.');
      off += 4;
    } else if (atyp === 0x02) {
      if (buf.length < off + 1) return false;
      const len = buf[off];
      off += 1;
      if (buf.length < off + len) return false;
      addr = buf.subarray(off, off + len).toString();
      off += len;
    } else if (atyp === 0x03) {
      if (buf.length < off + 16) return false;
      const parts = [];
      for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
      addr = parts.join(':');
      off += 16;
    } else {
      fail();
      return false;
    }
    const initial = buf.subarray(off);
    buf = Buffer.alloc(0);
    headerDone = true;

    if (cmd === 0x02) { // UDP
      udp = makeUdpRelay(ws, () => closed);
      udp.setTarget(addr, port);
      try { ws.send(Buffer.from([0x00, 0x00])); } catch (e) { closeAll(); return true; }
      if (initial.length) udp.push(initial);
      return true;
    }
    if (cmd !== 0x01) { fail(); return false; } // TCP only otherwise

    target = net.connect({ port, host: addr }, () => {
      if (closed) return;
      // VLESS response: version 0 + addon length 0
      try { ws.send(Buffer.from([0x00, 0x00])); } catch (e) { closeAll(); return; }
      for (const chunk of pending) { if (chunk.length) target.write(chunk); }
      pending = [];
      if (initial.length) target.write(initial);
    });
    target.on('data', (chunk) => {
      if (!closed && ws.readyState === ws.OPEN) ws.send(chunk);
    });
    target.on('error', fail);
    target.on('close', closeAll);
    target.setNoDelay?.(true);
    target.setTimeout(0);
    return true;
  };

  ws.on('message', (data) => {
    if (closed) return;
    const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (headerDone) {
      if (udp) { udp.push(chunk); return; }
      if (target && !target.destroyed) target.write(chunk);
      return;
    }
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > 4096 && !headerDone) { fail(); return; }
    if (!parseHeader()) return;
  });

  ws.on('close', closeAll);
  ws.on('error', closeAll);
});

server.listen(PORT, HOST, () => {
  console.log(`layero-proxy vless-ws on ${HOST}:${PORT}${WS_PATH} uuid=${UUID}`);
});
