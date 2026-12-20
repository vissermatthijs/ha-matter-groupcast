// Asks the local network (mDNS) who offers a service and prints names, ports and addresses.
// node mdns.mjs [_service._tcp.local] [seconds]
//
// With no arguments it looks for Matter devices (_matter._tcp.local). Each
// answer is named <compressed fabric id>-<node id>, both in hexadecimal.
// It asks over IPv4 on the first network interface that is not a loopback;
// set MDNS_ADDRESS to this computer's own IPv4 address to pick another one.
import dgram from 'node:dgram';
import os from 'node:os';
const [service = '_matter._tcp.local', secs = '4'] = process.argv.slice(2);
const local = process.env.MDNS_ADDRESS || Object.values(os.networkInterfaces()).flat().find(i => i.family === 'IPv4' && !i.internal)?.address;
if (!local) { console.error('ERROR: no IPv4 network interface found; set MDNS_ADDRESS'); process.exit(1); }
const readName = (buf, off) => { const parts = []; let jumped = false, end = off; for (let n = 0; n < 50; n++) { const len = buf[off]; if (len === 0) { off++; break; } if ((len & 0xc0) === 0xc0) { if (!jumped) end = off + 2; off = ((len & 0x3f) << 8) | buf[off + 1]; jumped = true; continue; } parts.push(buf.toString('utf8', off + 1, off + 1 + len)); off += 1 + len; } return [parts.join('.'), jumped ? end : off]; };
const encName = name => Buffer.concat([...name.split('.').map(p => Buffer.concat([Buffer.from([Buffer.byteLength(p)]), Buffer.from(p)])), Buffer.from([0])]);
const query = name => Buffer.concat([Buffer.from([0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]), encName(name), Buffer.from([0, 12, 0, 1])]);
const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
const seen = new Set();
sock.on('error', err => { console.error('ERROR:', err.message); process.exit(1); });
sock.on('message', (buf, rinfo) => {
    try {
        const counts = [buf.readUInt16BE(4), buf.readUInt16BE(6) + buf.readUInt16BE(8) + buf.readUInt16BE(10)];
        let off = 12;
        for (let i = 0; i < counts[0]; i++) { [, off] = readName(buf, off); off += 4; }
        const lines = [];
        for (let i = 0; i < counts[1]; i++) {
            let name; [name, off] = readName(buf, off);
            const type = buf.readUInt16BE(off), len = buf.readUInt16BE(off + 8), data = off + 10; off = data + len;
            if (type === 12) lines.push(`PTR ${name} -> ${readName(buf, data)[0]}`);
            else if (type === 33) lines.push(`SRV ${name} -> ${readName(buf, data + 6)[0]}:${buf.readUInt16BE(data + 4)}`);
            else if (type === 1) lines.push(`A ${name} -> ${[...buf.subarray(data, data + 4)].join('.')}`);
            else if (type === 28) lines.push(`AAAA ${name} -> ${buf.subarray(data, data + 16).toString('hex').match(/.{4}/g).join(':')}`);
            else if (type === 16) { const t = []; let p = data; while (p < data + len) { t.push(buf.toString('utf8', p + 1, p + 1 + buf[p])); p += 1 + buf[p]; } lines.push(`TXT ${name} -> ${t.join(' | ')}`); }
        }
        const wanted = service.split('.')[0];
        if (!lines.some(l => l.includes(wanted))) return;
        for (const l of lines) { const key = rinfo.address + ' ' + l; if (!seen.has(key)) { seen.add(key); console.log(`from ${rinfo.address}: ${l}`); } }
    } catch { /* not a packet we can read */ }
});
sock.bind(5353, () => {
    sock.addMembership('224.0.0.251', local); sock.setMulticastInterface(local);
    const ask = () => sock.send(query(service), 5353, '224.0.0.251');
    ask(); setInterval(ask, 1000);
    setTimeout(() => { if (!seen.size) console.log('no answers for', service); sock.close(); process.exit(0); }, Number(secs) * 1000);
});
