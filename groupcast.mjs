// Matter group-command ("groupcast") provisioning and test tool.
//
// Written against the Matter specification:
//   - provisions a bulb with a group key, group membership and an access entry
//     through the Matter Server websocket API (reached via Home Assistant ingress)
//   - builds an encrypted Matter group message itself and sends it as one UDP
//     datagram, either to the group's IPv6 multicast address or to one bulb
//   - can undo everything it wrote (unprovision)
//
// Settings come from groupcast.config.json next to this file (copy
// groupcast.config.example.json) and from environment variables, which win.
// README.md lists them all.
//
// Secrets: the group key lives only in state.json next to this file and the
// Home Assistant token is read from the HA_TOKEN environment variable.
// Neither is ever printed.
//
// Usage: node groupcast.mjs <selftest|vectors|info|status|provision|unprovision|test|grouptest|send> ...

import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const isMain = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

// ------------------------------------------------------------- settings ----

function loadSettings() {
    const configFile = process.env.GROUPCAST_CONFIG || path.join(DIR, 'groupcast.config.json');
    let file = {};
    if (fs.existsSync(configFile)) {
        try {
            file = JSON.parse(fs.readFileSync(configFile, 'utf8'));
        } catch (err) {
            throw new Error(`${path.basename(configFile)} is not valid JSON: ${err.message}`);
        }
    }
    // An environment variable wins over the config file, which wins over the default.
    const text = (envName, key, fallback) => {
        const value = process.env[envName] ?? file[key];
        return value === undefined || value === null || value === '' ? fallback : String(value);
    };
    const whole = (envName, key, fallback, min, max) => {
        const raw = text(envName, key, fallback);
        if (raw === undefined) return null;
        const value = Number(raw);
        if (!Number.isInteger(value) || value < min || value > max) throw new Error(`${key} (${envName}) must be a whole number from ${min} to ${max}`);
        return value;
    };

    const groupName = text('GROUPCAST_GROUP_NAME', 'groupName', 'Groupcast');
    if (Buffer.byteLength(groupName) > 16) throw new Error('groupName (GROUPCAST_GROUP_NAME) can be at most 16 bytes long');
    let sourceNodeId;
    try {
        sourceNodeId = BigInt(text('GROUPCAST_SOURCE_NODE_ID', 'sourceNodeId', '990001'));
    } catch {
        sourceNodeId = 0n;
    }
    if (sourceNodeId <= 0n || sourceNodeId > 0xffffffefffffffffn) throw new Error('sourceNodeId (GROUPCAST_SOURCE_NODE_ID) must be a Matter node id');

    return {
        haUrl: text('HA_URL', 'haUrl', 'http://homeassistant.local:8123').replace(/\/+$/, ''),
        // No default on purpose: the group id must be chosen once and must be
        // the same one as group_id in Home Assistant's configuration.yaml.
        groupId: whole('GROUPCAST_GROUP_ID', 'groupId', undefined, 0x0001, 0xfeff),
        groupName,
        keysetId: whole('GROUPCAST_KEYSET_ID', 'keysetId', '1', 1, 0xffff), // 0 is reserved for the fabric's own key
        lightEndpoint: whole('GROUPCAST_LIGHT_ENDPOINT', 'lightEndpoint', '1', 1, 0xfffe),
        // A source node id of our own, so our message counter never collides with
        // the one the Matter Server will use when it gains official group support.
        sourceNodeId,
        // Only used when the Matter Server does not say which node id it uses itself.
        controllerNodeId: whole('GROUPCAST_CONTROLLER_NODE_ID', 'controllerNodeId', '112233', 1, Number.MAX_SAFE_INTEGER),
        matterAddon: text('GROUPCAST_MATTER_ADDON', 'matterAddon', 'core_matter_server'),
        matterServerUrl: text('MATTER_SERVER_URL', 'matterServerUrl', undefined),
        interface: text('GROUPCAST_INTERFACE', 'interface', undefined),
        stateFile: path.resolve(DIR, text('GROUPCAST_STATE_FILE', 'stateFile', 'state.json')),
    };
}

let settings;
try {
    settings = loadSettings();
} catch (err) {
    if (!isMain) throw err;
    console.error('ERROR:', err.message);
    process.exit(1);
}

const STATE_FILE = settings.stateFile;
const HA_URL = settings.haUrl;
const GROUP_ID = settings.groupId; // null until configured
const EXAMPLE_GROUP_ID = 1; // for selftest and vectors, which touch no bulb
const KEYSET_ID = settings.keysetId;
const GROUP_NAME = settings.groupName;
const LIGHT_ENDPOINT = settings.lightEndpoint;
const SOURCE_NODE_ID = settings.sourceNodeId;
const MATTER_PORT = 5540;

const CLUSTER_GROUPS = 4;
const CLUSTER_ONOFF = 6;
const CLUSTER_LEVEL = 8;
const CLUSTER_COLOR = 0x300;
const CLUSTER_GROUP_KEYS = 63;
const PRIV_OPERATE = 3;
const PRIV_ADMINISTER = 5;
const AUTH_CASE = 2;
const AUTH_GROUP = 3;

// ---------------------------------------------------------------- state ----

function loadState({ create = false } = {}) {
    if (fs.existsSync(STATE_FILE)) return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    if (!create) throw new Error('No state.json yet. Run "provision" first.');
    const state = {
        epochKeyHex: crypto.randomBytes(16).toString('hex'),
        // Matter initialises message counters to a random 28-bit value + 1.
        counter: (crypto.randomBytes(4).readUInt32BE() >>> 4) + 1,
    };
    saveState(state);
    return state;
}

function saveState(state) {
    fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));
}

function nextCounter(state) {
    state.counter = (state.counter + 1) >>> 0;
    saveState(state);
    return state.counter;
}

// ------------------------------------------------------------- encoding ----

// Minimal Matter TLV writer for context-tagged elements.
const tlv = {
    uint(tag, value) {
        if (value <= 0xff) return Buffer.from([0x24, tag, value]);
        if (value <= 0xffff) return Buffer.from([0x25, tag, value & 0xff, value >> 8]);
        const b = Buffer.alloc(6);
        b[0] = 0x26;
        b[1] = tag;
        b.writeUInt32LE(value, 2);
        return b;
    },
    bool: (tag, value) => Buffer.from([value ? 0x29 : 0x28, tag]),
    struct: (tag, ...items) => Buffer.concat([Buffer.from([0x35, tag]), ...items, Buffer.from([0x18])]),
    list: (tag, ...items) => Buffer.concat([Buffer.from([0x37, tag]), ...items, Buffer.from([0x18])]),
    array: (tag, ...items) => Buffer.concat([Buffer.from([0x36, tag]), ...items, Buffer.from([0x18])]),
    anonStruct: (...items) => Buffer.concat([Buffer.from([0x15]), ...items, Buffer.from([0x18])]),
};

// InvokeRequestMessage carrying one command. A group command has no endpoint
// in its path: each bulb's own group table decides which endpoint it reaches.
function encodeInvoke(clusterId, commandId, fields = []) {
    const commandPath = tlv.list(0, tlv.uint(1, clusterId), tlv.uint(2, commandId));
    const commandData = tlv.anonStruct(commandPath, tlv.struct(1, ...fields));
    return tlv.anonStruct(
        tlv.bool(0, true), // SuppressResponse: nobody answers a group message
        tlv.bool(1, false), // TimedRequest
        tlv.array(2, commandData),
        tlv.uint(0xff, 11), // InteractionModelRevision
    );
}

const commands = {
    off: () => encodeInvoke(CLUSTER_ONOFF, 0x00),
    on: () => encodeInvoke(CLUSTER_ONOFF, 0x01),
    // MoveToLevelWithOnOff: level 1-254, transition in tenths of a second.
    level: (level, transitionSeconds = 0) =>
        encodeInvoke(CLUSTER_LEVEL, 0x04, [
            tlv.uint(0, Math.max(1, Math.min(254, Math.round(level)))),
            tlv.uint(1, Math.max(0, Math.min(0xffff, Math.round(transitionSeconds * 10)))),
            tlv.uint(2, 0), // OptionsMask
            tlv.uint(3, 0), // OptionsOverride
        ]),
    // MoveToColorTemperature (mireds) and MoveToHueAndSaturation (0-254 each);
    // options 1/1 = also act while the light is off.
    ct: (mireds, transitionSeconds = 0) =>
        encodeInvoke(CLUSTER_COLOR, 0x0a, [tlv.uint(0, Math.round(mireds)), tlv.uint(1, Math.round(transitionSeconds * 10)), tlv.uint(2, 1), tlv.uint(3, 1)]),
    hs: (hue, sat, transitionSeconds = 0) =>
        encodeInvoke(CLUSTER_COLOR, 0x06, [tlv.uint(0, Math.round(hue)), tlv.uint(1, Math.round(sat)), tlv.uint(2, Math.round(transitionSeconds * 10)), tlv.uint(3, 1), tlv.uint(4, 1)]),
};

function u64be(value) {
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(BigInt(value));
    return b;
}

function u64le(value) {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(BigInt(value));
    return b;
}

// Operational group key = HKDF(epoch key, salt = compressed fabric id, "GroupKey v1.0").
function operationalKey(epochKey, compressedFabricId) {
    return Buffer.from(crypto.hkdfSync('sha256', epochKey, u64be(compressedFabricId), 'GroupKey v1.0', 16));
}

// Group session id = HKDF(operational key, no salt, "GroupKeyHash"), 2 bytes big-endian.
function groupSessionId(opKey) {
    return Buffer.from(crypto.hkdfSync('sha256', opKey, Buffer.alloc(0), 'GroupKeyHash', 2)).readUInt16BE();
}

function buildGroupMessage({ epochKey, compressedFabricId, groupId, counter, payload, sourceNodeId = SOURCE_NODE_ID, exchangeId = crypto.randomBytes(2).readUInt16LE() }) {
    const opKey = operationalKey(epochKey, compressedFabricId);
    const sessionId = groupSessionId(opKey);
    const securityFlags = 0x01; // session type: group; no privacy, no extensions

    const header = Buffer.alloc(18);
    header[0] = 0x06; // version 0, source node id present, destination is a 16-bit group id
    header.writeUInt16LE(sessionId, 1);
    header[3] = securityFlags;
    header.writeUInt32LE(counter, 4);
    u64le(sourceNodeId).copy(header, 8);
    header.writeUInt16LE(groupId, 16);

    const protocolHeader = Buffer.alloc(6);
    protocolHeader[0] = 0x01; // exchange flags: initiator, no acknowledgement requested
    protocolHeader[1] = 0x08; // opcode: InvokeRequest
    protocolHeader.writeUInt16LE(exchangeId, 2);
    protocolHeader.writeUInt16LE(0x0001, 4); // protocol: Interaction Model
    const plaintext = Buffer.concat([protocolHeader, payload]);

    const nonce = Buffer.concat([Buffer.from([securityFlags]), header.subarray(4, 8), u64le(sourceNodeId)]);
    const cipher = crypto.createCipheriv('aes-128-ccm', opKey, nonce, { authTagLength: 16 });
    cipher.setAAD(header, { plaintextLength: plaintext.length });
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return { packet: Buffer.concat([header, ciphertext, cipher.getAuthTag()]), sessionId, opKey, nonce, header };
}

// Per-group multicast address: FF35:0040:FD<fabric id>00:<group id>.
function groupMulticastAddress(fabricId, groupId) {
    const bytes = Buffer.concat([Buffer.from([0xff, 0x35, 0x00, 0x40, 0xfd]), u64be(fabricId), Buffer.from([0x00, groupId >> 8, groupId & 0xff])]);
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(bytes.readUInt16BE(i).toString(16));
    return parts.join(':');
}

// -------------------------------------------------------------- network ----

// The network interface group messages leave through: the one named in the
// settings, or else the one whose IPv4 address is in the same /24 network as
// Home Assistant.
async function lanInterface() {
    const all = Object.entries(os.networkInterfaces());
    const withScope = ([name, addrs]) => {
        const linkLocal = addrs.find(a => a.family === 'IPv6' && a.address.startsWith('fe80'));
        return linkLocal ? { name, index: linkLocal.scopeid } : null;
    };
    if (settings.interface) {
        const entry = all.find(([name]) => name === settings.interface);
        const found = entry && withScope(entry);
        if (!found) throw new Error(`Network interface "${settings.interface}" was not found or has no IPv6`);
        return found;
    }
    let host = new URL(HA_URL).hostname;
    if (!net.isIPv4(host)) {
        try {
            host = (await dns.lookup(host, { family: 4 })).address;
        } catch {
            throw new Error(`Could not look up ${host} to find the network interface; set "interface"`);
        }
    }
    const lanPrefix = host.split('.').slice(0, 3).join('.') + '.';
    for (const entry of all) {
        if (!entry[1].some(a => a.family === 'IPv4' && a.address.startsWith(lanPrefix))) continue;
        const found = withScope(entry);
        if (found) return found;
    }
    throw new Error('No network interface with IPv6 found on the same network as Home Assistant; set "interface"');
}

async function sendDatagram(packet, address) {
    const multicast = address.toLowerCase().startsWith('ff');
    const lan = multicast ? await lanInterface() : null;
    return new Promise((resolve, reject) => {
        const sock = dgram.createSocket('udp6');
        sock.on('error', err => {
            sock.close();
            reject(err);
        });
        sock.bind(0, () => {
            if (multicast) {
                sock.setMulticastTTL(64);
                // Windows names an IPv6 scope by interface number, other systems by interface name.
                sock.setMulticastInterface('::%' + (process.platform === 'win32' ? lan.index : lan.name));
            }
            sock.send(packet, MATTER_PORT, address, err => {
                sock.close();
                err ? reject(err) : resolve();
            });
        });
    });
}

function openSocket(url, options) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket(url, options);
        ws.addEventListener('open', () => resolve(ws), { once: true });
        ws.addEventListener('error', () => reject(new Error('Could not connect to ' + url.replace(/hassio_ingress\/[^/]+/, 'hassio_ingress/…'))), { once: true });
    });
}

// Home Assistant websocket: only used to find and unlock the Matter Server's ingress address.
async function matterIngress() {
    const token = process.env.HA_TOKEN;
    if (!token) throw new Error('HA_TOKEN is not set');
    const ws = await openSocket(HA_URL.replace(/^http/, 'ws') + '/api/websocket');
    const pending = new Map();
    let id = 0;
    const authed = new Promise((resolve, reject) => {
        ws.addEventListener('message', ev => {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'auth_required') ws.send(JSON.stringify({ type: 'auth', access_token: token }));
            else if (msg.type === 'auth_ok') resolve();
            else if (msg.type === 'auth_invalid') reject(new Error('Home Assistant rejected the token'));
            else if (msg.type === 'result' && pending.has(msg.id)) {
                const { resolve: res, reject: rej } = pending.get(msg.id);
                pending.delete(msg.id);
                msg.success ? res(msg.result) : rej(new Error(msg.error?.message || 'Home Assistant call failed'));
            }
        });
    });
    await authed;
    const call = payload =>
        new Promise((resolve, reject) => {
            pending.set(++id, { resolve, reject });
            ws.send(JSON.stringify({ id, ...payload }));
        });
    const info = await call({ type: 'supervisor/api', endpoint: `/addons/${settings.matterAddon}/info`, method: 'get' });
    const session = await call({ type: 'supervisor/api', endpoint: '/ingress/session', method: 'post' });
    ws.close();
    return { url: HA_URL.replace(/^http/, 'ws') + info.ingress_url + 'ws', cookie: 'ingress_session=' + session.session };
}

class MatterServer {
    static async connect() {
        // matterServerUrl skips Home Assistant and talks to a Matter Server directly.
        const { url, cookie } = settings.matterServerUrl ? { url: settings.matterServerUrl } : await matterIngress();
        const ws = await openSocket(url, cookie ? { headers: { Cookie: cookie } } : undefined);
        const self = new MatterServer(ws);
        const first = await new Promise(resolve => ws.addEventListener('message', ev => resolve(String(ev.data)), { once: true }));
        // 64-bit ids do not survive JSON.parse, so take them from the raw text.
        self.info = {
            fabricId: BigInt(first.match(/"fabric_id":(\d+)/)[1]),
            compressedFabricId: BigInt(first.match(/"compressed_fabric_id":(\d+)/)[1]),
            controllerNodeId: Number(first.match(/"controller_node_id":(\d+)/)?.[1] ?? settings.controllerNodeId),
            schema: Number(first.match(/"schema_version":(\d+)/)[1]),
        };
        ws.addEventListener('message', ev => self.onMessage(String(ev.data)));
        return self;
    }

    constructor(ws) {
        this.ws = ws;
        this.pending = new Map();
        this.seq = 0;
    }

    onMessage(text) {
        const id = text.match(/"message_id":"([^"]+)"/)?.[1];
        if (!id || !this.pending.has(id)) return;
        const { resolve, reject, command } = this.pending.get(id);
        this.pending.delete(id);
        // Refuse to work with numbers too large for JSON.parse rather than silently corrupt them.
        if (/[:\[,]\s*\d{16,}/.test(text)) return reject(new Error(command + ': reply holds a 64-bit number, refusing to parse it'));
        const msg = JSON.parse(text);
        if ('error_code' in msg) reject(new Error(`${command} failed: error ${msg.error_code} ${msg.details ?? ''}`.trim()));
        else resolve(msg.result);
    }

    call(command, args) {
        return new Promise((resolve, reject) => {
            const id = 'gc' + ++this.seq;
            this.pending.set(id, { resolve, reject, command });
            this.ws.send(JSON.stringify({ message_id: id, command, args }));
            setTimeout(() => {
                if (this.pending.delete(id)) reject(new Error(command + ' timed out'));
            }, 20000);
        });
    }

    async read(nodeId, attributePath) {
        const result = await this.call('read_attribute', { node_id: nodeId, attribute_path: attributePath });
        return result[attributePath];
    }

    close() {
        this.ws.close();
    }
}

// ----------------------------------------------------------- provisioning ----

function assertWriteOk(result, what) {
    const failed = (result ?? []).filter(r => (r.Status ?? r.status ?? 0) !== 0);
    if (!Array.isArray(result) || result.length === 0 || failed.length) throw new Error(`${what}: the bulb answered ${JSON.stringify(result)}`);
}

// The controller's own access entries on a bulb, in the form set_acl_entry takes.
async function ownAclEntries(server, nodeId) {
    const fabricIndex = await server.read(nodeId, '0/62/5');
    const acl = await server.read(nodeId, '0/31/0');
    const own = acl
        .filter(e => e['254'] === fabricIndex && e['1'] !== undefined)
        .map(e => ({
            privilege: e['1'],
            auth_mode: e['2'],
            subjects: e['3'] ?? null,
            targets: e['4']?.map(t => ({ cluster: t['0'] ?? null, endpoint: t['1'] ?? null, device_type: t['2'] ?? null })) ?? null,
        }));
    const hasAdmin = own.some(e => e.privilege === PRIV_ADMINISTER && e.auth_mode === AUTH_CASE && e.subjects?.includes(server.info.controllerNodeId));
    if (!hasAdmin) throw new Error("Home Assistant's own admin entry was not found on the bulb; refusing to touch its access list");
    return own;
}

const isOurGroupEntry = e => e.auth_mode === AUTH_GROUP && e.subjects?.length === 1 && e.subjects[0] === GROUP_ID;

async function status(server, nodeId) {
    const fabricIndex = await server.read(nodeId, '0/62/5');
    const acl = await server.read(nodeId, '0/31/0');
    return {
        node: nodeId,
        ownAccessEntries: acl.filter(e => e['254'] === fabricIndex).map(e => ({ privilege: e['1'], auth_mode: e['2'], subjects: e['3'], targets: e['4'] })),
        otherFabricEntries: acl.filter(e => e['254'] !== fabricIndex).length,
        groupKeyMap: await server.read(nodeId, '0/63/0'),
        groupTable: await server.read(nodeId, '0/63/1'),
        on: await server.read(nodeId, `${LIGHT_ENDPOINT}/6/0`),
        level: await server.read(nodeId, `${LIGHT_ENDPOINT}/8/0`),
    };
}

async function provision(server, nodeId) {
    const state = loadState({ create: true });
    const before = await status(server, nodeId);
    console.log('before:', JSON.stringify(before));
    const aclBefore = await ownAclEntries(server, nodeId);

    // 1. Group key. Trust-first policy, one epoch key, start time 1 (0 is not allowed).
    await server.call('device_command', {
        node_id: nodeId,
        endpoint_id: 0,
        cluster_id: CLUSTER_GROUP_KEYS,
        command_name: 'keySetWrite',
        payload: {
            groupKeySet: {
                groupKeySetID: KEYSET_ID,
                groupKeySecurityPolicy: 0,
                epochKey0: Buffer.from(state.epochKeyHex, 'hex').toString('base64'),
                epochStartTime0: 1,
                epochKey1: null,
                epochStartTime1: null,
                epochKey2: null,
                epochStartTime2: null,
            },
        },
    });
    console.log('1/4 group key written');

    // 2. Tie the group id to that key.
    assertWriteOk(
        await server.call('write_attribute', { node_id: nodeId, attribute_path: '0/63/0', value: [{ groupId: GROUP_ID, groupKeySetID: KEYSET_ID }] }),
        'group key map',
    );
    console.log('2/4 group mapped to key');

    // 3. Put the light endpoint in the group.
    const added = await server.call('device_command', {
        node_id: nodeId,
        endpoint_id: LIGHT_ENDPOINT,
        cluster_id: CLUSTER_GROUPS,
        command_name: 'addGroup',
        payload: { groupID: GROUP_ID, groupName: GROUP_NAME },
    });
    if (added && (added.status ?? 0) !== 0) throw new Error('addGroup: the bulb answered ' + JSON.stringify(added));
    console.log('3/4 light added to group');

    // 4. Let the group operate the light endpoint. Existing entries are sent back unchanged.
    if (aclBefore.some(isOurGroupEntry)) {
        console.log('4/4 access entry already present');
    } else {
        const entry = [...aclBefore, { privilege: PRIV_OPERATE, auth_mode: AUTH_GROUP, subjects: [GROUP_ID], targets: [{ cluster: null, endpoint: LIGHT_ENDPOINT, device_type: null }] }];
        assertWriteOk(await server.call('set_acl_entry', { node_id: nodeId, entry }), 'access list');
        console.log('4/4 access entry added');
    }

    // Proves we still have admin access (the read needs it) and shows the result.
    await ownAclEntries(server, nodeId);
    console.log('after: ', JSON.stringify(await status(server, nodeId)));
}

async function unprovision(server, nodeId) {
    const acl = await ownAclEntries(server, nodeId);
    if (acl.some(isOurGroupEntry)) {
        assertWriteOk(await server.call('set_acl_entry', { node_id: nodeId, entry: acl.filter(e => !isOurGroupEntry(e)) }), 'access list');
        console.log('access entry removed');
    }
    await server.call('device_command', { node_id: nodeId, endpoint_id: LIGHT_ENDPOINT, cluster_id: CLUSTER_GROUPS, command_name: 'removeGroup', payload: { groupID: GROUP_ID } });
    console.log('light removed from group');
    assertWriteOk(await server.call('write_attribute', { node_id: nodeId, attribute_path: '0/63/0', value: [] }), 'group key map');
    console.log('group key mapping removed');
    await server.call('device_command', { node_id: nodeId, endpoint_id: 0, cluster_id: CLUSTER_GROUP_KEYS, command_name: 'keySetRemove', payload: { groupKeySetID: KEYSET_ID } });
    console.log('group key removed');
    await ownAclEntries(server, nodeId);
    console.log('after: ', JSON.stringify(await status(server, nodeId)));
}

// ---------------------------------------------------------------- sending ----

async function sendGroupCommand(server, payload, destination) {
    const state = loadState();
    const { packet } = buildGroupMessage({
        epochKey: Buffer.from(state.epochKeyHex, 'hex'),
        compressedFabricId: server.info.compressedFabricId,
        groupId: GROUP_ID,
        counter: nextCounter(state),
        payload,
    });
    const address = destination === 'multicast' ? groupMulticastAddress(server.info.fabricId, GROUP_ID) : destination;
    await sendDatagram(packet, address);
    return { address, bytes: packet.length };
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// Sends one group level command per delivery path and checks on the bulb itself whether it acted.
async function test(server, nodeId) {
    const original = await server.read(nodeId, `${LIGHT_ENDPOINT}/8/0`);
    const wasOn = await server.read(nodeId, `${LIGHT_ENDPOINT}/6/0`);
    console.log(`bulb is ${wasOn ? 'on' : 'off'} at level ${original}`);
    const ips = (await server.call('get_node_ip_addresses', { node_id: nodeId })).filter(a => a.includes(':') && !a.startsWith('fe80'));
    const results = {};
    let target = original > 127 ? original - 40 : original + 40;
    for (const [label, destination] of [['multicast', 'multicast'], ['direct', ips[0]]]) {
        if (!destination) continue;
        const sent = await sendGroupCommand(server, commands.level(target, 0), destination);
        await sleep(2500);
        const level = await server.read(nodeId, `${LIGHT_ENDPOINT}/8/0`);
        results[label] = { sentTo: sent.address, asked: target, bulbReports: level, worked: level === target };
        console.log(label + ':', JSON.stringify(results[label]));
        target = target > original ? original - 40 > 0 ? original - 40 : original + 20 : original + 20;
    }
    // Put the bulb back the normal way.
    await server.call('device_command', { node_id: nodeId, endpoint_id: LIGHT_ENDPOINT, cluster_id: CLUSTER_LEVEL, command_name: 'moveToLevelWithOnOff', payload: { level: original, transitionTime: 0, optionsMask: 0, optionsOverride: 0 } });
    if (!wasOn) await server.call('device_command', { node_id: nodeId, endpoint_id: LIGHT_ENDPOINT, cluster_id: CLUSTER_ONOFF, command_name: 'off', payload: {} });
    console.log('bulb restored');
    return results;
}

async function snapshot(server, nodes) {
    return Promise.all(nodes.map(async node => ({ node, on: await server.read(node, `${LIGHT_ENDPOINT}/6/0`), level: await server.read(node, `${LIGHT_ENDPOINT}/8/0`) })));
}

// One multicast packet per step to the whole group, then a check on every bulb.
async function groupTest(server, nodes) {
    const before = await snapshot(server, nodes);
    console.log('before:', before.map(b => `${b.node}:${b.on ? b.level : 'off'}`).join(' '));
    const base = before[0].level;
    const other = base > 127 ? base - 60 : base + 60;
    const steps = [
        ['level ' + other, commands.level(other, 0), b => b.level === other],
        ['off', commands.off(), b => b.on === false],
        ['on', commands.on(), b => b.on === true],
        ['level ' + base, commands.level(base, 0), b => b.level === base],
    ];
    for (const [label, payload, followed] of steps) {
        await sendGroupCommand(server, payload, 'multicast');
        await sleep(3000);
        const after = await snapshot(server, nodes);
        const missed = after.filter(b => !followed(b)).map(b => b.node);
        console.log(`${label}: ${after.length - missed.length}/${after.length} followed` + (missed.length ? ', missed: ' + missed.join(',') : ''));
    }
    // Put back, the normal way, any bulb that did not start at the common level or state.
    const after = await snapshot(server, nodes);
    for (const b of before) {
        const now = after.find(a => a.node === b.node);
        if (now.level !== b.level) await server.call('device_command', { node_id: b.node, endpoint_id: LIGHT_ENDPOINT, cluster_id: CLUSTER_LEVEL, command_name: 'moveToLevelWithOnOff', payload: { level: b.level, transitionTime: 0, optionsMask: 0, optionsOverride: 0 } });
        if (now.on !== b.on || (!b.on && now.level !== b.level)) await server.call('device_command', { node_id: b.node, endpoint_id: LIGHT_ENDPOINT, cluster_id: CLUSTER_ONOFF, command_name: b.on ? 'on' : 'off', payload: {} });
    }
    console.log('after: ', (await snapshot(server, nodes)).map(b => `${b.node}:${b.on ? b.level : 'off'}`).join(' '));
}

// Dummy values for selftest and vectors: no real fabric, key or bulb is involved.
const EXAMPLE_COMPRESSED_FABRIC_ID = 0x0123456789abcdefn;
const EXAMPLE_FABRIC_ID = 1n;

// Builds a message with a throw-away key and decrypts it again. Needs no Home Assistant.
async function selftest() {
    const epochKey = crypto.randomBytes(16);
    const groupId = GROUP_ID ?? EXAMPLE_GROUP_ID;
    const payload = commands.level(128, 1);
    const { packet, opKey, nonce, sessionId } = buildGroupMessage({ epochKey, compressedFabricId: EXAMPLE_COMPRESSED_FABRIC_ID, groupId, counter: 12345, payload });
    const header = packet.subarray(0, 18);
    const decipher = crypto.createDecipheriv('aes-128-ccm', opKey, nonce, { authTagLength: 16 });
    decipher.setAuthTag(packet.subarray(packet.length - 16));
    decipher.setAAD(header, { plaintextLength: packet.length - 18 - 16 });
    const plain = Buffer.concat([decipher.update(packet.subarray(18, packet.length - 16)), decipher.final()]);
    console.log('header        ', header.toString('hex'));
    console.log('session id    ', sessionId.toString(16), '(matches header:', header.readUInt16LE(1) === sessionId, ')');
    console.log('protocol hdr  ', plain.subarray(0, 6).toString('hex'));
    console.log('invoke tlv    ', plain.subarray(6).toString('hex'));
    console.log('round trip ok ', plain.subarray(6).equals(payload));
    console.log('on tlv        ', commands.on().toString('hex'));
    console.log('multicast addr', groupMulticastAddress(EXAMPLE_FABRIC_ID, groupId), '(example fabric id 1)');
    try {
        console.log('lan interface ', JSON.stringify(await lanInterface()));
    } catch (err) {
        console.log('lan interface ', 'not found:', err.message);
    }
}

// Fixed test vectors (dummy key) to check another implementation against this one.
function vectors() {
    const epochKey = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
    const cases = { off: commands.off(), on: commands.on(), level: commands.level(128, 1), levelmax: commands.level(254, 0.5), ct: commands.ct(370, 0.5), hs: commands.hs(21, 200, 0) };
    const out = {};
    let counter = 0x10000000;
    for (const [name, payload] of Object.entries(cases)) {
        out[name] = buildGroupMessage({ epochKey, compressedFabricId: EXAMPLE_COMPRESSED_FABRIC_ID, groupId: EXAMPLE_GROUP_ID, counter: ++counter, payload, sourceNodeId: 990002n, exchangeId: 0x1234 }).packet.toString('hex');
    }
    out.multicast = groupMulticastAddress(EXAMPLE_FABRIC_ID, EXAMPLE_GROUP_ID);
    console.log(JSON.stringify(out));
}

// ------------------------------------------------------------------- cli ----

export { buildGroupMessage, commands, sendDatagram, groupMulticastAddress, MatterServer, loadState, GROUP_ID };

const [action, ...rest] = isMain ? process.argv.slice(2) : ['none'];
const nodeId = text => {
    const n = Number(text);
    if (!Number.isInteger(n) || n <= 0) throw new Error('Give the Matter node id of the bulb');
    return n;
};
const nodeArg = () => nodeId(rest[0]);

try {
    if (action === 'none') {
        // imported as a module: nothing to run
    } else if (action === 'selftest') {
        await selftest();
    } else if (action === 'vectors') {
        vectors();
    } else if (!['info', 'status', 'provision', 'unprovision', 'test', 'grouptest', 'send'].includes(action)) {
        throw new Error('Unknown action. Use selftest, vectors, info, status, provision, unprovision, test, grouptest or send.');
    } else {
        if (GROUP_ID === null) throw new Error('No group id set. Choose one (1 to 65279) and put it in groupcast.config.json as "groupId" or in GROUPCAST_GROUP_ID.');
        const server = await MatterServer.connect();
        try {
            if (action === 'info') console.log(JSON.stringify({ ...server.info, fabricId: String(server.info.fabricId), compressedFabricId: server.info.compressedFabricId.toString(16).padStart(16, '0'), groupId: GROUP_ID, multicast: groupMulticastAddress(server.info.fabricId, GROUP_ID), stateFile: fs.existsSync(STATE_FILE) }));
            else if (action === 'status') console.log(JSON.stringify(await status(server, nodeArg())));
            else if (action === 'provision') await provision(server, nodeArg());
            else if (action === 'unprovision') await unprovision(server, nodeArg());
            else if (action === 'test') await test(server, nodeArg());
            else if (action === 'grouptest') {
                if (!rest.length) throw new Error('Give the Matter node ids of the bulbs in the group');
                await groupTest(server, rest.map(nodeId));
            } else {
                const [what] = rest;
                const payload = ['level', 'ct', 'hs'].includes(what) ? commands[what](...rest.slice(1).map(Number)) : ['on', 'off'].includes(what) ? commands[what]() : null;
                if (!payload) throw new Error('send on | off | level <1-254> [seconds] | ct <mireds> [seconds] | hs <hue 0-254> <sat 0-254> [seconds]');
                console.log(JSON.stringify(await sendGroupCommand(server, payload, process.env.GROUPCAST_TO || 'multicast')));
            }
        } finally {
            server.close();
        }
    }
} catch (err) {
    console.error('ERROR:', err.message);
    process.exitCode = 1;
}
