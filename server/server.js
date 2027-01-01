'use strict';

/* =====================================================================
 * ASH 信令服务（Node.js 版）
 * 由 Cloudflare Worker「ash-signal-online」完整移植，协议行为保持一致。
 *
 * 设计（针对 1 核 / 1GB 内存的单机部署）：
 *   - 房间状态   ：进程内存 Map（对应 Durable Object 运行时内存）
 *   - 持久化     ：每房间一个 JSON 文件，原子写入 + 防抖（对应 DO Storage）
 *   - 定时清理   ：全局定时扫描（对应 DO Alarm）
 *   - WebSocket  ：ws 库（对应 Cloudflare WebSocket Hibernation）
 *   - HTTP API   ：node:http 原生实现，无框架依赖，内存占用最小
 *
 * 安全底线（与文档第 7 节一致，迁移后必须保留）：
 *   HTTPS/WSS、Origin 校验、CORS 白名单、请求签名验证、时间戳过期检查、
 *   nonce/序号防重放、WebSocket 成员身份验证、成员移除即断连、阅后即焚、
 *   消息/附件/人数/频率/连接数限制、日志脱敏。
 * 服务端只处理密文，不接触任何明文。
 * ===================================================================== */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { WebSocketServer } = require('ws');

/* ---------------------------------------------------------------------
 * 配置（可通过 config.env 环境变量覆盖）
 * ------------------------------------------------------------------- */
const PORT = intEnv('PORT', 8787);
const HOST = process.env.HOST || '127.0.0.1';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const ALLOWED_ORIGINS = process.env.ALLOWED_ORIGINS || '';

const MAX_ROOMS = intEnv('MAX_ROOMS', 1000);       // 内存中最大房间数
const MAX_WS_PER_IP = intEnv('MAX_WS_PER_IP', 8);  // 单 IP 并发 WebSocket 上限
const MAX_TOTAL_WS = intEnv('MAX_TOTAL_WS', 400);  // 全局限流：总 WebSocket 连接
const CREATE_PER_MIN = intEnv('CREATE_PER_MIN', 5);  // 单 IP 每分钟创建次数
const JOIN_PER_MIN = intEnv('JOIN_PER_MIN', 10);     // 单 IP 每分钟加入次数
const WS_PER_MIN = intEnv('WS_PER_MIN', 30);         // 单 IP 每分钟 WS 连接次数
const HTTP_BODY_LIMIT = intEnv('HTTP_BODY_LIMIT', 262144); // HTTP 请求体上限 256KB

const PERSIST_DEBOUNCE_MS = 250; // 房间持久化防抖窗口
const SWEEP_MS = 5000;           // 定时清理扫描间隔（Idle → Burn → 焚毁）

/* 协议常量（与原 worker.js 完全一致，勿随意修改） */
const IDLE_MS = 300000;     // 5 分钟无消息 → 开始焚毁倒计时
const BURN_MS = 90000;      // 焚毁倒计时 90 秒
const MAX_FILE = 5242880;   // 附件上限 5 MB
const MAX_WS_BYTES = 8388608; // WebSocket 单帧上限 8 MB
const MAX_CHUNK = 12000;    // 附件分片密文上限
const MAX_TEXT = 24000;     // 文本消息密文上限

/* ---------------------------------------------------------------------
 * 基础工具
 * ------------------------------------------------------------------- */
function intEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number.parseInt(raw, 10);
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

const webcrypto =
  globalThis.crypto && globalThis.crypto.subtle
    ? globalThis.crypto
    : require('node:crypto').webcrypto;

const encoder = new TextEncoder();

function log(level, message, fields) {
  const parts = [
    new Date().toISOString(),
    '[' + level + ']',
    message
  ];
  if (fields) parts.push(JSON.stringify(fields));
  console.log(parts.join(' '));
}

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function randomHex(bytes) {
  const buf = new Uint8Array(bytes);
  webcrypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

/* ---------------- HTTP 响应与 CORS（对应 worker.js 的 json/cors/withCors） */

function corsHeaders(req) {
  const origin = req.headers.origin;
  const allowed = allowedOrigin(req);

  const headers = {
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type',
    'access-control-max-age': '600',
    vary: 'origin'
  };

  if (origin && allowed) {
    headers['access-control-allow-origin'] = origin;
  }

  return headers;
}

function respond(res, status, headers, body) {
  const all = Object.assign({}, headers || {});

  if (status === 204) {
    res.writeHead(204, all);
    res.end();
    return;
  }

  const payload =
    typeof body === 'string' ? body : JSON.stringify(body);

  all['content-type'] = 'application/json; charset=utf-8';
  all['cache-control'] = 'no-store';
  all['x-content-type-options'] = 'nosniff';
  all['content-length'] = Buffer.byteLength(payload);

  res.writeHead(status, all);
  res.end(payload);
}

/* ---------------- Origin 校验（对应 worker.js 的 allowedOrigin） */

function allowedOrigin(req) {
  const origin = req.headers.origin;

  if (!origin) {
    return true;
  }

  let list = (ALLOWED_ORIGINS || '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);

  if (!list.length) {
    list = [
      'http://localhost:8787',
      'http://127.0.0.1:8787'
    ];

    try {
      const host = new URL(origin).hostname;
      const own = String(req.headers.host || '').split(':')[0];

      if (
        host.endsWith('.pages.dev') ||
        host.endsWith('.workers.dev') ||
        host === own
      ) {
        list.push(origin);
      }
    } catch {
      return false;
    }
  }

  return list.includes(origin);
}

/* ---------------- 请求体读取（含大小上限） */

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;

      size += chunk.length;

      if (size > HTTP_BODY_LIMIT) {
        settled = true;
        reject(new HttpError(413, '请求体过大'));
        return;
      }

      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;

      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new HttpError(400, 'JSON 无效'));
      }
    });

    req.on('error', () => {
      if (settled) return;
      settled = true;
      reject(new HttpError(400, '请求读取失败'));
    });
  });
}

function clientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];

  if (typeof forwarded === 'string' && forwarded.length) {
    return forwarded.split(',')[0].trim();
  }

  return String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}

/* 日志脱敏：32 位 sessionId 只保留前 8 位 */
function redactPath(pathname) {
  return pathname.replace(/([a-f0-9]{8})[a-f0-9]{24}(?=\/|$)/g, '$1…');
}

/* ---------------------------------------------------------------------
 * 加密原语（与原 worker.js 完全一致）
 * ------------------------------------------------------------------- */
function canonical(value) {
  if (Array.isArray(value)) {
    return value.map(canonical);
  }

  if (value && typeof value === 'object') {
    const result = {};

    for (const key of Object.keys(value).sort()) {
      result[key] = canonical(value[key]);
    }

    return result;
  }

  return value;
}

function canonicalBytes(value) {
  return encoder.encode(JSON.stringify(canonical(value)));
}

function decode64url(text) {
  if (
    typeof text !== 'string' ||
    !/^[A-Za-z0-9_-]+$/.test(text) ||
    text.length > 4096
  ) {
    throw new Error('无效公钥或签名');
  }

  const padded =
    text.replace(/-/g, '+').replace(/_/g, '/') +
    '='.repeat((4 - (text.length % 4)) % 4);

  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

function concat(a, b) {
  const output = new Uint8Array(a.length + b.length);

  output.set(a);
  output.set(b, a.length);

  return output;
}

async function digest(bytes) {
  return new Uint8Array(
    await webcrypto.subtle.digest('SHA-256', bytes)
  );
}

function hex(bytes) {
  return Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, '0')
  ).join('');
}

async function verifyEd(payload, signature, publicKey) {
  const key = await webcrypto.subtle.importKey(
    'raw',
    decode64url(publicKey),
    { name: 'Ed25519' },
    false,
    ['verify']
  );

  return webcrypto.subtle.verify(
    { name: 'Ed25519' },
    key,
    decode64url(signature),
    canonicalBytes(payload)
  );
}

async function validateIdentity(input) {
  const identity =
    input && typeof input === 'object' ? input : null;

  if (
    !identity ||
    typeof identity.id !== 'string' ||
    !/^[a-f0-9]{24}$/.test(identity.id)
  ) {
    throw new Error('匿名身份无效');
  }

  if (
    typeof identity.anonId !== 'string' ||
    identity.anonId.length < 3 ||
    identity.anonId.length > 32
  ) {
    throw new Error('匿名 ID 无效');
  }

  const xpub = decode64url(identity.xpub);
  const epub = decode64url(identity.epub);

  if (xpub.length !== 32 || epub.length !== 32) {
    throw new Error('公钥长度无效');
  }

  const expected = hex(
    (
      await digest(
        concat(
          encoder.encode(identity.anonId + ':'),
          concat(xpub, epub)
        )
      )
    ).slice(0, 12)
  );

  if (expected !== identity.id) {
    throw new Error('匿名 ID 与公钥不匹配');
  }

  const proofPayload = {
    id: identity.id,
    anonId: identity.anonId,
    xpub: identity.xpub,
    epub: identity.epub
  };

  if (
    !(await verifyEd(
      proofPayload,
      identity.proof,
      identity.epub
    ))
  ) {
    throw new Error('身份持有证明无效');
  }

  return proofPayload;
}

function publicMember(member) {
  return {
    id: member.id,
    anonId: member.anonId,
    xpub: member.xpub,
    epub: member.epub,
    role: member.role,
    joinedAt: member.joinedAt,
    lastSeenAt: member.lastSeenAt,
    online: member.online === true
  };
}

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('JSON 无效');
  }
}

/* ---------------------------------------------------------------------
 * 房间持久化存储（对应 Durable Object Storage）
 * 每房间一个 JSON 文件；写入防抖 + 原子替换（tmp + rename）。
 * ------------------------------------------------------------------- */
class Store {
  constructor(dataDir) {
    this.dir = dataDir;
    this.pending = new Map(); // sessionId -> 待写入数据
    this.timers = new Map();  // sessionId -> setTimeout
  }

  file(sessionId) {
    return path.join(this.dir, sessionId + '.json');
  }

  async get(sessionId) {
    try {
      return JSON.parse(
        await fs.promises.readFile(this.file(sessionId), 'utf8')
      );
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
  }

  put(sessionId, data) {
    this.pending.set(sessionId, data);

    if (this.timers.has(sessionId)) {
      return;
    }

    const timer = setTimeout(() => {
      this.flush(sessionId).catch((error) => {
        log('error', 'persist', {
          sessionId: sessionId.slice(0, 8),
          error: error.message
        });
      });
    }, PERSIST_DEBOUNCE_MS);

    if (timer.unref) timer.unref();
    this.timers.set(sessionId, timer);
  }

  async flush(sessionId) {
    const timer = this.timers.get(sessionId);

    if (timer) {
      clearTimeout(timer);
      this.timers.delete(sessionId);
    }

    const data = this.pending.get(sessionId);
    this.pending.delete(sessionId);

    if (data === undefined) return;

    const file = this.file(sessionId);
    const tmp = file + '.tmp';

    await fs.promises.writeFile(tmp, JSON.stringify(data));
    await fs.promises.rename(tmp, file);
  }

  async deleteAll(sessionId) {
    const timer = this.timers.get(sessionId);

    if (timer) {
      clearTimeout(timer);
      this.timers.delete(sessionId);
    }

    this.pending.delete(sessionId);

    try {
      await fs.promises.unlink(this.file(sessionId));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }

  async flushAll() {
    const ids = new Set([
      ...this.pending.keys(),
      ...this.timers.keys()
    ]);

    await Promise.all(
      [...ids].map((id) => this.flush(id))
    );
  }
}

/* ---------------------------------------------------------------------
 * ChatRoom（对应 worker.js 的 ChatRoom Durable Object）
 * 协议逻辑与原实现保持一致，仅替换 Cloudflare 专有 API。
 * ------------------------------------------------------------------- */
class ChatRoom {
  constructor(sessionId, store) {
    this.sessionId = sessionId;
    this.store = store;

    this.room = null;
    this.loadPromise = null;
    this.destroyed = false;

    // 仅存在于运行时内存，不写入持久化文件。
    this.sockets = new Map();     // memberId -> Set<ws>
    this.allSockets = new Set();  // 本房间全部 WebSocket 句柄

    // 仅用于限制文件累计大小，不保存文件内容，也不建立消息队列。
    this.transferBytes = new Map();
  }

  serialize() {
    if (!this.room) {
      return null;
    }

    const members = {};

    for (const [id, member] of this.room.members) {
      members[id] = {
        ...member,
        online: this.online(id)
      };
    }

    return {
      sessionId: this.room.sessionId,
      createdAt: this.room.createdAt,
      maxMembers: this.room.maxMembers,
      members,
      lastMessageAt: this.room.lastMessageAt,
      burnExpiresAt: this.room.burnExpiresAt,
      sequenceMap: Object.fromEntries(this.room.sequenceMap),

      // 实时 WebSocket 句柄不序列化。
      connections: {}
    };
  }

  async load() {
    if (this.room || this.destroyed) {
      return this.room;
    }

    if (!this.loadPromise) {
      this.loadPromise = (async () => {
        const saved = await this.store.get(this.sessionId);

        if (saved) {
          this.room = {
            sessionId: saved.sessionId,
            createdAt: saved.createdAt,
            maxMembers: saved.maxMembers,
            members: new Map(
              Object.entries(saved.members || {})
            ),
            lastMessageAt: saved.lastMessageAt,
            burnExpiresAt: saved.burnExpiresAt || null,
            sequenceMap: new Map(
              Object.entries(saved.sequenceMap || {})
            )
          };
        }
      })().catch((error) => {
        this.loadPromise = null;
        throw error;
      });
    }

    return this.loadPromise;
  }

  async persist() {
    if (this.room && !this.destroyed) {
      this.store.put(this.sessionId, this.serialize());
    }
  }

  online(memberId) {
    return (this.sockets.get(memberId)?.size || 0) > 0;
  }

  addSocket(memberId, ws) {
    if (!this.sockets.has(memberId)) {
      this.sockets.set(memberId, new Set());
    }

    this.sockets.get(memberId).add(ws);

    const member = this.room?.members.get(memberId);

    if (member) {
      member.online = true;
      member.lastSeenAt = Date.now();
    }
  }

  removeSocket(memberId, ws) {
    const sockets = this.sockets.get(memberId);

    sockets?.delete(ws);

    if (sockets && sockets.size === 0) {
      this.sockets.delete(memberId);
    }

    const member = this.room?.members.get(memberId);

    if (member && !this.online(memberId)) {
      member.online = false;
      member.lastSeenAt = Date.now();
    }
  }

  creatorId() {
    for (const member of this.room.members.values()) {
      if (member.role === 'creator') {
        return member.id;
      }
    }

    return null;
  }

  roster() {
    return [...this.room.members.values()].map(publicMember);
  }

  snapshot() {
    if (!this.room) {
      return null;
    }

    return {
      sessionId: this.room.sessionId,
      createdAt: this.room.createdAt,
      maxMembers: this.room.maxMembers,
      memberCount: this.room.members.size,
      lastMessageAt: this.room.lastMessageAt,
      burnExpiresAt: this.room.burnExpiresAt,
      members: this.roster()
    };
  }

  sendTo(memberId, packet) {
    const sockets = this.sockets.get(memberId);

    if (!sockets) {
      return;
    }

    const data =
      typeof packet === 'string'
        ? packet
        : JSON.stringify(packet);

    for (const ws of [...sockets]) {
      if (ws.readyState !== 1) {
        this.removeSocket(memberId, ws);
        continue;
      }

      try {
        ws.send(data);
      } catch {
        try {
          ws.close(1011, 'send failed');
        } catch {}

        this.removeSocket(memberId, ws);
      }
    }
  }

  broadcast(packet, exceptMemberId = null) {
    if (!this.room) {
      return;
    }

    const data =
      typeof packet === 'string'
        ? packet
        : JSON.stringify(packet);

    for (const member of this.room.members.values()) {
      if (member.id !== exceptMemberId) {
        this.sendTo(member.id, data);
      }
    }
  }

  broadcastRoster() {
    this.broadcast({
      type: 'member-roster',
      sessionId: this.room.sessionId,
      members: this.roster(),
      serverAt: Date.now()
    });
  }

  async create(input) {
    await this.load();

    if (this.room) {
      throw new HttpError(409, '会话已存在');
    }

    if (
      !input ||
      !Number.isInteger(input.maxMembers) ||
      input.maxMembers < 2 ||
      input.maxMembers > 32
    ) {
      throw new HttpError(
        400,
        '人数上限须为 2–32'
      );
    }

    const creator = await validateIdentity(input.creator);
    const now = Date.now();

    // 防止并发创建。
    if (this.room) {
      throw new HttpError(409, '会话已存在');
    }

    const token = randomHex(32);

    this.room = {
      sessionId: this.sessionId,
      createdAt: now,
      maxMembers: input.maxMembers,

      members: new Map([
        [
          creator.id,
          {
            ...creator,
            role: 'creator',
            joinedAt: now,
            lastSeenAt: now,
            online: false,
            tokenHash: hex(
              await digest(encoder.encode(token))
            )
          }
        ]
      ]),

      lastMessageAt: now,
      burnExpiresAt: null,

      sequenceMap: new Map([
        [
          creator.id,
          {
            seq: 0,
            ts: now
          }
        ]
      ])
    };

    await this.persist();

    return {
      sessionId: this.room.sessionId,
      createdAt: now,
      maxMembers: this.room.maxMembers,
      memberId: creator.id,
      token
    };
  }

  async join(input) {
    await this.load();

    if (!this.room) {
      throw new HttpError(
        404,
        '会话不存在或已焚毁'
      );
    }

    const identity = await validateIdentity(input);

    if (this.room.members.has(identity.id)) {
      throw new HttpError(
        409,
        '该成员已在会话中；请使用原 token 重连'
      );
    }

    const token = randomHex(32);

    /*
     * 先完成异步 tokenHash 计算，再进行最终容量检查。
     * 避免两个并发 join 同时通过人数检查，然后才等待异步写入。
     */
    const tokenHash = hex(
      await digest(encoder.encode(token))
    );

    if (!this.room || this.destroyed) {
      throw new HttpError(
        404,
        '会话已焚毁'
      );
    }

    if (this.room.members.has(identity.id)) {
      throw new HttpError(
        409,
        '该成员已在会话中'
      );
    }

    if (
      this.room.members.size >=
      this.room.maxMembers
    ) {
      throw new HttpError(
        409,
        '会话人数已达上限'
      );
    }

    const now = Date.now();

    this.room.members.set(identity.id, {
      ...identity,
      role: 'member',
      joinedAt: now,
      lastSeenAt: now,
      online: false,
      tokenHash
    });

    this.room.sequenceMap.set(identity.id, {
      seq: 0,
      ts: now
    });

    await this.persist();

    this.broadcast(
      {
        type: 'member-joined',
        sessionId: this.room.sessionId,
        member: publicMember(
          this.room.members.get(identity.id)
        ),
        members: this.roster(),
        serverAt: now
      },
      identity.id
    );

    return {
      sessionId: this.room.sessionId,
      createdAt: this.room.createdAt,
      maxMembers: this.room.maxMembers,
      memberId: identity.id,
      token,
      members: this.roster()
    };
  }

  async authenticate(ws, packet) {
    const member = this.room.members.get(
      packet.memberId
    );

    const tokenHash =
      typeof packet.token === 'string' &&
      packet.token.length <= 128
        ? hex(
            await digest(
              encoder.encode(packet.token)
            )
          )
        : '';

    if (
      !member ||
      !tokenHash ||
      tokenHash !== member.tokenHash
    ) {
      throw new Error('成员认证失败');
    }

    ws._ash = {
      sessionId: this.room.sessionId,
      memberId: member.id
    };

    this.addSocket(member.id, ws);

    member.lastSeenAt = Date.now();

    await this.persist();

    ws.send(
      JSON.stringify({
        type: 'authenticated',
        sessionId: this.room.sessionId,
        createdAt: this.room.createdAt,
        maxMembers: this.room.maxMembers,
        members: this.roster(),
        sequenceMap: Object.fromEntries(
          this.room.sequenceMap
        ),
        lastMessageAt: this.room.lastMessageAt,
        burnExpiresAt: this.room.burnExpiresAt,
        serverAt: Date.now()
      })
    );

    this.broadcast(
      {
        type: 'member-online',
        sessionId: this.room.sessionId,
        memberId: member.id,
        serverAt: Date.now()
      },
      member.id
    );

    this.broadcastRoster();
  }

  validateEnvelope(memberId, packet) {
    if (
      !Number.isSafeInteger(packet.seq) ||
      packet.seq < 1 ||
      !Number.isSafeInteger(packet.ts)
    ) {
      throw new Error('序号或时间戳无效');
    }

    if (
      !Number.isSafeInteger(packet.senderEpoch) ||
      !Number.isSafeInteger(packet.epoch) ||
      packet.epoch < 0 ||
      packet.senderEpoch !== packet.epoch
    ) {
      throw new Error('密钥轮次无效');
    }

    const now = Date.now();

    if (packet.ts > now + 30000) {
      throw new Error('拒绝未来时间戳');
    }

    if (packet.ts < now - 600000) {
      throw new Error('拒绝过期时间戳');
    }

    const previous =
      this.room.sequenceMap.get(memberId);

    if (
      !previous ||
      packet.seq !== previous.seq + 1 ||
      packet.ts <= previous.ts
    ) {
      throw new Error(
        '拒绝重放、序号倒退或旧时间戳'
      );
    }
  }

  async content(memberId, packet, raw) {
    this.validateEnvelope(memberId, packet);

    if (packet.type === 'message') {
      if (
        packet.kind !== 'text' ||
        typeof packet.nonce !== 'string' ||
        packet.nonce.length > 32 ||
        typeof packet.ciphertext !== 'string' ||
        packet.ciphertext.length > MAX_TEXT
      ) {
        throw new Error('消息大小或字段无效');
      }
    } else if (packet.type === 'file-chunk') {
      if (
        typeof packet.transferId !== 'string' ||
        packet.transferId.length > 80 ||
        typeof packet.nonce !== 'string' ||
        packet.nonce.length > 32
      ) {
        throw new Error('文件分片字段无效');
      }

      if (
        !Number.isInteger(packet.index) ||
        !Number.isInteger(packet.total) ||
        packet.total < 1 ||
        packet.total > 640 ||
        packet.index < 0 ||
        packet.index >= packet.total
      ) {
        throw new Error('文件分片序号无效');
      }

      if (
        typeof packet.ciphertext !== 'string' ||
        packet.ciphertext.length > MAX_CHUNK
      ) {
        throw new Error('文件分片过大');
      }

      const key =
        memberId + ':' + packet.transferId;

      const used =
        this.transferBytes.get(key) || 0;

      if (
        used >
        MAX_FILE + packet.total * 16
      ) {
        throw new Error('文件超过 5 MB');
      }

      this.transferBytes.set(
        key,
        used + packet.ciphertext.length
      );

      if (this.transferBytes.size > 256) {
        const oldest =
          this.transferBytes.keys().next().value;

        this.transferBytes.delete(oldest);
      }
    } else if (packet.type === 'file-meta') {
      if (
        typeof packet.transferId !== 'string' ||
        packet.transferId.length > 80 ||
        !Number.isInteger(packet.size) ||
        packet.size < 0 ||
        packet.size > MAX_FILE
      ) {
        throw new Error(
          '文件超过 5 MB 或元数据无效'
        );
      }

      if (
        typeof packet.name !== 'string' ||
        packet.name.length > 255 ||
        typeof packet.mime !== 'string' ||
        packet.mime.length > 150
      ) {
        throw new Error('文件名或类型无效');
      }

      if (
        typeof packet.wrappedFileKey !== 'string' ||
        packet.wrappedFileKey.length > 256 ||
        typeof packet.fileKeyIv !== 'string' ||
        packet.fileKeyIv.length > 32 ||
        typeof packet.hash !== 'string' ||
        packet.hash.length > 64
      ) {
        throw new Error(
          '加密文件元数据无效'
        );
      }

      this.transferBytes.delete(
        memberId + ':' + packet.transferId
      );
    }

    this.room.sequenceMap.set(memberId, {
      seq: packet.seq,
      ts: packet.ts
    });

    const now = Date.now();

    if (this.room.burnExpiresAt) {
      this.room.burnExpiresAt = null;

      this.broadcast({
        type: 'burn-cancelled',
        sessionId: this.room.sessionId,
        lastMessageAt: now,
        serverAt: now
      });
    }

    this.room.lastMessageAt = now;

    const member =
      this.room.members.get(memberId);

    if (member) {
      member.lastSeenAt = now;
    }

    await this.persist();

    /*
     * 原样转发签名后的 JSON 字符串。
     * 不解密、不修改 ciphertext，也不建立应用层消息队列。
     */
    this.broadcast(raw, memberId);
  }

  async control(memberId, packet) {
    const now = Date.now();

    switch (packet.type) {
      case 'key-package': {
        if (
          memberId !== this.creatorId()
        ) {
          throw new Error(
            '只有创建者可以分发群密钥包'
          );
        }

        if (
          typeof packet.to !== 'string' ||
          !this.room.members.has(packet.to) ||
          !Number.isSafeInteger(packet.epoch) ||
          !packet.keyPackage ||
          packet.keyPackage.to !== packet.to ||
          packet.keyPackage.epoch !== packet.epoch
        ) {
          throw new Error(
            '群密钥包目标或版本无效'
          );
        }

        this.sendTo(packet.to, packet);
        return;
      }

      case 'key-update': {
        if (
          memberId !== this.creatorId()
        ) {
          throw new Error(
            '只有创建者可以轮换群密钥'
          );
        }

        if (
          typeof packet.to !== 'string' ||
          !this.room.members.has(packet.to) ||
          !Number.isSafeInteger(packet.epoch) ||
          !packet.keyPackage ||
          packet.keyPackage.to !== packet.to ||
          packet.keyPackage.epoch !== packet.epoch
        ) {
          throw new Error(
            '群密钥轮换目标无效'
          );
        }

        this.sendTo(packet.to, packet);
        return;
      }

      case 'member-remove': {
        if (
          memberId !== this.creatorId()
        ) {
          throw new Error(
            '只有创建者可以移除成员'
          );
        }

        if (
          typeof packet.memberId !== 'string' ||
          packet.memberId === memberId ||
          !this.room.members.has(packet.memberId)
        ) {
          throw new Error('移除目标无效');
        }

        const removed =
          this.room.members.get(packet.memberId);

        this.room.members.delete(packet.memberId);
        this.room.sequenceMap.delete(packet.memberId);

        removed.online = false;
        removed.lastSeenAt = now;

        const sockets =
          this.sockets.get(packet.memberId);

        if (sockets) {
          for (const ws of [...sockets]) {
            try {
              ws.close(1000, 'removed');
            } catch {}

            this.removeSocket(packet.memberId, ws);
          }
        }

        this.sockets.delete(packet.memberId);

        for (const key of [
          ...this.transferBytes.keys()
        ]) {
          if (
            key.startsWith(
              packet.memberId + ':'
            )
          ) {
            this.transferBytes.delete(key);
          }
        }

        await this.persist();

        this.broadcast({
          type: 'member-removed',
          sessionId: this.room.sessionId,
          memberId: packet.memberId,
          serverAt: now
        });

        this.broadcastRoster();
        return;
      }

      case 'max-update': {
        if (
          memberId !== this.creatorId()
        ) {
          throw new Error(
            '只有创建者可以调整人数上限'
          );
        }

        if (
          !Number.isInteger(packet.maxMembers) ||
          packet.maxMembers <
            this.room.members.size ||
          packet.maxMembers > 32 ||
          packet.maxMembers < 2
        ) {
          throw new Error('人数上限无效');
        }

        this.room.maxMembers =
          packet.maxMembers;

        await this.persist();

        this.broadcast(packet, memberId);
        return;
      }

      case 'leave': {
        await this.removeMember(
          memberId,
          'leave'
        );

        return;
      }

      case 'room-close': {
        if (
          memberId !== this.creatorId()
        ) {
          throw new Error(
            '只有创建者可以关闭会话'
          );
        }

        await this.burn('creator-closed');
        return;
      }

      default:
        throw new Error('未知控制消息');
    }
  }

  async removeMember(memberId, reason) {
    if (
      !this.room?.members.has(memberId)
    ) {
      return;
    }

    this.room.members.delete(memberId);
    this.room.sequenceMap.delete(memberId);

    const sockets =
      this.sockets.get(memberId);

    if (sockets) {
      for (const ws of [...sockets]) {
        try {
          ws.close(1000, reason);
        } catch {}

        this.removeSocket(memberId, ws);
      }
    }

    this.sockets.delete(memberId);

    for (const key of [
      ...this.transferBytes.keys()
    ]) {
      if (
        key.startsWith(memberId + ':')
      ) {
        this.transferBytes.delete(key);
      }
    }

    await this.persist();

    this.broadcast({
      type: 'member-left',
      sessionId: this.room.sessionId,
      memberId,
      reason,
      serverAt: Date.now()
    });

    this.broadcastRoster();
  }

  async startBurn() {
    if (
      !this.room ||
      this.room.burnExpiresAt
    ) {
      return;
    }

    const now = Date.now();

    this.room.burnExpiresAt =
      now + BURN_MS;

    await this.persist();

    this.broadcast({
      type: 'burn-started',
      sessionId: this.room.sessionId,
      burnExpiresAt:
        this.room.burnExpiresAt,
      serverAt: now
    });
  }

  async burn(reason) {
    if (
      !this.room ||
      this.destroyed
    ) {
      return;
    }

    this.broadcast({
      type: 'session-burned',
      sessionId: this.room.sessionId,
      reason,
      serverAt: Date.now()
    });

    this.destroyed = true;

    for (const ws of this.allSockets) {
      try {
        ws.close(1000, 'session burned');
      } catch {}
    }

    this.sockets.clear();
    this.allSockets.clear();
    this.transferBytes.clear();

    this.room.members.clear();
    this.room.sequenceMap.clear();

    this.room = null;
    this.loadPromise = null;

    await this.store.deleteAll(this.sessionId);

    log('info', 'room burned', {
      sessionId: this.sessionId.slice(0, 8),
      reason
    });
  }

  async message(ws, raw) {
    await this.load();

    if (
      !this.room ||
      this.destroyed
    ) {
      try {
        ws.close(1000, 'session ended');
      } catch {}

      return;
    }

    const attachment = ws._ash;

    if (!attachment?.memberId) {
      let packet;

      try {
        packet = parseJson(raw);
      } catch {
        try {
          ws.close(1008, 'invalid auth');
        } catch {}

        return;
      }

      if (
        !packet ||
        packet.type !== 'auth' ||
        typeof packet.token !== 'string' ||
        typeof packet.memberId !== 'string' ||
        raw.length > 4096
      ) {
        try {
          ws.close(
            1008,
            'authentication required'
          );
        } catch {}

        return;
      }

      try {
        await this.authenticate(
          ws,
          packet
        );
      } catch {
        try {
          ws.close(
            1008,
            'authentication failed'
          );
        } catch {}
      }

      return;
    }

    const memberId =
      attachment.memberId;

    const member =
      this.room.members.get(memberId);

    if (!member) {
      try {
        ws.close(
          1008,
          'member removed'
        );
      } catch {}

      return;
    }

    let packet;

    try {
      packet = parseJson(raw);
    } catch {
      try {
        ws.close(
          1008,
          'invalid envelope'
        );
      } catch {}

      return;
    }

    try {
      if (
        !packet ||
        packet.v !== 1 ||
        packet.sessionId !==
          this.room.sessionId ||
        packet.senderId !== memberId
      ) {
        throw new Error(
          '信封会话或发送者不符'
        );
      }

      const { sig, ...signed } = packet;

      if (
        !(await verifyEd(
          signed,
          sig,
          member.epub
        ))
      ) {
        throw new Error(
          '信封签名无效'
        );
      }

      if (
        [
          'message',
          'file-chunk',
          'file-meta'
        ].includes(packet.type)
      ) {
        await this.content(
          memberId,
          packet,
          raw
        );
      } else {
        await this.control(
          memberId,
          packet
        );
      }
    } catch (error) {
      if (
        [
          'message',
          'file-chunk',
          'file-meta'
        ].includes(packet?.type)
      ) {
        try {
          ws.close(
            1008,
            error.message.slice(0, 80)
          );
        } catch {}
      } else {
        try {
          ws.send(
            JSON.stringify({
              type: 'error',
              code: 'REJECTED',
              message: error.message,
              serverAt: Date.now()
            })
          );
        } catch {}
      }
    }
  }

  async webSocketMessage(ws, data, isBinary) {
    if (isBinary || typeof data !== 'string') {
      try {
        ws.close(1008, 'text required');
      } catch {}

      return;
    }

    if (
      Buffer.byteLength(data, 'utf8') >
      MAX_WS_BYTES
    ) {
      try {
        ws.close(1009, 'message too large');
      } catch {}

      return;
    }

    await this.message(ws, data);
  }

  async webSocketClose(ws) {
    const attachment = ws._ash;

    if (attachment?.memberId) {
      this.removeSocket(
        attachment.memberId,
        ws
      );

      if (
        this.room &&
        !this.destroyed
      ) {
        await this.persist();
        this.broadcastRoster();
      }
    }

    this.allSockets.delete(ws);
  }

  async webSocketError(ws) {
    await this.webSocketClose(ws);
  }

  closeAll(reason) {
    for (const ws of this.allSockets) {
      try {
        ws.close(1001, reason);
      } catch {}
    }
  }
}

/* ---------------------------------------------------------------------
 * 房间注册表 + 频率限制
 * ------------------------------------------------------------------- */
const rooms = new Map();
const store = new Store(DATA_DIR);

function getRoom(sessionId) {
  let room = rooms.get(sessionId);

  if (!room) {
    room = new ChatRoom(sessionId, store);
    rooms.set(sessionId, room);
  }

  return room;
}

class RateLimiter {
  constructor(limitPerMinute) {
    this.limit = limitPerMinute;
    this.map = new Map(); // key -> { started, count }
  }

  allow(key) {
    const now = Date.now();
    const entry = this.map.get(key);

    if (!entry || now - entry.started >= 60000) {
      this.map.set(key, { started: now, count: 1 });
      return true;
    }

    if (entry.count >= this.limit) {
      return false;
    }

    entry.count += 1;
    return true;
  }

  cleanup() {
    const now = Date.now();

    for (const [key, entry] of this.map) {
      if (now - entry.started >= 120000) {
        this.map.delete(key);
      }
    }
  }
}

const createLimiter = new RateLimiter(CREATE_PER_MIN);
const joinLimiter = new RateLimiter(JOIN_PER_MIN);
const wsLimiter = new RateLimiter(WS_PER_MIN);

const wsPerIp = new Map(); // ip -> 当前连接数
let totalWs = 0;

function bumpWs(ip) {
  wsPerIp.set(ip, (wsPerIp.get(ip) || 0) + 1);
  totalWs += 1;
}

function dropWs(ip) {
  const next = (wsPerIp.get(ip) || 0) - 1;

  if (next <= 0) {
    wsPerIp.delete(ip);
  } else {
    wsPerIp.set(ip, next);
  }

  totalWs -= 1;
}

/* ---------------------------------------------------------------------
 * HTTP 路由（对应 worker.js 默认导出的 fetch + ChatRoom.fetch）
 * ------------------------------------------------------------------- */
async function handleRequest(req, res) {
  const started = Date.now();
  const url = new URL(req.url, 'http://localhost');
  const ip = clientIp(req);
  let status = 500;

  try {
    if (!allowedOrigin(req)) {
      status = 403;
      respond(res, status, corsHeaders(req), {
        error: '来源未被允许'
      });
      return;
    }

    if (req.method === 'OPTIONS') {
      status = 204;
      respond(res, status, corsHeaders(req), null);
      return;
    }

    if (url.pathname === '/health') {
      status = 200;
      respond(res, status, corsHeaders(req), {
        ok: true,
        service: 'ash-signal'
      });
      return;
    }

    if (
      url.pathname === '/api/sessions/create' &&
      req.method === 'POST'
    ) {
      if (!createLimiter.allow(ip)) {
        status = 429;
        respond(res, status, corsHeaders(req), {
          error: '操作过于频繁，请稍后再试'
        });
        return;
      }

      if (rooms.size >= MAX_ROOMS) {
        status = 503;
        respond(res, status, corsHeaders(req), {
          error: '服务器繁忙，请稍后再试'
        });
        return;
      }

      const body = await readJson(req);
      const sessionId = randomHex(32);
      const room = getRoom(sessionId);

      status = 200;
      respond(res, status, corsHeaders(req), await room.create(body));
      return;
    }

    const joinMatch = url.pathname.match(
      /^\/api\/sessions\/([a-f0-9]{32})\/join$/
    );

    if (
      joinMatch &&
      req.method === 'POST'
    ) {
      if (!joinLimiter.allow(ip)) {
        status = 429;
        respond(res, status, corsHeaders(req), {
          error: '操作过于频繁，请稍后再试'
        });
        return;
      }

      const room = getRoom(joinMatch[1]);
      const body = await readJson(req);

      status = 200;
      respond(res, status, corsHeaders(req), await room.join(body));
      return;
    }

    const snapshotMatch = url.pathname.match(
      /^\/api\/sessions\/([a-f0-9]{32})$/
    );

    if (
      snapshotMatch &&
      req.method === 'GET'
    ) {
      const room = getRoom(snapshotMatch[1]);

      await room.load();

      const snapshot = room.snapshot();

      if (snapshot) {
        status = 200;
        respond(res, status, corsHeaders(req), snapshot);
      } else {
        status = 404;
        respond(res, status, corsHeaders(req), {
          error: '会话不存在或已焚毁'
        });
      }

      return;
    }

    status = 404;
    respond(res, status, corsHeaders(req), {
      error: '接口不存在'
    });
  } catch (error) {
    status =
      error instanceof HttpError ? error.status : 400;

    respond(res, status, corsHeaders(req), {
      error: error.message || '房间操作失败'
    });
  } finally {
    log('info', redactPath(url.pathname), {
      method: req.method,
      status,
      ip,
      ms: Date.now() - started
    });
  }
}

/* ---------------------------------------------------------------------
 * WebSocket 升级（对应 worker.js 的 /api/sessions/{id}/ws 路由）
 * ------------------------------------------------------------------- */
const wss = new WebSocketServer({
  noServer: true,
  maxPayload: MAX_WS_BYTES,
  perMessageDeflate: false
});

function rejectUpgrade(socket, status, headers, message) {
  const body = JSON.stringify({ error: message });
  const all = Object.assign({}, headers || {});

  all['content-type'] = 'application/json; charset=utf-8';
  all['cache-control'] = 'no-store';
  all['x-content-type-options'] = 'nosniff';
  all['content-length'] = Buffer.byteLength(body);

  const lines = [
    'HTTP/1.1 ' + status + ' ' + (http.STATUS_CODES[status] || ''),
    ...Object.entries(all).map(
      ([key, value]) => key + ': ' + value
    ),
    '',
    body
  ];

  socket.write(lines.join('\r\n') + '\r\n');
  socket.destroy();
}

async function handleUpgrade(req, socket, head) {
  const url = new URL(req.url, 'http://localhost');
  const ip = clientIp(req);
  const wsMatch = url.pathname.match(
    /^\/api\/sessions\/([a-f0-9]{32})\/ws$/
  );

  try {
    if (!wsMatch) {
      rejectUpgrade(socket, 404, {}, '接口不存在');
      return;
    }

    if (!allowedOrigin(req)) {
      rejectUpgrade(socket, 403, corsHeaders(req), '来源未被允许');
      return;
    }

    if (!wsLimiter.allow(ip)) {
      rejectUpgrade(socket, 429, corsHeaders(req), '连接过于频繁，请稍后再试');
      return;
    }

    if ((wsPerIp.get(ip) || 0) >= MAX_WS_PER_IP) {
      rejectUpgrade(socket, 429, corsHeaders(req), '连接数已达上限');
      return;
    }

    if (totalWs >= MAX_TOTAL_WS) {
      rejectUpgrade(socket, 503, corsHeaders(req), '服务器繁忙，请稍后再试');
      return;
    }

    const sessionId = wsMatch[1];
    const room = getRoom(sessionId);

    await room.load();

    if (!room.room || room.destroyed) {
      rejectUpgrade(socket, 404, corsHeaders(req), '会话不存在或已焚毁');
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      ws._ash = {
        sessionId: room.sessionId,
        memberId: null
      };

      room.allSockets.add(ws);
      bumpWs(ip);

      ws.on('message', (data, isBinary) => {
        room.webSocketMessage(ws, data, isBinary).catch((error) => {
          log('error', 'ws-message', {
            sessionId: sessionId.slice(0, 8),
            error: error.message
          });
        });
      });

      ws.on('close', () => {
        dropWs(ip);
        room.webSocketClose(ws).catch(() => {});
      });

      ws.on('error', () => {
        room.webSocketError(ws).catch(() => {});
      });
    });
  } catch (error) {
    rejectUpgrade(socket, 500, corsHeaders(req), '升级连接失败');
    log('error', 'ws-upgrade', {
      sessionId: (wsMatch && wsMatch[1] || '').slice(0, 8),
      error: error.message
    });
  }
}

/* ---------------------------------------------------------------------
 * 定时任务：房间清理（对应 DO Alarm）+ 限流计数清理
 * ------------------------------------------------------------------- */
let sweeping = false;

setInterval(() => {
  if (sweeping) return;
  sweeping = true;

  (async () => {
    const now = Date.now();

    for (const [sessionId, room] of [...rooms]) {
      if (!room.room || room.destroyed) {
        rooms.delete(sessionId);
        continue;
      }

      try {
        if (room.room.burnExpiresAt) {
          if (now >= room.room.burnExpiresAt) {
            await room.burn('idle-timeout');
          }
        } else if (
          now - room.room.lastMessageAt >= IDLE_MS
        ) {
          await room.startBurn();
        }
      } catch (error) {
        log('error', 'sweep', {
          sessionId: sessionId.slice(0, 8),
          error: error.message
        });
      }

      if (room.destroyed) {
        rooms.delete(sessionId);
      }
    }
  })().catch((error) => {
    log('error', 'sweep', { error: error.message });
  }).finally(() => {
    sweeping = false;
  });
}, SWEEP_MS).unref();

setInterval(() => {
  createLimiter.cleanup();
  joinLimiter.cleanup();
  wsLimiter.cleanup();
}, 60000).unref();

/* ---------------------------------------------------------------------
 * 启动与优雅退出
 * ------------------------------------------------------------------- */
function shutdown(signal) {
  log('info', 'shutdown', { signal });

  for (const room of rooms.values()) {
    room.closeAll('server restart');
  }

  const force = setTimeout(() => {
    log('warn', 'shutdown force exit');
    process.exit(1);
  }, 8000);

  if (force.unref) force.unref();

  store
    .flushAll()
    .then(() => {
      log('info', 'shutdown complete');
      process.exit(0);
    })
    .catch((error) => {
      log('error', 'shutdown flush', { error: error.message });
      process.exit(1);
    });
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

process.on('unhandledRejection', (error) => {
  log('error', 'unhandled-rejection', {
    error: error && error.message ? error.message : String(error)
  });
});

process.on('uncaughtException', (error) => {
  log('error', 'uncaught-exception', {
    error: error && error.message ? error.message : String(error)
  });
});

async function start() {
  // 启动前自检：确认 WebCrypto Ed25519 可用（Node.js 20+，推荐 24 LTS）
  try {
    const pair = await webcrypto.subtle.generateKey(
      { name: 'Ed25519' },
      false,
      ['sign', 'verify']
    );

    if (!pair) throw new Error('Ed25519 unavailable');
  } catch (error) {
    console.error(
      '[fatal] 当前 Node.js 版本不支持 WebCrypto Ed25519。' +
      '请安装 Node.js 20 或更高版本（推荐 24 LTS）。'
    );
    process.exit(1);
  }

  fs.mkdirSync(DATA_DIR, { recursive: true });

  const server = http.createServer(handleRequest);
  server.on('upgrade', handleUpgrade);
  server.on('clientError', (err, socket) => {
    if (socket.writable) socket.end();
  });

  server.listen(PORT, HOST, () => {
    log('info', 'ash-signal started', {
      host: HOST,
      port: PORT,
      dataDir: DATA_DIR,
      maxRooms: MAX_ROOMS,
      maxWsPerIp: MAX_WS_PER_IP,
      maxTotalWs: MAX_TOTAL_WS,
      origins: ALLOWED_ORIGINS || '(default: same-origin, localhost, *.pages.dev, *.workers.dev)'
    });

    if (!ALLOWED_ORIGINS) {
      log('warn', 'ALLOWED_ORIGINS 未设置', {
        hint: '将通过同域来源校验；建议在 config.env 中显式配置前端域名'
      });
    }
  });
}

start().catch((error) => {
  log('error', 'startup', { error: error.message });
  process.exit(1);
});
