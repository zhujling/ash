'use strict';

/* ASH Worker: room metadata + opaque ciphertext relay only.
 * No message, file, groupKey, fileKey or ciphertext queue is persisted. */

const IDLE_MS = 300000;
const BURN_MS = 90000;
const MAX_FILE = 5242880;

const MAX_WS_BYTES = 8388608;
const MAX_CHUNK = 12000;
const MAX_TEXT = 24000;

const encoder = new TextEncoder();

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff'
    }
  });
}

function allowedOrigin(request, env) {
  const origin = request.headers.get('origin');

  if (!origin) {
    return true;
  }

  let list = (env.ALLOWED_ORIGINS || '')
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
      const own = new URL(request.url).hostname;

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

function cors(request, env) {
  const origin = request.headers.get('origin');
  const allowed = allowedOrigin(request, env);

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

function withCors(response, request, env) {
  const headers = new Headers(response.headers);

  for (const [key, value] of Object.entries(cors(request, env))) {
    headers.set(key, value);
  }

  return new Response(response.body, {
    status: response.status,
    headers
  });
}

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
    '='.repeat((4 - text.length % 4) % 4);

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
    await crypto.subtle.digest('SHA-256', bytes)
  );
}

function hex(bytes) {
  return Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, '0')
  ).join('');
}

async function verifyEd(payload, signature, publicKey) {
  const key = await crypto.subtle.importKey(
    'raw',
    decode64url(publicKey),
    { name: 'Ed25519' },
    false,
    ['verify']
  );

  return crypto.subtle.verify(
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
    !await verifyEd(
      proofPayload,
      identity.proof,
      identity.epub
    )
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

export class ChatRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;

    this.room = null;
    this.loadPromise = null;
    this.destroyed = false;

    // 仅存在于运行时内存，不写入 Durable Object storage。
    this.sockets = new Map();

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
        const saved = await this.ctx.storage.get('room');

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

        // Durable Object 从休眠恢复后，重新挂载仍存在的 WebSocket。
        for (const ws of this.ctx.getWebSockets()) {
          const attachment = ws.deserializeAttachment();

          if (
            attachment?.memberId &&
            this.room?.members.has(attachment.memberId)
          ) {
            this.addSocket(attachment.memberId, ws);
          }
        }

        if (this.room) {
          this.ensureAlarm();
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
      await this.ctx.storage.put(
        'room',
        this.serialize()
      );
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

  ensureAlarm() {
    if (!this.room || this.destroyed) {
      return;
    }

    const alarmAt =
      this.room.burnExpiresAt ||
      this.room.lastMessageAt + IDLE_MS;

    this.ctx.storage
      .setAlarm(Math.max(Date.now(), alarmAt))
      .catch(() => {});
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

    const token = hex(
      crypto.getRandomValues(new Uint8Array(32))
    );

    this.room = {
      sessionId: this.ctx.id.name,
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
    this.ensureAlarm();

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

    const token = hex(
      crypto.getRandomValues(new Uint8Array(32))
    );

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

    ws.serializeAttachment({
      sessionId: this.room.sessionId,
      memberId: member.id
    });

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
    this.ensureAlarm();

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

    this.ctx.storage
      .setAlarm(this.room.burnExpiresAt)
      .catch(() => {});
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

    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.close(1000, 'session burned');
      } catch {}
    }

    this.sockets.clear();
    this.transferBytes.clear();

    this.room.members.clear();
    this.room.sequenceMap.clear();

    this.room = null;
    this.loadPromise = null;

    await this.ctx.storage.deleteAll();
    await this.ctx.storage.deleteAlarm();
  }

  async alarm() {
    await this.load();

    if (!this.room) {
      return;
    }

    const now = Date.now();

    if (this.room.burnExpiresAt) {
      if (
        now >= this.room.burnExpiresAt
      ) {
        await this.burn('idle-timeout');
      } else {
        this.ctx.storage
          .setAlarm(
            this.room.burnExpiresAt
          )
          .catch(() => {});
      }

      return;
    }

    if (
      now - this.room.lastMessageAt >=
      IDLE_MS
    ) {
      await this.startBurn();
    } else {
      this.ctx.storage
        .setAlarm(
          this.room.lastMessageAt + IDLE_MS
        )
        .catch(() => {});
    }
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

    const attachment =
      ws.deserializeAttachment();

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
        !await verifyEd(
          signed,
          sig,
          member.epub
        )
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

  async fetch(request) {
    const url = new URL(request.url);

    try {
      if (
        url.pathname.endsWith('/create') &&
        request.method === 'POST'
      ) {
        return json(
          await this.create(
            await request.json()
          )
        );
      }

      if (
        url.pathname.endsWith('/join') &&
        request.method === 'POST'
      ) {
        return json(
          await this.join(
            await request.json()
          )
        );
      }

      if (
        url.pathname.endsWith('/snapshot') &&
        request.method === 'GET'
      ) {
        await this.load();

        const snapshot =
          this.snapshot();

        return snapshot
          ? json(snapshot)
          : json(
              {
                error:
                  '会话不存在或已焚毁'
              },
              404
            );
      }

      if (
        url.searchParams.get('ws') === '1' &&
        request.headers
          .get('upgrade')
          ?.toLowerCase() === 'websocket'
      ) {
        await this.load();

        if (!this.room) {
          return json(
            {
              error:
                '会话不存在或已焚毁'
            },
            404
          );
        }

        const pair =
          this.ctx.acceptWebSocket(
            request
          );

        pair[1].serializeAttachment({
          sessionId: this.room.sessionId,
          memberId: null
        });

        return new Response(null, {
          status: 101,
          webSocket: pair[0]
        });
      }

      return json(
        {
          error: '接口不存在'
        },
        404
      );
    } catch (error) {
      return json(
        {
          error:
            error.message ||
            '房间操作失败'
        },
        error instanceof HttpError
          ? error.status
          : 400
      );
    }
  }

  async webSocketMessage(ws, raw) {
    if (typeof raw !== 'string') {
      try {
        ws.close(
          1008,
          'text required'
        );
      } catch {}

      return;
    }

    if (
      encoder.encode(raw).length >
      MAX_WS_BYTES
    ) {
      try {
        ws.close(
          1009,
          'message too large'
        );
      } catch {}

      return;
    }

    await this.message(ws, raw);
  }

  async webSocketClose(ws) {
    const attachment =
      ws.deserializeAttachment();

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
  }

  async webSocketError(ws) {
    await this.webSocketClose(ws);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (!allowedOrigin(request, env)) {
      return withCors(
        json(
          {
            error: '来源未被允许'
          },
          403
        ),
        request,
        env
      );
    }

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: cors(request, env)
      });
    }

    if (url.pathname === '/health') {
      return withCors(
        json({
          ok: true,
          service: 'ash-signal'
        }),
        request,
        env
      );
    }

    const wsMatch = url.pathname.match(
      /^\/api\/sessions\/([a-f0-9]{32})\/ws$/
    );

    if (
      wsMatch &&
      request.headers
        .get('upgrade')
        ?.toLowerCase() === 'websocket'
    ) {
      const target = new URL(
        request.url
      );

      target.searchParams.set(
        'ws',
        '1'
      );

      return env.ASH_ROOMS.get(
        env.ASH_ROOMS.idFromName(
          wsMatch[1]
        )
      ).fetch(
        new Request(target, request)
      );
    }

    if (
      url.pathname ===
        '/api/sessions/create' &&
      request.method === 'POST'
    ) {
      const id =
        env.ASH_ROOMS.idFromName(
          crypto.randomUUID().replace(
            /-/g,
            ''
          )
        );

      return withCors(
        await env.ASH_ROOMS.get(
          id
        ).fetch(request),
        request,
        env
      );
    }

    const joinMatch = url.pathname.match(
      /^\/api\/sessions\/([a-f0-9]{32})\/join$/
    );

    if (
      joinMatch &&
      request.method === 'POST'
    ) {
      return withCors(
        await env.ASH_ROOMS.get(
          env.ASH_ROOMS.idFromName(
            joinMatch[1]
          )
        ).fetch(request),
        request,
        env
      );
    }

    const snapshotMatch =
      url.pathname.match(
        /^\/api\/sessions\/([a-f0-9]{32})$/
      );

    if (
      snapshotMatch &&
      request.method === 'GET'
    ) {
      return withCors(
        await env.ASH_ROOMS.get(
          env.ASH_ROOMS.idFromName(
            snapshotMatch[1]
          )
        ).fetch(request),
        request,
        env
      );
    }

    return withCors(
      json(
        {
          error: '接口不存在'
        },
        404
      ),
      request,
      env
    );
  }
};
