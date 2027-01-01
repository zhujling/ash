'use strict';

/* ASH · 焚聊 — Cloudflare Workers signaling + Durable Objects room state.
 * Cryptographic operations remain exclusively in this browser. The Worker only
 * receives opaque signed ciphertext and never gets a groupKey or fileKey. */
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const MAX_FILE = 5 * 1024 * 1024, CHUNK = 8 * 1024;
const IDLE_MS = 300000, BURN_MS = 90000;
const CONFIG = window.ASH_CONFIG || { signalingBase: '', connectionTimeoutMs: 15000 };
let S = null, toastTimer = null, lastRejectToast = 0;

function toast(message, error = false) {
  const el = $('toast'); el.textContent = message;
  el.className = 'toast show' + (error ? ' error' : '');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { el.className = 'toast'; }, 3800);
}
function randomBytes(n) { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; }
function b64(bytes) { let s = ''; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000)); return btoa(s); }
function unb64(text) { const s = atob(text), b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i); return b; }
function b64url(b) { return b64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function unb64url(s) { if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new Error('Base64url 编码无效'); return unb64(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)); }
function hex(b) { return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join(''); }
function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === 'object') { const o = {}; for (const k of Object.keys(v).sort()) o[k] = canonical(v[k]); return o; }
  return v;
}
function canonicalBytes(v) { return enc.encode(JSON.stringify(canonical(v))); }
function concatBytes(...arrays) { const out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0)); let p = 0; for (const a of arrays) { out.set(a, p); p += a.length; } return out; }
function equalBytes(a, b) { if (!a || !b || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
function delay(ms) { return new Promise((r) => setTimeout(r, ms)); }
function sessionSalt(id) { return crypto.subtle.digest('SHA-256', enc.encode('ash-session-salt:' + id)); }
async function sha256(b) { return new Uint8Array(await crypto.subtle.digest('SHA-256', b)); }
function serviceBase() {
  const base = (CONFIG.signalingBase || window.location.origin).replace(/\/+$/, '');
  return new URL(base);
}
async function api(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CONFIG.connectionTimeoutMs || 15000);
  try {
    const response = await fetch(new URL(path, serviceBase()), {
      method: options.method || 'GET', headers: { 'content-type': 'application/json' },
      body: options.body ? JSON.stringify(options.body) : undefined,
      cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', signal: controller.signal
    });
    let data;
    try { data = await response.json(); } catch { throw new Error('信令服务返回了无效响应'); }
    if (!response.ok) throw new Error(data.error || '信令请求失败（' + response.status + '）');
    return data;
  } catch (e) {
    if (e.name === 'AbortError') throw new Error('连接信令服务超时');
    if (e instanceof TypeError) throw new Error('无法连接信令服务，请检查 config.js 与 CORS 设置');
    throw e;
  } finally { clearTimeout(timer); }
}
function wsUrl(sessionId) {
  const url = serviceBase();
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  url.pathname = '/api/sessions/' + sessionId + '/ws';
  url.search = ''; url.hash = '';
  return url.toString();
}

async function importXPublic(raw) { return crypto.subtle.importKey('raw', raw, { name: 'X25519' }, false, []); }
async function importEdPublic(raw) { return crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']); }
async function makeIdentity() {
  const xKeyPair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const edKeyPair = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const xpub = new Uint8Array(await crypto.subtle.exportKey('raw', xKeyPair.publicKey));
  const epub = new Uint8Array(await crypto.subtle.exportKey('raw', edKeyPair.publicKey));
  const anonId = 'anon-' + hex(randomBytes(4));
  const id = hex(await sha256(concatBytes(enc.encode(anonId + ':'), xpub, epub))).slice(0, 24);
  const publicKey = { id, anonId, xpub: b64url(xpub), epub: b64url(epub), alg: 'X25519+Ed25519' };
  const proof = b64url(new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, edKeyPair.privateKey, canonicalBytes(publicKey))));
  return { id, anonId, public: publicKey, proof, xKeyPair, edKeyPair, xpub, epub };
}
function validateIdentity(i) {
  if (!i || typeof i.id !== 'string' || !/^[a-f0-9]{24}$/.test(i.id) || typeof i.anonId !== 'string' || i.anonId.length > 32 || !i.xpub || !i.epub) throw new Error('匿名身份无效');
  if (unb64url(i.xpub).length !== 32 || unb64url(i.epub).length !== 32) throw new Error('身份公钥长度无效');
}
async function signPayload(payload, key) {
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, canonicalBytes(payload)));
  return { ...payload, sig: b64url(sig) };
}
async function verifyPacket(packet, identity) {
  if (!packet || typeof packet.sig !== 'string' || !identity?.epub) throw new Error('缺少身份签名');
  const { sig, ...payload } = packet;
  if (!await crypto.subtle.verify({ name: 'Ed25519' }, await importEdPublic(unb64url(identity.epub)), unb64url(sig), canonicalBytes(payload))) throw new Error('身份签名验证失败');
}
async function encryptBytes(key, plaintext) {
  const iv = randomBytes(12);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, plaintext));
  return { iv: b64url(iv), ciphertext: b64url(ciphertext) };
}
async function decryptBytes(key, iv, ciphertext) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64url(iv), tagLength: 128 }, key, unb64url(ciphertext)));
}
async function deriveWrapKey(sessionId, epoch, recipientId, xPrivate, remoteXpub) {
  const priv = await crypto.subtle.importKey('raw', xPrivate, { name: 'X25519' }, false, ['deriveBits']);
  const shared = await crypto.subtle.deriveBits({ name: 'X25519', public: await importXPublic(remoteXpub) }, priv, 256);
  const base = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const info = enc.encode('ash-group-key-wrap-v1\0' + sessionId + '\0' + epoch + '\0' + recipientId);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: await sessionSalt(sessionId), info }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function wrapGroupKey(groupKey, recipient, sessionId, epoch) {
  const wrapKey = await deriveWrapKey(sessionId, epoch, recipient.id, S.self.xKeyPair.privateKey, unb64url(recipient.identity.xpub));
  return { to: recipient.id, epoch, ...await encryptBytes(wrapKey, await crypto.subtle.exportKey('raw', groupKey)) };
}
async function unwrapGroupKey(packed, senderIdentity) {
  if (!packed || packed.to !== S.self.id || !Number.isSafeInteger(packed.epoch)) throw new Error('群密钥包不属于当前成员');
  const wrapKey = await deriveWrapKey(S.sessionId, packed.epoch, S.self.id, S.self.xKeyPair.privateKey, unb64url(senderIdentity.xpub));
  const raw = await decryptBytes(wrapKey, packed.iv, packed.ciphertext);
  if (raw.length !== 32) throw new Error('群密钥长度无效');
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
function ensureCrypto() {
  if (!window.isSecureContext) throw new Error('Web Crypto 需要 HTTPS 或 localhost 安全上下文');
  if (!crypto?.subtle) throw new Error('当前浏览器不支持 Web Crypto API');
}

function newState(role, self, data) {
  return {
    role, self, sessionId: data.sessionId, createdAt: data.createdAt, maxMembers: data.maxMembers,
    creatorId: role === 'creator' ? self.id : data.creatorId || null,
    members: new Map(), signal: { ws: null, token: data.token, open: false, reconnectAttempts: 0, reconnectTimer: null },
    groupKey: null, epoch: 0, seq: 0, lastSentTs: 0, senderState: new Map(), messages: [],
    transfers: new Map(), transferTimers: new Set(), objectUrls: new Set(), futurePackets: [],
    lastMessageAt: data.lastMessageAt || Date.now(), burnExpiresAt: data.burnExpiresAt || null,
    burnTimer: null, burning: false, keyReady: new Set()
  };
}
function addSelf() { const m = makeMember(S.self.public); m.connected = true; S.members.set(m.id, m); }
function makeMember(identity) { return { id: identity.id, identity, connected: identity.online === true }; }
function memberCount() { return S.members.size; }
function isCreator() { return S.role === 'creator'; }
function signalOpen() { return S?.signal.ws?.readyState === WebSocket.OPEN; }
function applyRoster(roster) {
  if (!Array.isArray(roster) || roster.length > 32) throw new Error('成员列表无效');
  const ids = new Set();
  for (const publicIdentity of roster) {
    validateIdentity(publicIdentity); ids.add(publicIdentity.id);
    const old = S.members.get(publicIdentity.id);
    if (old && (old.identity.epub !== publicIdentity.epub || old.identity.xpub !== publicIdentity.xpub)) throw new Error('成员身份发生变化');
    if (!old) S.members.set(publicIdentity.id, makeMember(publicIdentity));
    else { old.identity = publicIdentity; old.connected = publicIdentity.online === true; }
  }
  for (const id of [...S.members.keys()]) if (!ids.has(id)) S.members.delete(id);
  renderMembers();
}
function showRoom() {
  $('landing').classList.add('hidden'); $('room').classList.remove('hidden');
  $('sessionShort').textContent = S.sessionId;
  $('roomTitle').textContent = isCreator() ? '你创建的加密会话' : '已加入加密会话';
  $('inviteLink').value = shareLink();
  renderMembers(); updateActivityUI(); updateConnectionStatus();
  clearInterval(S.burnTimer); S.burnTimer = setInterval(tickBurn, 1000);
}
function shareLink() {
  const url = new URL(window.location.href);
  url.hash = 'join=' + S.sessionId;
  return url.toString();
}
async function createRoom() {
  $('createBtn').disabled = true;
  try {
    ensureCrypto();
    const maxMembers = Number($('maxMembers').value);
    if (!Number.isInteger(maxMembers) || maxMembers < 2 || maxMembers > 32) throw new Error('成员数须为 2–32 的整数');
    const self = await makeIdentity();
    const data = await api('/api/sessions/create', { method: 'POST', body: { creator: { ...self.public, proof: self.proof }, maxMembers } });
    S = newState('creator', self, data); addSelf();
    S.groupKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    showRoom(); connectSocket(); toast('加密会话已创建，邀请链接已生成');
  } catch (e) { toast(e.message, true); }
  finally { $('createBtn').disabled = false; }
}
async function joinRoom(rawSessionId) {
  const sessionId = rawSessionId.trim();
  if (!/^[a-f0-9]{32}$/.test(sessionId)) throw new Error('请输入 32 位会话 ID');
  $('joinBtn').disabled = true;
  try {
    ensureCrypto();
    const self = await makeIdentity();
    const data = await api('/api/sessions/' + sessionId + '/join', { method: 'POST', body: { ...self.public, proof: self.proof } });
    S = newState('joiner', self, { ...data, creatorId: data.members.find((m) => m.role === 'creator')?.id });
    addSelf(); showRoom(); applyRoster(data.members); connectSocket();
    toast('已加入会话，正在通过 WebSocket 获取群密钥包');
  } catch (e) { toast(e.message, true); }
  finally { $('joinBtn').disabled = false; }
}
function connectSocket() {
  if (!S || S.burning) return;
  clearTimeout(S.signal.reconnectTimer);
  const old = S.signal.ws;
  if (old) { old.onopen = old.onclose = old.onerror = old.onmessage = null; try { old.close(); } catch {} }
  let ws;
  try { ws = new WebSocket(wsUrl(S.sessionId)); }
  catch (e) { scheduleReconnect(); return; }
  S.signal.ws = ws; updateConnectionStatus();
  ws.onopen = () => {
    if (!S || S.signal.ws !== ws) return;
    ws.send(JSON.stringify({ type: 'auth', memberId: S.self.id, token: S.signal.token }));
  };
  ws.onmessage = (event) => {
    if (!S || S.signal.ws !== ws || typeof event.data !== 'string') return;
    let packet;
    try { packet = JSON.parse(event.data); } catch { return; }
    handleServerEvent(packet).catch(rejectPacket);
  };
  ws.onerror = () => { if (S?.signal.ws === ws) setServiceStatus('连接异常', 'warn'); };
  ws.onclose = (event) => {
    if (!S || S.signal.ws !== ws || S.burning) return;
    S.signal.open = false; updateConnectionStatus();
    if (event.code === 1008) { setServiceStatus('认证失败或已被移除', 'warn'); toast(event.reason || '连接认证失败', true); return; }
    scheduleReconnect();
  };
}
function scheduleReconnect() {
  if (!S || S.burning) return;
  const attempts = ++S.signal.reconnectAttempts;
  setServiceStatus(attempts > 8 ? '连接已断开' : '正在重连…', 'warn');
  updateConnectionStatus();
  if (attempts > 8) return;
  const timer = setTimeout(() => { if (S && !S.burning) connectSocket(); }, Math.min(15000, 1000 * 2 ** Math.min(attempts - 1, 4)));
  S.signal.reconnectTimer = timer;
}
async function handleServerEvent(packet) {
  if (!S || packet.sessionId !== S.sessionId) return;
  switch (packet.type) {
    case 'authenticated': {
      S.signal.open = true; S.signal.reconnectAttempts = 0;
      S.createdAt = packet.createdAt; S.maxMembers = packet.maxMembers;
      S.lastMessageAt = packet.lastMessageAt; S.burnExpiresAt = packet.burnExpiresAt || null;
      applyRoster(packet.members); updateTimeLabels(); setServiceStatus('信令服务在线', 'online');
      if (isCreator()) {
        for (const member of S.members.values()) if (member.id !== S.self.id && member.identity.role === 'member') await distributeKey(member);
      }
      break;
    }
    case 'member-roster': applyRoster(packet.members); break;
    case 'member-joined':
      applyRoster(packet.members ? [...S.members.values()].map((m) => m.identity).filter((i) => i.id !== packet.member.id).concat(packet.member) : null);
      if (packet.members) break;
      if (!S.members.has(packet.member.id)) S.members.set(packet.member.id, makeMember(packet.member));
      renderMembers();
      if (isCreator()) await distributeKey(S.members.get(packet.member.id));
      break;
    case 'member-online': {
      const member = S.members.get(packet.memberId);
      if (member) { member.connected = true; renderMembers(); }
      if (isCreator() && member) await distributeKey(member);
      break;
    }
    case 'key-package': {
      if (packet.senderId !== S.creatorId) throw new Error('群密钥包来源不是创建者');
      await verifyPacket(packet, S.members.get(S.creatorId)?.identity);
      if (packet.to !== S.self.id || !Number.isSafeInteger(packet.epoch)) throw new Error('群密钥包目标或版本无效');
      if (packet.epoch < S.epoch) throw new Error('拒绝旧群密钥包');
      const key = await unwrapGroupKey(packet.keyPackage, S.members.get(S.creatorId).identity);
      if (packet.keyPackage.epoch !== packet.epoch) throw new Error('群密钥包版本不符');
      S.groupKey = key; S.epoch = packet.epoch; applyProgress(packet.progress);
      $('composer').classList.remove('locked'); toast('群密钥已在本地解密');
      break;
    }
    case 'key-update': {
      if (packet.senderId !== S.creatorId) throw new Error('群密钥轮换来源无效');
      const creator = S.members.get(S.creatorId); await verifyPacket(packet, creator?.identity);
      if (packet.to !== S.self.id || !Number.isSafeInteger(packet.epoch) || packet.epoch <= S.epoch || !packet.keyPackage || packet.keyPackage.to !== S.self.id || packet.keyPackage.epoch !== packet.epoch) throw new Error('拒绝旧群密钥轮换');
      const key = await unwrapGroupKey(packet.keyPackage, creator.identity);
      S.groupKey = key; S.epoch = packet.epoch; addSystem('创建者已轮换群密钥，旧密钥已废弃');
      await flushFuturePackets(); break;
    }
    case 'member-removed': {
      const removed = S.members.get(packet.memberId);
      if (removed && removed.id !== S.self.id) { S.members.delete(removed.id); S.keyReady.delete(removed.id); renderMembers(); addSystem('一名成员已被创建者移除'); }
      break;
    }
    case 'member-left': {
      if (packet.memberId === S.self.id) return;
      S.members.delete(packet.memberId); S.keyReady.delete(packet.memberId); renderMembers();
      if (isCreator()) { addSystem('一名成员已退出，正在轮换群密钥'); await rotateGroupKey(); }
      break;
    }
    case 'max-update':
      if (packet.senderId !== S.creatorId) throw new Error('人数上限更新来源无效');
      await verifyPacket(packet, S.members.get(S.creatorId)?.identity);
      if (!Number.isInteger(packet.maxMembers) || packet.maxMembers < memberCount() || packet.maxMembers > 32) throw new Error('人数上限无效');
      S.maxMembers = packet.maxMembers; renderMembers(); addSystem(`创建者将人数上限调整为 ${S.maxMembers}`); break;
    case 'burn-started': S.burnExpiresAt = packet.burnExpiresAt; updateActivityUI(); addSystem('会话进入 90 秒焚毁倒计时；新消息将取消倒计时'); break;
    case 'burn-cancelled': S.burnExpiresAt = null; S.lastMessageAt = packet.lastMessageAt; updateActivityUI(); addSystem('收到新消息，焚毁倒计时已取消'); break;
    case 'session-burned': burnLocal(packet.reason === 'idle-timeout' ? '会话已按空闲倒计时自动焚毁' : '会话已由创建者关闭并焚毁'); break;
    case 'error': toast(packet.message || '信令服务拒绝了操作', true); break;
    default: break;
  }
}
function setServiceStatus(text, mode = '') {
  $('signalStatus').textContent = text;
  $('signalStatus').style.color = mode === 'online' ? 'var(--accent2)' : mode === 'warn' ? 'var(--warn)' : '';
}
async function signedPacket(payload) {
  return signPayload({ ...payload, v: 1, sessionId: S.sessionId, senderId: S.self.id, senderEpoch: S.epoch }, S.self.edKeyPair.privateKey);
}
async function sendSignal(payload) {
  if (!signalOpen()) throw new Error('信令连接未就绪');
  const packet = await signedPacket(payload);
  while (S.signal.ws.bufferedAmount > 4 * 1024 * 1024) {
    if (!signalOpen()) throw new Error('信令连接已断开');
    await delay(20);
  }
  S.signal.ws.send(JSON.stringify(packet));
  return packet;
}
async function broadcast(payload) {
  if (!signalOpen()) throw new Error('信令连接未就绪，消息未发送');
  await sendSignal(payload);
}
async function progressSnapshot() {
  const progress = {};
  for (const member of S.members.values()) {
    if (member.id === S.self.id) continue;
    const state = S.senderState.get(member.id);
    if (state && state.seq > 0) progress[member.id] = { seq: state.seq, ts: state.ts };
  }
  progress[S.self.id] = { seq: S.seq, ts: S.lastSentTs || Date.now() };
  return progress;
}
async function distributeKey(member) {
  if (!isCreator() || !member || member.id === S.self.id || !S.groupKey || !signalOpen()) return;
  const keyPackage = await wrapGroupKey(S.groupKey, member, S.sessionId, S.epoch);
  await sendSignal({ type: 'key-package', to: member.id, epoch: S.epoch, keyPackage, progress: await progressSnapshot() });
  S.keyReady.add(member.id);
}
function applyProgress(progress) {
  if (!progress || typeof progress !== 'object' || Array.isArray(progress) || Object.keys(progress).length > 32) throw new Error('签名序号基线无效');
  for (const [senderId, state] of Object.entries(progress)) {
    if (!S.members.has(senderId) || !state || !Number.isSafeInteger(state.seq) || state.seq < 0 || !Number.isSafeInteger(state.ts)) throw new Error('签名序号基线无效');
    if (state.seq <= 0) continue;
    const previous = S.senderState.get(senderId);
    if (!previous || state.seq > previous.seq || (state.seq === previous.seq && state.ts > previous.ts)) {
      S.senderState.set(senderId, { seq: state.seq, ts: state.ts, epoch: S.epoch, baseline: true });
    }
  }
}
async function handleClientPacket(packet, channelMember) {
  if (!S || S.burning || packet.v !== 1 || packet.sessionId !== S.sessionId) throw new Error('数据包会话不符');
  const member = S.members.get(packet.senderId);
  if (!member) throw new Error('未知发送者');
  await verifyPacket(packet, member.identity);
  if (!['message', 'file-chunk', 'file-meta'].includes(packet.type)) throw new Error('非内容消息类型');
  await acceptContentPacket(packet, member);
}

function validateContentEnvelope(packet, member) {
  if (!Number.isSafeInteger(packet.seq) || packet.seq < 1 || !Number.isSafeInteger(packet.ts)) throw new Error('消息序号或时间戳无效');
  if (packet.epoch < S.epoch) throw new Error('拒绝旧密钥轮次的消息');
  if (packet.epoch > S.epoch) return false;
  const now = Date.now();
  if (packet.ts > now + 30000) throw new Error('拒绝未来时间戳消息');
  if (packet.ts < now - 600000) throw new Error('拒绝过期时间戳消息');
  const prev = S.senderState.get(member.id);
  if (!prev && packet.seq !== 1) throw new Error('缺少签名序号基线');
  if (prev?.baseline) {
    if (packet.seq <= prev.seq || packet.ts <= prev.ts) throw new Error('拒绝重放、序号倒退或旧时间戳消息');
  } else if (prev && (packet.seq !== prev.seq + 1 || packet.ts <= prev.ts)) throw new Error('拒绝重放、序号倒退或旧时间戳消息');
  return true;
}
async function acceptContentPacket(packet, member) {
  if (!validateContentEnvelope(packet, member)) { if (S.futurePackets.length < 100) S.futurePackets.push(packet); return; }
  const mark = () => S.senderState.set(member.id, { seq: packet.seq, ts: packet.ts, epoch: packet.epoch, baseline: false });
  if (packet.type === 'message') {
    if (packet.kind !== 'text' || typeof packet.ciphertext !== 'string' || packet.ciphertext.length > 24000) throw new Error('消息密文无效');
    const plaintext = await decryptBytes(S.groupKey, packet.nonce, packet.ciphertext);
    if (plaintext.length > 16000) throw new Error('消息内容过大');
    const text = dec.decode(plaintext); mark(); resetActivity(); addMessage({ payload: packet, text }); return;
  }
  if (packet.type === 'file-chunk') {
    if (typeof packet.transferId !== 'string' || packet.transferId.length > 80 || !Number.isInteger(packet.index) || !Number.isInteger(packet.total) || packet.total < 1 || packet.total > 640 || packet.index < 0 || packet.index >= packet.total) throw new Error('文件分片无效');
    if (typeof packet.ciphertext !== 'string' || packet.ciphertext.length > 12000) throw new Error('文件分片过大');
    const ciphertext = unb64url(packet.ciphertext);
    let transfer = S.transfers.get(packet.transferId);
    if (!transfer) {
      if (S.transfers.size >= 8) throw new Error('并发文件传输过多');
      transfer = { senderId: member.id, total: packet.total, chunks: new Array(packet.total), received: 0, bytes: 0 };
      S.transfers.set(packet.transferId, transfer);
      const timer = setTimeout(() => { S?.transfers.delete(packet.transferId); S?.transferTimers.delete(timer); }, 60000);
      S.transferTimers.add(timer);
    }
    if (transfer.senderId !== member.id || transfer.total !== packet.total || transfer.chunks[packet.index]) throw new Error('文件分片重复或不一致');
    transfer.chunks[packet.index] = { ciphertext, nonce: packet.nonce }; transfer.received++; transfer.bytes += ciphertext.length;
    if (transfer.bytes > MAX_FILE + packet.total * 16) throw new Error('加密文件超过 5 MB');
    mark(); resetActivity(); return;
  }
  if (packet.type === 'file-meta') {
    if (typeof packet.transferId !== 'string' || !Number.isInteger(packet.size) || packet.size < 0 || packet.size > MAX_FILE || typeof packet.name !== 'string' || packet.name.length > 255 || typeof packet.mime !== 'string' || packet.mime.length > 150) throw new Error('文件元数据无效');
    const transfer = S.transfers.get(packet.transferId);
    if (!transfer || transfer.senderId !== member.id || transfer.received !== transfer.total) throw new Error('文件分片不完整');
    const ciphertext = concatBytes(...transfer.chunks.map((c) => c.ciphertext));
    if (!equalBytes(await sha256(ciphertext), unb64url(packet.hash))) throw new Error('文件密文哈希校验失败');
    const fileKey = await crypto.subtle.unwrapKey('raw', unb64url(packet.wrappedFileKey), S.groupKey, { name: 'AES-GCM', iv: unb64url(packet.fileKeyIv), tagLength: 128 }, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const parts = [];
    for (const chunk of transfer.chunks) parts.push(await decryptBytes(fileKey, chunk.nonce, b64url(chunk.ciphertext)));
    const plaintext = concatBytes(...parts);
    if (plaintext.length !== packet.size) throw new Error('文件大小校验失败');
    const url = URL.createObjectURL(new Blob([plaintext], { type: packet.mime || 'application/octet-stream' }));
    S.objectUrls.add(url); S.transfers.delete(packet.transferId); mark(); resetActivity();
    addMessage({ payload: packet, file: { url, name: packet.name, mime: packet.mime, size: packet.size } });
  }
}
async function flushFuturePackets() {
  if (!S || !S.futurePackets.length) return;
  const pending = S.futurePackets.splice(0);
  for (const packet of pending) { const member = S.members.get(packet.senderId); if (member) await acceptContentPacket(packet, member); }
}
function nextTimestamp() { S.lastSentTs = Math.max(Date.now(), S.lastSentTs + 1); return S.lastSentTs; }
async function sendText() {
  const input = $('messageInput'), text = input.value.trim();
  if (!text || !S || S.burning) return;
  if (!S.groupKey) return toast('正在等待创建者分发群密钥', true);
  const plaintext = enc.encode(text); if (plaintext.length > 16000) return toast('消息过长', true);
  const encrypted = await encryptBytes(S.groupKey, plaintext);
  const packet = await broadcast({
    type: 'message', kind: 'text', epoch: S.epoch, seq: ++S.seq, ts: nextTimestamp(),
    nonce: encrypted.iv, ciphertext: encrypted.ciphertext
  });
  input.value = ''; autoGrow(input); resetActivity(); addMessage({ payload: packet, text });
}
async function sendFile(file) {
  if (!S || !S.groupKey || S.burning) return toast('群密钥尚未就绪', true);
  if (file.size > MAX_FILE) return toast('文件不能超过 5 MB', true);
  if (!/^(image|video)\//.test(file.type) && !/^(application|text)\//.test(file.type)) return toast('仅支持图片、文档或视频', true);
  const original = new Uint8Array(await file.arrayBuffer());
  const fileKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const wrapped = await encryptBytes(S.groupKey, await crypto.subtle.exportKey('raw', fileKey));
  const transferId = hex(randomBytes(12)), total = Math.max(1, Math.ceil(original.length / CHUNK)), encryptedChunks = [];
  $('sendBtn').disabled = true; $('attachBtn').disabled = true; setServiceStatus(`正在加密发送文件：0 / ${total}`);
  try {
    for (let i = 0; i < total; i++) {
      const chunk = await encryptBytes(fileKey, original.subarray(i * CHUNK, (i + 1) * CHUNK));
      encryptedChunks.push(unb64url(chunk.ciphertext));
      await broadcast({ type: 'file-chunk', epoch: S.epoch, seq: ++S.seq, ts: nextTimestamp(), transferId, index: i, total, nonce: chunk.iv, ciphertext: chunk.ciphertext });
      setServiceStatus(`正在加密发送文件：${i + 1} / ${total}`);
    }
    const packet = await broadcast({
      type: 'file-meta', epoch: S.epoch, seq: ++S.seq, ts: nextTimestamp(), transferId,
      name: file.name || '未命名文件', mime: file.type || 'application/octet-stream', size: file.size,
      wrappedFileKey: wrapped.ciphertext, fileKeyIv: wrapped.iv, hash: b64url(await sha256(concatBytes(...encryptedChunks)))
    });
    const url = URL.createObjectURL(file); S.objectUrls.add(url); resetActivity();
    addMessage({ payload: packet, file: { url, name: packet.name, mime: packet.mime, size: packet.size } }); toast('文件已加密发送');
  } finally { $('sendBtn').disabled = false; $('attachBtn').disabled = false; setServiceStatus(S?.signal.open ? '信令服务在线' : '信令服务离线', S?.signal.open ? 'online' : 'warn'); }
}

function addMessage(record) {
  S.messages.push(record); if (S.messages.length > 2000) S.messages.shift();
  renderMessage(record); $('emptyChat').classList.add('hidden');
  requestAnimationFrame(() => { $('messages').scrollTop = $('messages').scrollHeight; });
}
function addSystem(text) { const record = { system: true, text, ts: Date.now() }; S.messages.push(record); renderMessage(record); $('emptyChat').classList.add('hidden'); }
function formatSize(n) { return n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(2) + ' MB'; }
function renderMessage(record) {
  const article = document.createElement('article'), container = $('messages');
  if (record.system) { article.className = 'message system'; article.textContent = record.text; container.appendChild(article); return; }
  const own = record.payload.senderId === S.self.id; article.className = 'message' + (own ? ' own' : '');
  const head = document.createElement('div'); head.className = 'message-head';
  const anon = document.createElement('span'); anon.className = 'anon'; anon.textContent = own ? '你 · ' + S.self.anonId : S.members.get(record.payload.senderId)?.identity.anonId || '匿名成员';
  const time = document.createElement('span'); time.textContent = new Date(record.payload.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  head.append(anon, time); article.appendChild(head);
  if (record.text !== undefined) { const t = document.createElement('div'); t.className = 'message-text'; t.textContent = record.text; article.appendChild(t); }
  if (record.file) {
    const box = document.createElement('div'); box.className = 'message-file'; const f = record.file;
    if (/^image\//.test(f.mime)) { const img = document.createElement('img'); img.src = f.url; img.alt = f.name; img.loading = 'lazy'; box.appendChild(img); }
    else if (/^video\//.test(f.mime)) { const video = document.createElement('video'); video.src = f.url; video.controls = true; video.preload = 'metadata'; box.appendChild(video); }
    const info = document.createElement('div'); info.className = 'file-info';
    const icon = document.createElement('div'); icon.className = 'file-icon'; icon.textContent = /^image\//.test(f.mime) ? 'IMG' : /^video\//.test(f.mime) ? 'VID' : 'FILE';
    const details = document.createElement('div'); details.className = 'file-details';
    const name = document.createElement('div'); name.className = 'file-name'; name.textContent = f.name;
    const size = document.createElement('div'); size.className = 'file-size'; size.textContent = formatSize(f.size) + ' · 内存附件';
    details.append(name, size);
    const link = document.createElement('a'); link.className = 'file-open'; link.href = f.url; link.download = f.name; link.textContent = '下载'; link.referrerPolicy = 'no-referrer';
    info.append(icon, details, link); box.appendChild(info); article.appendChild(box);
  }
  container.appendChild(article);
}
async function rotateGroupKey() {
  if (!isCreator()) return;
  const nextKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']), nextEpoch = S.epoch + 1;
  const targets = [...S.members.values()].filter((m) => m.id !== S.self.id && m.connected && m.identity.role === 'member');
  const packages = await Promise.all(targets.map((m) => wrapGroupKey(nextKey, m, S.sessionId, nextEpoch)));
  S.groupKey = nextKey; S.epoch = nextEpoch;
  await Promise.all(targets.map((m, i) => sendSignal({ type: 'key-update', to: m.id, epoch: nextEpoch, keyPackage: packages[i] })));
  addSystem('群密钥已轮换；被移除成员无法解密后续消息');
}
async function removeMember(id) {
  if (!isCreator() || id === S.self.id) return;
  const member = S.members.get(id); if (!member) return;
  await sendSignal({ type: 'member-remove', memberId: id });
  S.members.delete(id); S.keyReady.delete(id); renderMembers();
  await rotateGroupKey(); toast('成员已移除，群密钥已轮换');
}
async function applyMaxMembers() {
  if (!isCreator()) return;
  const n = Number($('roomMax').value);
  if (!Number.isInteger(n) || n < memberCount() || n < 2 || n > 32) return toast(`人数上限须为 2–32，且不能低于当前 ${memberCount()} 人`, true);
  await sendSignal({ type: 'max-update', maxMembers: n }); S.maxMembers = n; renderMembers(); toast('人数上限已更新');
}
function resetActivity() { if (!S || S.burning) return; S.lastMessageAt = Date.now(); S.burnExpiresAt = null; updateActivityUI(); }
function tickBurn() {
  if (!S || S.burning) return;
  if (S.burnExpiresAt !== null && Date.now() >= S.burnExpiresAt) { burnLocal('会话已按倒计时自动焚毁'); return; }
  updateActivityUI();
}
function updateActivityUI() {
  if (!S) return;
  const idle = Math.max(0, Date.now() - S.lastMessageAt), remaining = S.burnExpiresAt === null ? IDLE_MS - idle : S.burnExpiresAt - Date.now();
  const ratio = S.burnExpiresAt === null ? 1 - idle / IDLE_MS : remaining / BURN_MS;
  $('activityMeter').style.width = Math.max(0, Math.min(100, ratio * 100)) + '%';
  $('burnBox').classList.toggle('hidden', S.burnExpiresAt === null);
  $('burnBadge').textContent = S.burnExpiresAt === null ? '安全' : '焚毁中';
  $('burnBadge').style.color = S.burnExpiresAt === null ? '' : 'var(--danger)';
  if (S.burnExpiresAt === null) $('activityText').textContent = idle < 60000 ? '刚刚有新消息 · 5 分钟无消息后由服务调度焚毁' : `无消息 ${Math.floor(idle / 60000)} 分钟 · 等待 Durable Object 空闲检查`;
  else { $('burnCountdown').textContent = Math.max(0, Math.ceil(remaining / 1000)); $('activityText').textContent = '收到新消息将取消倒计时'; }
}
function updateTimeLabels() {
  $('createdAt').textContent = new Date(S.createdAt).toLocaleString() + ' · ' + new Date(S.createdAt).toISOString();
  $('watermark').textContent = 'SESSION\n' + new Date(S.createdAt).toISOString();
  $('watermark').style.whiteSpace = 'pre-line'; $('roomMax').value = S.maxMembers;
}
async function leaveRoom() {
  if (!S || S.burning || !confirm('退出将关闭连接并清空本地消息、附件与密钥。确定继续？')) return;
  try {
    if (signalOpen()) {
      if (isCreator()) { await sendSignal({ type: 'room-close' }); }
      else { await sendSignal({ type: 'leave' }); }
    }
  } catch {}
  burnLocal('本地会话已销毁');
}
function burnLocal(message = '内存已焚毁') {
  if (!S || S.burning) return;
  S.burning = true; clearInterval(S.burnTimer); clearTimeout(S.signal.reconnectTimer); for (const t of S.transferTimers) clearTimeout(t);
  const ws = S.signal.ws;
  if (ws) { ws.onopen = ws.onclose = ws.onerror = ws.onmessage = null; try { ws.close(1000, 'local burn'); } catch {} }
  for (const url of S.objectUrls) URL.revokeObjectURL(url);
  S.messages.length = 0; S.members.clear(); S.senderState.clear(); S.transfers.clear(); S.futurePackets.length = 0; S.objectUrls.clear(); S.keyReady.clear();
  S.groupKey = null; S.self.xKeyPair = null; S.self.edKeyPair = null; S.self = null; S.signal.token = null;
  $('messages').replaceChildren(); $('memberList').replaceChildren(); $('messageInput').value = ''; $('fileInput').value = '';
  $('room').classList.add('hidden'); $('landing').classList.remove('hidden'); $('emptyChat').classList.remove('hidden');
  $('composer').classList.remove('locked'); $('signalStatus').textContent = '等待操作'; S = null; toast(message);
}
function updateConnectionStatus() {
  if (!S) return;
  const peers = [...S.members.values()].filter((m) => m.id !== S.self.id), connected = peers.filter((m) => m.connected).length, el = $('connectionStatus');
  if (!S.signal.open) { el.textContent = '信令离线'; el.className = 'status warn'; }
  else if (!peers.length) { el.textContent = '等待成员'; el.className = 'status warn'; }
  else if (connected === peers.length) { el.textContent = `已连接 · ${connected + 1} 人`; el.className = 'status online'; }
  else { el.textContent = `在线成员 ${connected + 1} 人`; el.className = 'status warn'; }
}
function renderMembers() {
  if (!S) return;
  const list = $('memberList'); list.replaceChildren();
  const members = [...S.members.values()].sort((a, b) => a.id === S.self.id ? -1 : b.id === S.self.id ? 1 : a.identity.anonId.localeCompare(b.identity.anonId));
  for (const m of members) {
    const li = document.createElement('li'), avatar = document.createElement('span'); avatar.className = 'avatar'; avatar.textContent = m.identity.anonId.replace('anon-', '').slice(0, 2).toUpperCase();
    const name = document.createElement('span'); name.className = 'name'; name.textContent = m.identity.anonId + ' · ' + m.id.slice(0, 6); li.append(avatar, name);
    if (m.id === S.self.id) { const you = document.createElement('span'); you.className = 'you'; you.textContent = '你'; li.appendChild(you); }
    else {
      const state = document.createElement('span'); state.className = 'you'; state.style.color = m.connected ? 'var(--accent2)' : 'var(--muted)'; state.textContent = m.connected ? '在线' : '离线'; li.appendChild(state);
      if (isCreator() && m.identity.role === 'member') {
        const remove = document.createElement('button'); remove.className = 'remove'; remove.type = 'button'; remove.title = '移除并轮换群密钥'; remove.textContent = '×';
        remove.onclick = async () => { if (confirm('移除该成员并立即轮换群密钥？')) { try { await removeMember(m.id); } catch (e) { toast(e.message, true); } } }; li.appendChild(remove);
      }
    }
    list.appendChild(li);
  }
  $('memberCount').textContent = `${memberCount()} / ${S.maxMembers}`; updateConnectionStatus();
}
async function copyInvite() {
  try {
    if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(shareLink());
    else { $('inviteLink').select(); if (!document.execCommand('copy')) throw new Error(); }
    toast('邀请链接已复制');
  } catch { $('inviteLink').select(); toast('请手动复制邀请链接'); }
}
async function checkServices() {
  try {
    ensureCrypto();
    await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
    const health = await api('/health');
    $('cryptoWarning').textContent = '加密与服务已就绪：原生 X25519 / AES-GCM 256 / HKDF-SHA256 / Ed25519。消息经 Worker 原样转发密文，Worker 不保存消息、文件、群密钥或附件。手动复制邀请链接时请使用可信渠道。';
    $('cryptoWarning').classList.remove('hidden'); $('serviceHealth').textContent = health.ok ? '信令服务在线' : '信令服务异常';
  } catch (e) {
    $('cryptoWarning').textContent = '初始化检查未通过：' + e.message + '。请检查 HTTPS、浏览器 Web Crypto 支持、config.js 中的 Worker 地址以及 ALLOWED_ORIGINS。';
    $('cryptoWarning').classList.remove('hidden'); $('serviceHealth').textContent = '服务未就绪';
    $('createBtn').disabled = true; $('joinBtn').disabled = true;
  }
}
function autoGrow(el) { el.style.height = 'auto'; el.style.height = Math.min(130, el.scrollHeight) + 'px'; }
function rejectPacket(error) {
  console.warn('[ASH rejected packet]', error.message);
  if (Date.now() - lastRejectToast > 5000) { toast('已拒绝不安全或无效的数据：' + error.message, true); lastRejectToast = Date.now(); }
}

$('createBtn').addEventListener('click', createRoom);
$('joinBtn').addEventListener('click', () => joinRoom($('joinSession').value).catch((e) => toast(e.message, true)));
$('leaveBtn').addEventListener('click', leaveRoom);
$('copyInvite').addEventListener('click', copyInvite);
$('applyMax').addEventListener('click', () => applyMaxMembers().catch((e) => toast(e.message, true)));
$('composer').addEventListener('submit', (e) => { e.preventDefault(); sendText().catch((e) => toast(e.message, true)); });
$('messageInput').addEventListener('input', (e) => autoGrow(e.target));
$('messageInput').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); $('composer').requestSubmit(); } });
$('attachBtn').addEventListener('click', () => $('fileInput').click());
$('fileInput').addEventListener('change', () => { const f = $('fileInput').files?.[0]; if (f) sendFile(f).catch((e) => toast(e.message, true)); $('fileInput').value = ''; });
window.addEventListener('beforeunload', (e) => { if (S && !S.burning) { e.preventDefault(); e.returnValue = ''; } });
window.addEventListener('pagehide', () => { if (S && !S.burning) burnLocal(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden && S) { tickBurn(); updateConnectionStatus(); } });
const hashSession = new URLSearchParams(window.location.hash.slice(1)).get('join');
if (hashSession) $('joinSession').value = hashSession;
$('composer').classList.add('locked');
checkServices();
