'use strict';

/* =====================================================================
 * ASH 信令服务端到端自测脚本
 *
 * 用法（在 server/ 目录下，依赖已安装）：
 *   node smoke-test.js
 * 可选环境变量：
 *   TEST_HTTP   HTTP API 地址，默认 http://127.0.0.1:8787
 *   TEST_WS     WebSocket 地址，默认由 TEST_HTTP 推导
 *               公网验证示例：
 *               TEST_HTTP=https://chat.example.com TEST_WS=wss://chat.example.com node smoke-test.js
 *
 * 覆盖：身份证明验证 / 创建 / 加入 / WS 认证 / 签名信封转发 /
 *      序号防重放 / 权限控制 / 快照 / 成员移除 / 关闭焚毁
 * ===================================================================== */

const { webcrypto } = require('node:crypto');
const { WebSocket } = require('ws');

const BASE = String(process.env.TEST_HTTP || 'http://127.0.0.1:8787').replace(/\/+$/, '');
const WSBASE = String(
  process.env.TEST_WS || BASE.replace(/^http/, 'ws')
).replace(/\/+$/, '');

const enc = new TextEncoder();
let passed = 0;
let failed = 0;

function check(name, condition, detail) {
  if (condition) {
    passed += 1;
    console.log('  ✔ ' + name);
  } else {
    failed += 1;
    console.log('  ✘ ' + name + (detail ? '  → ' + detail : ''));
  }
}

/* ---------------- 加密原语（与前端 protocol.js 保持一致） ---------------- */

function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function b64url(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return Buffer.from(binary, 'binary')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(
    await webcrypto.subtle.digest('SHA-256', bytes)
  );
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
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
  return enc.encode(JSON.stringify(canonical(value)));
}

async function signPayload(payload, key) {
  const sig = new Uint8Array(
    await webcrypto.subtle.sign(
      { name: 'Ed25519' },
      key,
      canonicalBytes(payload)
    )
  );
  return { ...payload, sig: b64url(sig) };
}

/* ---------------- 匿名身份（与前端 makeIdentity 一致） ---------------- */

async function makeIdentity() {
  const xKeyPair = await webcrypto.subtle.generateKey(
    { name: 'X25519' }, true, ['deriveBits']
  );
  const edKeyPair = await webcrypto.subtle.generateKey(
    { name: 'Ed25519' }, false, ['sign', 'verify']
  );
  const xpub = new Uint8Array(
    await webcrypto.subtle.exportKey('raw', xKeyPair.publicKey)
  );
  const epub = new Uint8Array(
    await webcrypto.subtle.exportKey('raw', edKeyPair.publicKey)
  );
  const anonId = 'anon-' + hex(webcrypto.getRandomValues(new Uint8Array(4)));
  const id = hex(
    await sha256(concatBytes(enc.encode(anonId + ':'), concatBytes(xpub, epub)))
  ).slice(0, 24);

  const proofPayload = {
    id,
    anonId,
    xpub: b64url(xpub),
    epub: b64url(epub)
  };

  const proof = b64url(
    new Uint8Array(
      await webcrypto.subtle.sign(
        { name: 'Ed25519' },
        edKeyPair.privateKey,
        canonicalBytes(proofPayload)
      )
    )
  );

  return {
    id,
    anonId,
    xpub: b64url(xpub),
    epub: b64url(epub),
    proof,
    edKey: edKeyPair.privateKey
  };
}

/* ---------------- HTTP 与 WebSocket 工具 ---------------- */

async function api(method, path, body) {
  const res = await fetch(BASE + path, {
    method,
    headers: { 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  let data = null;
  try {
    data = await res.json();
  } catch {}
  return { status: res.status, data };
}

function openWs(path) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(WSBASE + path);
    ws.on('open', () => resolve(ws));
    ws.on('error', () => reject(new Error('WebSocket 连接失败：' + path)));
  });
}

function waitFor(ws, type, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error('等待消息超时：' + type));
    }, timeoutMs);

    function onMessage(raw) {
      try {
        const packet = JSON.parse(raw.toString());
        if (packet.type === type) {
          cleanup();
          resolve(packet);
        }
      } catch {}
    }

    function cleanup() {
      clearTimeout(timer);
      ws.removeListener('message', onMessage);
    }

    ws.on('message', onMessage);
  });
}

function closeWs(ws) {
  return new Promise((resolve) => {
    if (ws.readyState !== 1) {
      resolve(null);
      return;
    }
    ws.on('close', (code, reason) => resolve({ code, reason }));
    ws.close();
  });
}

async function auth(ws, memberId, token) {
  ws.send(JSON.stringify({ type: 'auth', memberId, token }));
  return waitFor(ws, 'authenticated');
}

let seqA = 0;
let seqB = 0;
let lastTs = 0;

async function sendSigned(ws, edKey, state, packet) {
  const ts = Math.max(Date.now(), lastTs + 1);
  lastTs = ts;

  const signed = await signPayload(
    {
      ...packet,
      v: 1,
      sessionId: state.sessionId,
      senderId: state.memberId,
      senderEpoch: 0,
      ts
    },
    edKey
  );

  ws.send(JSON.stringify(signed));
  return signed;
}

/* ---------------- 测试主流程 ---------------- */

async function main() {
  console.log('ASH 信令服务端到端自测');
  console.log('  HTTP : ' + BASE);
  console.log('  WS   : ' + WSBASE);
  console.log('');

  /* 1. 健康检查 */
  const health = await api('GET', '/health');
  check('GET /health 返回 ok', health.status === 200 && health.data?.ok === true,
    'status=' + health.status + ' data=' + JSON.stringify(health.data));

  /* 2. 创建会话 */
  const creator = await makeIdentity();
  const createRes = await api('POST', '/api/sessions/create', {
    creator: {
      id: creator.id,
      anonId: creator.anonId,
      xpub: creator.xpub,
      epub: creator.epub,
      proof: creator.proof
    },
    maxMembers: 2
  });
  check('创建会话成功', createRes.status === 200 && createRes.data?.sessionId,
    'status=' + createRes.status + ' data=' + JSON.stringify(createRes.data).slice(0, 200));

  if (createRes.status !== 200) {
    console.log('\n创建失败，终止测试。');
    process.exit(1);
  }

  const sessionId = createRes.data.sessionId;
  const stateA = { sessionId, memberId: createRes.data.memberId };
  const tokenA = createRes.data.token;

  /* 3. 创建者 WebSocket 认证 */
  const wsA = await openWs('/api/sessions/' + sessionId + '/ws');
  const authA = await auth(wsA, stateA.memberId, tokenA);
  check('创建者 WS 认证成功', authA.sessionId === sessionId,
    JSON.stringify(authA).slice(0, 200));

  /* 4. 加入会话 */
  const joiner = await makeIdentity();
  const joinRes = await api('POST', '/api/sessions/' + sessionId + '/join', {
    id: joiner.id,
    anonId: joiner.anonId,
    xpub: joiner.xpub,
    epub: joiner.epub,
    proof: joiner.proof
  });
  check('加入会话成功', joinRes.status === 200 && joinRes.data?.token,
    'status=' + joinRes.status + ' data=' + JSON.stringify(joinRes.data).slice(0, 200));

  if (joinRes.status !== 200) {
    console.log('\n加入失败，终止测试。');
    process.exit(1);
  }

  const stateB = { sessionId, memberId: joinRes.data.memberId };
  const tokenB = joinRes.data.token;

  /* 5. 加入者 WebSocket 认证 + 成员同步 */
  const wsB = await openWs('/api/sessions/' + sessionId + '/ws');
  const authB = await auth(wsB, stateB.memberId, tokenB);
  check('加入者 WS 认证成功', authB.sessionId === sessionId,
    JSON.stringify(authB).slice(0, 200));
  check('认证返回 2 名成员', Array.isArray(authB.members) && authB.members.length === 2,
    'members=' + authB.members?.length);

  /* 6. 签名消息转发（A → B） */
  const gotMessageP = waitFor(wsB, 'message').catch(() => null);
  seqA += 1;
  await sendSigned(wsA, creator.edKey, stateA, {
    type: 'message',
    kind: 'text',
    nonce: 'smoketest',
    ciphertext: 'hello-hk',
    seq: seqA,
    epoch: 0
  });

  const gotMessage = await gotMessageP;
  check('B 收到 A 的密文消息', gotMessage?.ciphertext === 'hello-hk',
    'received=' + (gotMessage?.ciphertext || 'none'));
  check('消息信封字段完整', gotMessage?.type === 'message' && gotMessage?.senderId === stateA.memberId,
    JSON.stringify(gotMessage).slice(0, 200));

  /* 7. 序号防重放：重复 seq 应被拒绝并断开 */
  const replayPayload = {
    type: 'message',
    kind: 'text',
    nonce: 'smoketest',
    ciphertext: 'replay',
    seq: seqA,
    epoch: 0
  };
  const replayTs = Math.max(Date.now(), lastTs + 1);
  lastTs = replayTs;
  const replaySigned = await signPayload(
    {
      ...replayPayload,
      v: 1,
      sessionId,
      senderId: stateA.memberId,
      senderEpoch: 0,
      ts: replayTs
    },
    creator.edKey
  );
  const replayCloseP = new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), 3000);
    wsA.on('close', (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
  wsA.send(JSON.stringify(replaySigned));
  const replayClose = await replayCloseP;
  check('重放信封被拒绝并断开（1008）', replayClose === 1008,
    'closeCode=' + replayClose);

  /* 8. 重连 A（断线重连路径） */
  const wsA2 = await openWs('/api/sessions/' + sessionId + '/ws');
  const authA2 = await auth(wsA2, stateA.memberId, tokenA);
  check('创建者断线重连成功', authA2.sessionId === sessionId,
    JSON.stringify(authA2).slice(0, 200));

  /* 9. 权限控制：非创建者发送控制消息应收到 REJECTED */
  seqB += 1;
  await sendSigned(wsB, joiner.edKey, stateB, {
    type: 'max-update',
    maxMembers: 5,
    seq: seqB,
    epoch: 0
  });
  let rejected = null;
  try {
    rejected = await waitFor(wsB, 'error');
  } catch {}
  check('非创建者控制消息被拒绝', rejected?.code === 'REJECTED',
    'received=' + JSON.stringify(rejected));

  /* 10. 会话快照 */
  const snapRes = await api('GET', '/api/sessions/' + sessionId);
  check('GET 快照返回 2 名成员',
    snapRes.status === 200 && snapRes.data?.memberCount === 2,
    'status=' + snapRes.status + ' memberCount=' + snapRes.data?.memberCount);

  /* 11. 创建者移除成员 B */
  const removedCloseP = new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), 3000);
    wsB.on('close', (code, reason) => {
      clearTimeout(timer);
      resolve({ code, reason: reason.toString() });
    });
  });
  seqA += 1;
  await sendSigned(wsA2, creator.edKey, stateA, {
    type: 'member-remove',
    memberId: stateB.memberId,
    seq: seqA,
    epoch: 0
  });
  const removedClose = await removedCloseP;
  check('被移除成员立即断开（removed）',
    removedClose?.code === 1000 && removedClose?.reason === 'removed',
    'close=' + JSON.stringify(removedClose));

  const snapAfter = await api('GET', '/api/sessions/' + sessionId);
  check('移除后快照剩 1 名成员',
    snapAfter.status === 200 && snapAfter.data?.memberCount === 1,
    'memberCount=' + snapAfter.data?.memberCount);

  /* 12. 创建者关闭会话 → 全部焚毁 */
  const burnedP = new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), 3000);
    wsA2.on('message', (raw) => {
      try {
        const packet = JSON.parse(raw.toString());
        if (packet.type === 'session-burned') {
          clearTimeout(timer);
          resolve(packet);
        }
      } catch {}
    });
  });
  seqA += 1;
  await sendSigned(wsA2, creator.edKey, stateA, {
    type: 'room-close',
    seq: seqA,
    epoch: 0
  });
  const burned = await burnedP;
  check('收到 session-burned 广播', burned?.reason === 'creator-closed',
    'burned=' + JSON.stringify(burned));

  const snapGone = await api('GET', '/api/sessions/' + sessionId);
  check('焚毁后快照返回 404',
    snapGone.status === 404,
    'status=' + snapGone.status);

  /* 13. 清理 */
  await closeWs(wsA2);
  await closeWs(wsB);

  console.log('');
  console.log('结果：通过 ' + passed + ' / 失败 ' + failed);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((error) => {
  console.error('测试异常：' + error.message);
  process.exit(1);
});
