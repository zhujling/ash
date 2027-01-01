'use strict';

/* Online protocol finalization. Loaded after app.js.
 * Keeps identity proofs canonical and accepts both invite URLs and raw IDs. */
const makeIdentityBase = makeIdentity;
makeIdentity = async function () {
  const identity = await makeIdentityBase();
  const proofPayload = {
    id: identity.id,
    anonId: identity.anonId,
    xpub: identity.public.xpub,
    epub: identity.public.epub
  };
  identity.proof = b64url(new Uint8Array(await crypto.subtle.sign({
    name: 'Ed25519'
    }, identity.edKeyPair.privateKey, canonicalBytes(proofPayload))));
  return identity;
};

const joinRoomBase = joinRoom;
joinRoom = async function (input) {
  let value = String(input || '').trim();
  try {
    if (/^https?:\/\//i.test(value)) value = new URL(value).hash;
    if (value.startsWith('#')) value = value.slice(1);
    if (value.startsWith('join=')) value = value.slice(5);
    value = decodeURIComponent(value);
  } catch {
    throw new Error('邀请链接无效');
  }
  return joinRoomBase(value);
};

/* Key epochs are authenticated by the sender and must agree in the envelope. */
const acceptContentPacketBase = acceptContentPacket;
acceptContentPacket = async function (packet, member) {
  if (packet.senderEpoch !== packet.epoch) {
    throw new Error('发送者密钥轮次与内容轮次不符');
  }
  return acceptContentPacketBase(packet, member);
};
