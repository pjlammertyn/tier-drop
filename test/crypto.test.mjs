import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  deriveRoomSecrets,
  encryptJsonPayload,
  decryptJsonPayload,
  generateRandomBase64Url
} from '../frontend/src/crypto.js';
import { base64ToBytes, bytesToBase64 } from '../frontend/src/encoding.js';

describe('crypto.js', () => {
  it('derives deterministic PBKDF2-256 + HKDF-SHA256 split secrets with distinct room ID and auth token', async () => {
    const a1 = await deriveRoomSecrets('strong-passphrase-123', 'roomAlpha1');
    const a2 = await deriveRoomSecrets('strong-passphrase-123', 'roomAlpha1');
    const diffPass = await deriveRoomSecrets('different-passphrase-456', 'roomAlpha1');
    const diffSalt = await deriveRoomSecrets('strong-passphrase-123', 'roomBeta22');

    assert.equal(a1.serverRoomId, a2.serverRoomId);
    assert.equal(a1.roomAuthToken, a2.roomAuthToken);
    assert.notEqual(a1.serverRoomId, a1.roomAuthToken);
    assert.match(a1.serverRoomId, /^[A-Za-z0-9_-]{43}$/);
    assert.match(a1.roomAuthToken, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(a1.cryptoKey.extractable, false);

    assert.notEqual(diffPass.serverRoomId, a1.serverRoomId);
    assert.notEqual(diffPass.roomAuthToken, a1.roomAuthToken);
    assert.notEqual(diffSalt.serverRoomId, a1.serverRoomId);
  });

  it('round-trips encrypted JSON with unique IVs and rejects tampering, wrong AAD, or bad IV length', async () => {
    const { cryptoKey, serverRoomId } = await deriveRoomSecrets('crypto-unit-pass-1234', 'cryptoRoom1');
    const other = await deriveRoomSecrets('crypto-other-pass-5678', 'cryptoRoom1');

    const payload = { type: 'crdt-update', text: 'héllo 🚀 日本語' };
    const e1 = await encryptJsonPayload(cryptoKey, serverRoomId, payload);
    const e2 = await encryptJsonPayload(cryptoKey, serverRoomId, payload);
    assert.notEqual(e1.iv, e2.iv, 'each encryption must generate a fresh random IV');

    const plainBuf = await decryptJsonPayload(cryptoKey, serverRoomId, e1.ciphertext, e1.iv);
    assert.deepEqual(JSON.parse(new TextDecoder().decode(plainBuf)), payload);

    // Wrong AAD
    await assert.rejects(() => decryptJsonPayload(cryptoKey, 'wrong-room-id', e1.ciphertext, e1.iv));

    // Wrong key
    await assert.rejects(() => decryptJsonPayload(other.cryptoKey, serverRoomId, e1.ciphertext, e1.iv));

    // Tampered ciphertext
    const raw = base64ToBytes(e1.ciphertext);
    raw[0] ^= 0xff;
    await assert.rejects(() => decryptJsonPayload(cryptoKey, serverRoomId, bytesToBase64(raw), e1.iv));

    // Short IV rejected before SubtleCrypto call
    await assert.rejects(
      () => decryptJsonPayload(cryptoKey, serverRoomId, e1.ciphertext, bytesToBase64(new Uint8Array(8))),
      /Invalid AES-GCM IV length/
    );
  });

  it('generates URL-safe high-entropy random tokens of expected lengths', () => {
    const room = generateRandomBase64Url(16);
    const pass = generateRandomBase64Url(18);
    assert.match(room, /^[A-Za-z0-9_-]{22}$/);
    assert.match(pass, /^[A-Za-z0-9_-]{24}$/);
    assert.notEqual(room, generateRandomBase64Url(16));
  });
});
