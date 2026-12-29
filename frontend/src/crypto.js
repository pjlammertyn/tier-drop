import { bytesToBase64, base64ToBytes, toBase64Url } from './encoding.js';

function getCrypto() {
  return typeof window !== 'undefined' && window.crypto ? window.crypto : globalThis.crypto;
}

export async function deriveRoomSecrets(password, salt) {
  const cryptoApi = getCrypto();
  const enc = new TextEncoder();
  const pbkdfSalt = enc.encode(`tier-drop-v2:${salt}`);
  const keyMaterial = await cryptoApi.subtle.importKey(
    'raw',
    enc.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  // Derive 256 bits once (1 PBKDF2-SHA256 block) so defender and attacker pay
  // equal work, then expand domain-separated subkeys via HKDF-SHA256.
  const masterBits = await cryptoApi.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: pbkdfSalt,
      iterations: 600000,
      hash: 'SHA-256'
    },
    keyMaterial,
    256
  );
  const hkdfKey = await cryptoApi.subtle.importKey(
    'raw',
    masterBits,
    { name: 'HKDF' },
    false,
    ['deriveKey', 'deriveBits']
  );
  const cryptoKey = await cryptoApi.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: pbkdfSalt,
      info: enc.encode('tier-drop-v2:aes-key')
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  const roomBits = await cryptoApi.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: pbkdfSalt,
      info: enc.encode('tier-drop-v2:room-id')
    },
    hkdfKey,
    256
  );
  const authBits = await cryptoApi.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: pbkdfSalt,
      info: enc.encode('tier-drop-v2:room-auth')
    },
    hkdfKey,
    256
  );
  const serverRoomId = toBase64Url(new Uint8Array(roomBits));
  const roomAuthToken = toBase64Url(new Uint8Array(authBits));
  return { cryptoKey, serverRoomId, roomAuthToken };
}

export async function encryptJsonPayload(cryptoKey, serverRoomId, obj) {
  const cryptoApi = getCrypto();
  const enc = new TextEncoder();
  const encoded = enc.encode(JSON.stringify(obj));
  const iv = cryptoApi.getRandomValues(new Uint8Array(12));
  const additionalData = enc.encode(serverRoomId || '');
  const ciphertext = await cryptoApi.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128, additionalData },
    cryptoKey,
    encoded
  );
  return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(ciphertext)) };
}

export async function decryptJsonPayload(cryptoKey, serverRoomId, cipherInput, ivInput) {
  const ivBytes = base64ToBytes(ivInput);
  if (ivBytes.byteLength !== 12) {
    throw new Error('Invalid AES-GCM IV length');
  }
  const cryptoApi = getCrypto();
  const cipherBytes = base64ToBytes(cipherInput);
  const additionalData = new TextEncoder().encode(serverRoomId || '');
  return cryptoApi.subtle.decrypt(
    { name: 'AES-GCM', iv: ivBytes, tagLength: 128, additionalData },
    cryptoKey,
    cipherBytes
  );
}

export function generateRandomBase64Url(byteLength) {
  const bytes = new Uint8Array(byteLength);
  getCrypto().getRandomValues(bytes);
  return toBase64Url(bytes);
}
