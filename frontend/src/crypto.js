import { bytesToBase64, base64ToBytes, toBase64Url } from './encoding.js';

function getCrypto() {
  return typeof window !== 'undefined' && window.crypto ? window.crypto : globalThis.crypto;
}

export async function deriveRoomSecrets(password, salt) {
  const cryptoApi = getCrypto();
  const enc = new TextEncoder();
  const keyMaterial = await cryptoApi.subtle.importKey(
    'raw',
    enc.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derivedBits = await cryptoApi.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: enc.encode(`tier-drop-v1:${salt}`),
      iterations: 600000,
      hash: 'SHA-256'
    },
    keyMaterial,
    768
  );
  const keyBytes = new Uint8Array(derivedBits, 0, 32);
  const roomBytes = new Uint8Array(derivedBits, 32, 32);
  const authBytes = new Uint8Array(derivedBits, 64, 32);
  const cryptoKey = await cryptoApi.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  const serverRoomId = toBase64Url(roomBytes);
  const roomAuthToken = toBase64Url(authBytes);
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
