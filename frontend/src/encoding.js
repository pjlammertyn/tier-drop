import { SAFE_DATA_URL_HEADER_RE, DANGEROUS_INVISIBLE_RE } from './constants.js';

export function isSafeDataUrl(url) {
  if (typeof url !== 'string' || !url.startsWith('data:')) return false;
  const commaIdx = url.indexOf(',');
  if (commaIdx <= 5 || commaIdx > 135) return false;
  const header = url.slice(0, commaIdx);
  if (!SAFE_DATA_URL_HEADER_RE.test(header)) return false;
  // Maximum data URL length for 10 MB file (~13.3 MB base64 + header)
  if (url.length > 16 * 1024 * 1024) return false;
  const body = url.slice(commaIdx + 1);
  if (!body.length || /[^A-Za-z0-9+/=]/.test(body)) return false;
  return true;
}

export function toSafeOctetStreamDataUrl(url) {
  if (!isSafeDataUrl(url)) return '#';
  const commaIdx = url.indexOf(',');
  return `data:application/octet-stream;base64,${url.slice(commaIdx + 1)}`;
}

export function bytesToBase64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < u8.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, u8.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(input) {
  if (typeof input !== 'string') {
    throw new Error('Invalid binary encoding');
  }
  const binary = atob(input);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function toBase64Url(bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

export function isValidFileRecord(f) {
  return (
    Boolean(f) &&
    typeof f === 'object' &&
    typeof f.id === 'string' &&
    f.id.length > 0 &&
    f.id.length <= 64 &&
    typeof f.name === 'string' &&
    f.name.length > 0 &&
    f.name.length <= 255 &&
    typeof f.size === 'string' &&
    f.size.length <= 32 &&
    typeof f.time === 'string' &&
    f.time.length <= 32 &&
    typeof f.dataUrl === 'string' &&
    isSafeDataUrl(f.dataUrl)
  );
}

export function sanitizeDownloadName(name) {
  const cleaned = String(name || 'download')
    .replace(DANGEROUS_INVISIBLE_RE, '_')
    .replace(/[\\/:*?"<>|\x00-\x1f\x7f]/g, '_')
    .replace(/^[.\s]+/, '');
  return cleaned || 'download';
}

export function inspectAndSanitizeSharedText(input) {
  if (typeof input !== 'string') {
    return { text: '', strippedInvisibleCount: 0 };
  }
  let strippedInvisibleCount = 0;
  const withoutInvisible = input.replace(DANGEROUS_INVISIBLE_RE, () => {
    strippedInvisibleCount++;
    return '';
  });
  const text = withoutInvisible
    .replace(/\r\n?/g, '\n')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  return { text, strippedInvisibleCount };
}

export function sanitizeSharedText(input) {
  return inspectAndSanitizeSharedText(input).text;
}

export function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\//g, '&#x2F;')
    .replace(/`/g, '&#96;');
}
