import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  isSafeDataUrl,
  toSafeOctetStreamDataUrl,
  bytesToBase64,
  base64ToBytes,
  toBase64Url,
  isValidFileRecord,
  sanitizeDownloadName,
  inspectAndSanitizeSharedText,
  sanitizeSharedText,
  escapeHtml
} from '../frontend/src/encoding.js';

describe('encoding.js', () => {
  it('validates safe base64 data URLs and rejects unsafe or malformed inputs', () => {
    assert.equal(isSafeDataUrl('data:text/plain;base64,SGVsbG8='), true);
    assert.equal(isSafeDataUrl('data:image/png;base64,AAAA'), true);
    assert.equal(isSafeDataUrl('data:text/html;base64,PHNjcmlwdD4='), true);
    assert.equal(isSafeDataUrl('javascript:alert(1)'), false);
    assert.equal(isSafeDataUrl('data:text/plain,hello'), false);
    assert.equal(isSafeDataUrl('data:text/plain;base64,'), false);
    assert.equal(isSafeDataUrl('data:text/plain;base64,abc!def'), false);
    assert.equal(isSafeDataUrl('data:;base64,AAAA'), false);
    assert.equal(isSafeDataUrl('data:a/' + 'b'.repeat(130) + ';base64,AAAA'), false);
    assert.equal(isSafeDataUrl('data:text/plain;base64,' + 'A'.repeat(16 * 1024 * 1024)), false);
    assert.equal(isSafeDataUrl(null), false);
  });

  it('rewrites executable MIME types to application/octet-stream', () => {
    assert.equal(
      toSafeOctetStreamDataUrl('data:text/html;base64,PHNjcmlwdD4='),
      'data:application/octet-stream;base64,PHNjcmlwdD4='
    );
    assert.equal(
      toSafeOctetStreamDataUrl('data:image/svg+xml;base64,PHN2Zz4='),
      'data:application/octet-stream;base64,PHN2Zz4='
    );
    assert.equal(toSafeOctetStreamDataUrl('javascript:alert(1)'), '#');
  });

  it('round-trips bytesToBase64, base64ToBytes, and produces URL-safe unpadded toBase64Url', () => {
    const empty = new Uint8Array(0);
    assert.equal(bytesToBase64(empty), '');
    assert.deepEqual(base64ToBytes(''), empty);

    const ascii = new TextEncoder().encode('Tier-Drop!');
    assert.deepEqual(base64ToBytes(bytesToBase64(ascii)), ascii);

    const allBytes = new Uint8Array(256);
    for (let i = 0; i < 256; i++) allBytes[i] = i;
    assert.deepEqual(base64ToBytes(bytesToBase64(allBytes)), allBytes);

    const urlSafe = toBase64Url(new Uint8Array([0xfb, 0xff, 0xfe, 0x01]));
    assert.match(urlSafe, /^[A-Za-z0-9_-]+$/);
    assert.ok(!urlSafe.includes('+') && !urlSafe.includes('/') && !urlSafe.includes('='));

    const large = new Uint8Array(0x8000 * 2 + 17);
    for (let i = 0; i < large.length; i++) large[i] = i % 251;
    assert.deepEqual(base64ToBytes(bytesToBase64(large)), large);

    assert.throws(() => base64ToBytes(12345), /Invalid binary encoding/);
  });

  it('validates file records and boundary lengths', () => {
    const valid = {
      id: 'abc123',
      name: 'notes.txt',
      size: '1.2 KB',
      time: '12:00:00',
      dataUrl: 'data:text/plain;base64,SGVsbG8='
    };
    assert.equal(isValidFileRecord(valid), true);
    assert.equal(isValidFileRecord(null), false);
    assert.equal(isValidFileRecord({ ...valid, id: '' }), false);
    assert.equal(isValidFileRecord({ ...valid, id: 'a'.repeat(65) }), false);
    assert.equal(isValidFileRecord({ ...valid, id: 'a'.repeat(64) }), true);
    assert.equal(isValidFileRecord({ ...valid, name: '' }), false);
    assert.equal(isValidFileRecord({ ...valid, name: 'a'.repeat(256) }), false);
    assert.equal(isValidFileRecord({ ...valid, size: '1'.repeat(33) }), false);
    assert.equal(isValidFileRecord({ ...valid, time: '1'.repeat(33) }), false);
    assert.equal(isValidFileRecord({ ...valid, dataUrl: 'javascript:alert(1)' }), false);
  });

  it('sanitizes download filenames including BiDi overrides, zero-width chars, and leading dots', () => {
    assert.equal(sanitizeDownloadName('../evil/path:name*?.txt\x00\n'), '_evil_path_name__.txt__');
    assert.equal(sanitizeDownloadName('\u202Efdp.exe'), '_fdp.exe');
    assert.equal(sanitizeDownloadName('\u202A\u2066\u2069name.ps1'), '___name.ps1');
    assert.equal(sanitizeDownloadName('\u061C\u200B\u200F\u2060\uFEFF\u00ADok.ps1'), '______ok.ps1');
    assert.equal(sanitizeDownloadName('.bashrc'), 'bashrc');
    assert.equal(sanitizeDownloadName('...'), 'download');
    assert.equal(sanitizeDownloadName(''), 'download');
    assert.equal(sanitizeDownloadName(null), 'download');
  });

  it('sanitizes shared text preserving tabs and newlines while stripping BiDi and zero-width chars', () => {
    assert.equal(sanitizeSharedText('a\r\nb\rc\t\x00\x07\x1fd\x7fe'), 'a\nb\nc\tde');
    assert.equal(sanitizeSharedText(42), '');

    const trojan = 'Write-Host "\u202Eevil\u2069"\u200B\u200C\u200D\u2060\uFEFF\u061C\u200E\u200F\u00AD';
    const inspected = inspectAndSanitizeSharedText(trojan);
    assert.equal(inspected.text, 'Write-Host "evil"');
    assert.equal(inspected.strippedInvisibleCount, 11);
    assert.deepEqual(inspectAndSanitizeSharedText(null), { text: '', strippedInvisibleCount: 0 });
  });

  it('escapes HTML special characters', () => {
    assert.equal(
      escapeHtml(`<script attr="x" alt='y'>a & b / \`c\`</script>`),
      '&lt;script attr=&quot;x&quot; alt=&#39;y&#39;&gt;a &amp; b &#x2F; &#96;c&#96;&lt;&#x2F;script&gt;'
    );
  });
});
