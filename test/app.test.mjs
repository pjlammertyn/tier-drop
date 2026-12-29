import { describe, it, before, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { loadApp, resetEnv, envState, createMockNode } from './helpers/env.mjs';

let app;
const activeInstances = [];

function createAppInstance() {
  const inst = new app.TierDropApp();
  activeInstances.push(inst);
  return inst;
}

before(async () => {
  app = await loadApp();
});

beforeEach(() => {
  resetEnv(app);
});

afterEach(() => {
  while (activeInstances.length > 0) {
    const inst = activeInstances.pop();
    inst.clearEphemeralFiles();
    inst.disconnectedCallback();
    if (inst.eventSource) {
      inst.eventSource.close();
      inst.eventSource = null;
    }
    if (inst.ydoc) {
      inst.ydoc.destroy();
    }
  }
});

describe('Data URL and base64 helpers', () => {
  it('validates safe base64 data URLs and rejects unsafe or malformed inputs', () => {
    assert.equal(app.isSafeDataUrl('data:text/plain;base64,SGVsbG8='), true);
    assert.equal(app.isSafeDataUrl('data:image/png;base64,AAAA'), true);
    assert.equal(app.isSafeDataUrl('data:text/html;base64,PHNjcmlwdD4='), true);
    assert.equal(app.isSafeDataUrl('javascript:alert(1)'), false);
    assert.equal(app.isSafeDataUrl('data:text/plain,hello'), false);
    assert.equal(app.isSafeDataUrl('data:text/plain;base64,'), false);
    assert.equal(app.isSafeDataUrl('data:text/plain;base64,abc!def'), false);
    assert.equal(app.isSafeDataUrl('data:;base64,AAAA'), false);
    assert.equal(app.isSafeDataUrl('data:a/' + 'b'.repeat(130) + ';base64,AAAA'), false);
    assert.equal(app.isSafeDataUrl('data:text/plain;base64,' + 'A'.repeat(16 * 1024 * 1024)), false);
    assert.equal(app.isSafeDataUrl(null), false);
  });

  it('rewrites executable MIME types to application/octet-stream', () => {
    assert.equal(
      app.toSafeOctetStreamDataUrl('data:text/html;base64,PHNjcmlwdD4='),
      'data:application/octet-stream;base64,PHNjcmlwdD4='
    );
    assert.equal(
      app.toSafeOctetStreamDataUrl('data:image/svg+xml;base64,PHN2Zz4='),
      'data:application/octet-stream;base64,PHN2Zz4='
    );
    assert.equal(app.toSafeOctetStreamDataUrl('javascript:alert(1)'), '#');
  });

  it('round-trips bytesToBase64 and base64ToBytes including >32 KiB chunks', () => {
    const empty = new Uint8Array(0);
    assert.equal(app.bytesToBase64(empty), '');
    assert.deepEqual(app.base64ToBytes(''), empty);

    const ascii = new TextEncoder().encode('Tier-Drop!');
    assert.deepEqual(app.base64ToBytes(app.bytesToBase64(ascii)), ascii);

    const allBytes = new Uint8Array(256);
    for (let i = 0; i < 256; i++) allBytes[i] = i;
    assert.deepEqual(app.base64ToBytes(app.bytesToBase64(allBytes)), allBytes);

    const large = new Uint8Array(0x8000 * 2 + 17);
    for (let i = 0; i < large.length; i++) large[i] = i % 251;
    assert.deepEqual(app.base64ToBytes(app.bytesToBase64(large)), large);

    assert.throws(() => app.base64ToBytes(12345), /Invalid binary encoding/);
  });
});

describe('File record validation and name sanitization', () => {
  it('validates file records and boundary lengths', () => {
    const valid = {
      id: 'abc123',
      name: 'notes.txt',
      size: '1.2 KB',
      time: '12:00:00',
      dataUrl: 'data:text/plain;base64,SGVsbG8='
    };
    assert.equal(app.isValidFileRecord(valid), true);
    assert.equal(app.isValidFileRecord(null), false);
    assert.equal(app.isValidFileRecord({ ...valid, id: '' }), false);
    assert.equal(app.isValidFileRecord({ ...valid, id: 'a'.repeat(65) }), false);
    assert.equal(app.isValidFileRecord({ ...valid, id: 'a'.repeat(64) }), true);
    assert.equal(app.isValidFileRecord({ ...valid, name: '' }), false);
    assert.equal(app.isValidFileRecord({ ...valid, name: 'a'.repeat(256) }), false);
    assert.equal(app.isValidFileRecord({ ...valid, size: '1'.repeat(33) }), false);
    assert.equal(app.isValidFileRecord({ ...valid, time: '1'.repeat(33) }), false);
    assert.equal(app.isValidFileRecord({ ...valid, dataUrl: 'javascript:alert(1)' }), false);
  });

  it('sanitizes download filenames', () => {
    assert.equal(app.sanitizeDownloadName('../evil/path:name*?.txt\x00\n'), '.._evil_path_name__.txt__');
    assert.equal(app.sanitizeDownloadName(''), 'download');
    assert.equal(app.sanitizeDownloadName(null), 'download');
  });
});

describe('Language detection and escaping helpers', () => {
  it('detects supported languages accurately', () => {
    assert.equal(app.detectLanguage('Get-Process -Name node | Where-Object { $_ -eq $true }'), 'powershell');
    assert.equal(app.detectLanguage('package main\nfunc main() { x := 1 }'), 'go');
    assert.equal(app.detectLanguage('<!DOCTYPE html><html></html>'), 'markup');
    assert.equal(app.detectLanguage('{"hello": "world"}'), 'json');
    assert.equal(app.detectLanguage('{not valid json: 1}'), 'javascript');
    assert.equal(app.detectLanguage('def hello():\n    return 1'), 'python');
    assert.equal(app.detectLanguage('.btn { color: red; }'), 'css');
    assert.equal(app.detectLanguage('interface User { name: string }'), 'typescript');
    assert.equal(app.detectLanguage('#!/bin/bash\necho "hi"'), 'bash');
    assert.equal(app.detectLanguage('# Heading\nSome text'), 'markdown');
    assert.equal(app.detectLanguage('const x = 1;'), 'javascript');
    assert.equal(app.detectLanguage('   '), 'javascript');
  });

  it('sanitizes shared text preserving tabs and newlines', () => {
    assert.equal(app.sanitizeSharedText('a\r\nb\rc\t\x00\x07\x1fd\x7fe'), 'a\nb\nc\tde');
    assert.equal(app.sanitizeSharedText(42), '');
  });

  it('escapes HTML special characters', () => {
    assert.equal(
      app.escapeHtml(`<script attr="x" alt='y'>a & b / \`c\`</script>`),
      '&lt;script attr=&quot;x&quot; alt=&#39;y&#39;&gt;a &amp; b &#x2F; &#96;c&#96;&lt;&#x2F;script&gt;'
    );
  });

  it('filters unsafe CSS class names in buildSafeTokenClassName', () => {
    assert.equal(app.buildSafeTokenClassName('keyword', ['extra-1', 'bad"onclick=alert(1)', 'keyword']), 'token keyword extra-1');
    assert.equal(app.buildSafeTokenClassName('<script>', 'ok_cls'), 'token ok_cls');
  });
});

describe('Tokenization and safe syntax highlighting', () => {
  it('tokenizes and highlights default and PowerShell code safely', () => {
    const jsTokens = app.fallbackTokenize('const x = 42; // <script>', 'javascript');
    assert.ok(jsTokens.some((t) => t.type === 'keyword' && t.content === 'const'));
    assert.ok(jsTokens.some((t) => t.type === 'number' && t.content === '42'));
    assert.ok(jsTokens.some((t) => t.type === 'comment' && t.content.includes('<script>')));

    const psTokens = app.fallbackTokenize('$env:FOO Get-Item -eq 1', 'powershell');
    assert.ok(psTokens.some((t) => t.type === 'variable' && t.content === '$env:FOO'));
    assert.ok(psTokens.some((t) => t.type === 'function' && t.content === 'Get-Item'));
    assert.ok(psTokens.some((t) => t.type === 'operator' && t.content === '-eq'));

    const htmlOut = app.fallbackHighlight('<img src=x onerror=alert(1)>', 'javascript');
    assert.ok(!htmlOut.includes('<img'));
    assert.ok(htmlOut.includes('&lt;img'));
  });

  it('serializes Prism tokens safely with depth limit and fallback on throw', () => {
    const out = app.serializePrismTokensSafely([
      { type: 'keyword', alias: 'evil"x', content: '<b>let</b>' },
      ' x'
    ]);
    assert.equal(out, '<span class="token keyword">&lt;b&gt;let&lt;&#x2F;b&gt;</span> x');

    // Deeply nested tokens past depth 16 are truncated safely.
    let nested = 'leaf';
    for (let i = 0; i < 20; i++) nested = [nested];
    assert.equal(app.serializePrismTokensSafely(nested), '');

    // Prism throwing falls back to safe linear highlighter.
    window.Prism = {
      languages: { javascript: {} },
      tokenize() {
        throw new Error('boom');
      }
    };
    const safe = app.highlightCode('const a = "<x>";', 'javascript');
    assert.ok(safe.includes('<span class="token keyword">const</span>'));
    assert.ok(!safe.includes('<x>'));
  });

  it('renders highlighted code strictly with DOM text and span nodes', () => {
    const codeEl = createMockNode(1, 'CODE');
    app.renderHighlightedCode(codeEl, 'const x = "<script>alert(1)</script>";', 'javascript');
    assert.ok(codeEl.childNodes.length > 0);
    for (const child of codeEl.childNodes) {
      assert.ok(child.nodeType === 3 || child.tagName === 'SPAN');
    }
    assert.equal(codeEl.textContent, 'const x = "<script>alert(1)</script>";');

    app.renderHighlightedCode(codeEl, 'plain <b>text</b>', 'plaintext');
    assert.equal(codeEl.childNodes.length, 0);
    assert.equal(codeEl.textContent, 'plain <b>text</b>');

    app.renderHighlightedCode(codeEl, '', 'auto');
    assert.equal(codeEl.textContent, '');
  });
});

describe('Web Crypto key derivation and AEAD encryption', () => {
  it('derives deterministic serverRoomId and round-trips encrypted JSON payloads', async () => {
    const inst = createAppInstance();
    const d1 = await inst.deriveKey('super-secret-pass', 'roomAlpha1');
    const d2 = await inst.deriveKey('super-secret-pass', 'roomAlpha1');
    assert.equal(d1.serverRoomId, d2.serverRoomId);
    assert.match(d1.serverRoomId, /^[a-zA-Z0-9_-]{8,64}$/);

    inst.cryptoKey = d1.cryptoKey;
    inst.serverRoomId = d1.serverRoomId;

    const payload = { type: 'crdt-update', text: 'héllo 🚀 日本語' };
    const encrypted = await inst.encryptPayload(payload);
    const decrypted = await inst.decryptPayload(encrypted.ciphertext, encrypted.iv);
    assert.deepEqual(JSON.parse(new TextDecoder().decode(decrypted)), payload);

    // Mismatched AAD (different serverRoomId) must fail authentication.
    inst.serverRoomId = 'different-room-id';
    await assert.rejects(() => inst.decryptPayload(encrypted.ciphertext, encrypted.iv));

    // Restoring AAD works, but tampered ciphertext must fail.
    inst.serverRoomId = d1.serverRoomId;
    const rawCipher = app.base64ToBytes(encrypted.ciphertext);
    rawCipher[0] ^= 0xff;
    await assert.rejects(() => inst.decryptPayload(app.bytesToBase64(rawCipher), encrypted.iv));

    // Invalid IV length is rejected before SubtleCrypto call.
    await assert.rejects(
      () => inst.decryptPayload(encrypted.ciphertext, app.bytesToBase64(new Uint8Array(8))),
      /Invalid AES-GCM IV length/
    );

    // Different password derives a different key that cannot decrypt.
    const dWrong = await inst.deriveKey('wrong-password', 'roomAlpha1');
    inst.cryptoKey = dWrong.cryptoKey;
    inst.serverRoomId = dWrong.serverRoomId;
    await assert.rejects(() => inst.decryptPayload(encrypted.ciphertext, encrypted.iv));
  });
});

describe('TierDropApp workflows', () => {
  it('generates high-entropy room names and passwords', () => {
    const inst = createAppInstance();
    inst.generateRoom();
    assert.match(app.roomName.get(), /^[a-zA-Z0-9_-]{22}$/);
    assert.equal(sessionStorage.getItem('pd_room'), app.roomName.get());

    inst.generatePass();
    assert.match(app.roomPass.get(), /^[a-zA-Z0-9_-]{24}$/);
    assert.equal(sessionStorage.getItem('pd_pass'), app.roomPass.get());
    assert.equal(app.showPass.get(), true);
  });

  it('manages ephemeral files, deduplication, toast, and cleanup', () => {
    const inst = createAppInstance();
    const record = {
      id: 'file-1',
      name: 'bad/name.html',
      size: '1.0 KB',
      time: '12:00:00',
      dataUrl: 'data:text/html;base64,PGI+aGk8L2I+'
    };

    inst.addEphemeralFile({ ...record, dataUrl: 'javascript:alert(1)' });
    assert.equal(app.sharedFiles.get().length, 0);

    inst.addEphemeralFile(record);
    assert.equal(app.sharedFiles.get().length, 1);
    assert.equal(app.sharedFiles.get()[0].name, 'bad_name.html');
    assert.equal(app.sharedFiles.get()[0].dataUrl, 'data:application/octet-stream;base64,PGI+aGk8L2I+');
    assert.equal(app.fileToast.get().name, 'bad_name.html');

    // Duplicate ID is ignored.
    inst.addEphemeralFile(record);
    assert.equal(app.sharedFiles.get().length, 1);

    // Local files do not trigger toast/notification.
    inst.clearEphemeralFiles();
    assert.equal(app.sharedFiles.get().length, 0);
    assert.equal(app.fileToast.get(), null);
    inst.localFileIds.add('file-local');
    inst.addEphemeralFile({ ...record, id: 'file-local' });
    assert.equal(app.sharedFiles.get().length, 1);
    assert.equal(app.fileToast.get(), null);
  });

  it('validates joinRoom inputs and completes encrypted SSE join/receive flow', async () => {
    const inst = createAppInstance();

    // Missing fields alert.
    await inst.joinRoom(null);
    assert.equal(envState.alerts.length, 1);

    // Invalid room name alert.
    app.roomName.set('bad!');
    app.roomPass.set('secret');
    await inst.joinRoom(null);
    assert.equal(envState.alerts.length, 2);

    // Valid join creates EventSource with derived serverRoomId and sends sync-step1 on open.
    app.roomName.set('validRoom123');
    app.roomPass.set('secret-pass');
    await inst.joinRoom(null);
    assert.equal(app.isJoined.get(), true);
    assert.equal(envState.eventSources.length, 1);
    const es = envState.eventSources[0];
    assert.ok(es.url.startsWith('/api/events?room='));
    assert.ok(!es.url.includes('validRoom123'));

    es.onopen();
    assert.equal(app.connStatus.get(), 'Connected');
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(envState.fetches.length, 1);
    assert.ok(envState.fetches[0].url.startsWith('/api/send?room='));

    // Encrypted incoming file-share event adds the ephemeral file.
    const encryptedFileMsg = await inst.encryptPayload({
      type: 'file-share',
      file: {
        id: 'incoming-1',
        name: 'report.txt',
        size: '0.5 KB',
        time: '12:01:00',
        dataUrl: 'data:text/plain;base64,SGVsbG8='
      }
    });
    await es.onmessage({ data: JSON.stringify(encryptedFileMsg) });
    assert.equal(app.sharedFiles.get().length, 1);
    assert.equal(app.sharedFiles.get()[0].name, 'report.txt');

    // Leave room closes EventSource and clears secrets/state.
    inst.leaveRoom();
    assert.equal(es.closed, true);
    assert.equal(app.isJoined.get(), false);
    assert.equal(app.roomName.get(), '');
    assert.equal(app.roomPass.get(), '');
    assert.equal(sessionStorage.getItem('pd_room'), null);
    assert.equal(sessionStorage.getItem('pd_pass'), null);
  });

  it('handles sendEncryptedPayload size limits, retries, and 429 file alerts', async () => {
    const inst = createAppInstance();
    const { cryptoKey, serverRoomId } = await inst.deriveKey('pass-for-send', 'sendRoom12');
    inst.cryptoKey = cryptoKey;
    inst.serverRoomId = serverRoomId;

    // Oversized CRDT payload is dropped without fetching.
    const tooLarge = await inst.sendEncryptedPayload({ data: 'x'.repeat(300 * 1024) }, 0, false);
    assert.equal(tooLarge, false);
    assert.equal(envState.fetches.length, 0);

    // 429 retry succeeds on second attempt for CRDT updates.
    let attempts = 0;
    envState.fetchHandler = async () => {
      attempts++;
      if (attempts === 1) return { ok: false, status: 429 };
      return { ok: true, status: 200 };
    };
    const sent = await inst.sendEncryptedPayload({ type: 'crdt-update', update: 'AA==' }, 1, false);
    assert.equal(sent, true);
    assert.equal(attempts, 2);

    // 429 for file uploads alerts immediately without retrying.
    envState.fetchHandler = async () => ({ ok: false, status: 429 });
    const fileSent = await inst.sendEncryptedPayload({ type: 'file-share' }, 2, true);
    assert.equal(fileSent, false);
    assert.equal(envState.alerts.length, 1);
  });

  it('formats display language and handles Tab and Paste editor events', () => {
    const inst = createAppInstance();
    inst.selectedLang = 'auto';
    inst.detectedLang = 'powershell';
    assert.equal(inst.getDisplayLang(), 'Auto (PowerShell)');
    inst.selectedLang = 'typescript';
    assert.equal(inst.getDisplayLang(), 'TS');

    const ta = createMockNode(1, 'TEXTAREA');
    ta.value = 'ab';
    ta.selectionStart = 1;
    ta.selectionEnd = 1;
    let prevented = false;
    inst.handleKeyDown({ key: 'Tab', target: ta, preventDefault() { prevented = true; } });
    assert.equal(prevented, true);
    assert.equal(ta.value, 'a\tb');
    assert.equal(ta.selectionStart, 2);

    let pastePrevented = false;
    inst.handlePaste({
      target: ta,
      preventDefault() { pastePrevented = true; },
      clipboardData: { getData: () => 'X\r\n\x00Y' }
    });
    assert.equal(pastePrevented, true);
    assert.equal(ta.value, 'a\tX\nYb');
  });
});
