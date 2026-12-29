import { describe, it, before, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { loadApp, resetEnv, envState, createMockNode } from './helpers/env.mjs';

let app;
let purgeLegacyCredentials;
const activeInstances = [];

function createAppInstance() {
  const inst = new app.TierDropApp();
  activeInstances.push(inst);
  return inst;
}

before(async () => {
  app = await loadApp();
  ({ purgeLegacyCredentials } = await import('../frontend/src/state.js'));
});

beforeEach(() => {
  resetEnv(app);
  globalThis.document.body.classList._replaceFromString('');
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

describe('TierDropApp state & credentials', () => {
  it('purges legacy localStorage credentials and sessionStorage password', () => {
    localStorage.setItem('pd_room', 'legacyRoom');
    localStorage.setItem('pd_pass', 'legacyPass');
    sessionStorage.setItem('pd_pass', 'cachedPass');
    sessionStorage.setItem('pd_room', 'keepRoom');

    purgeLegacyCredentials();

    assert.equal(localStorage.getItem('pd_room'), null);
    assert.equal(localStorage.getItem('pd_pass'), null);
    assert.equal(sessionStorage.getItem('pd_pass'), null);
    assert.equal(sessionStorage.getItem('pd_room'), 'keepRoom');
  });

  it('generates high-entropy room names and passwords without persisting password', () => {
    const inst = createAppInstance();
    inst.generateRoom();
    assert.match(app.roomName.get(), /^[a-zA-Z0-9_-]{22}$/);
    assert.equal(sessionStorage.getItem('pd_room'), app.roomName.get());

    inst.generatePass();
    assert.match(app.roomPass.get(), /^[a-zA-Z0-9_-]{24}$/);
    assert.equal(sessionStorage.getItem('pd_pass'), null);
    assert.equal(app.showPass.get(), true);
  });
});

describe('TierDropApp workflows', () => {
  it('manages ephemeral files, deduplication, replay guard, cap, and cleanup', () => {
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

    // Previously seen file ID is rejected even after clear (replay protection).
    inst.clearEphemeralFiles();
    assert.equal(app.sharedFiles.get().length, 0);
    assert.equal(app.fileToast.get(), null);
    inst.addEphemeralFile(record);
    assert.equal(app.sharedFiles.get().length, 0);

    // Local files do not trigger toast/notification.
    inst.localFileIds.add('file-local');
    inst.addEphemeralFile({ ...record, id: 'file-local' });
    assert.equal(app.sharedFiles.get().length, 1);
    assert.equal(app.fileToast.get(), null);

    // Exceeding MAX_SHARED_FILES evicts the oldest item.
    for (let i = 0; i < app.MAX_SHARED_FILES + 2; i++) {
      inst.localFileIds.add(`bulk-${i}`);
      inst.addEphemeralFile({ ...record, id: `bulk-${i}` });
    }
    assert.equal(app.sharedFiles.get().length, app.MAX_SHARED_FILES);
  });

  it('validates joinRoom inputs and completes encrypted SSE join/CRDT/file flow', async () => {
    const inst = createAppInstance();

    await inst.joinRoom(null);
    assert.equal(envState.alerts.length, 1);

    app.roomName.set('bad!');
    app.roomPass.set('secret-pass-1234');
    await inst.joinRoom(null);
    assert.equal(envState.alerts.length, 2);

    app.roomName.set('validRoom123');
    app.roomPass.set('short');
    await inst.joinRoom(null);
    assert.equal(envState.alerts.length, 3);

    app.roomName.set('validRoom123');
    app.roomPass.set('secret-pass-1234');
    await inst.joinRoom(null);
    assert.equal(app.isJoined.get(), true);
    assert.equal(sessionStorage.getItem('pd_pass'), null);
    assert.equal(envState.eventSources.length, 1);
    const es = envState.eventSources[0];
    assert.ok(es.url.startsWith('/api/events?room='));
    assert.ok(!es.url.includes('validRoom123'));

    es.onopen();
    assert.equal(app.connStatus.get(), 'Connected');
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(envState.fetches.length, 1);
    assert.ok(envState.fetches[0].url.startsWith('/api/send?room='));
    assert.equal(envState.fetches[0].init.headers['X-Room-Auth'], inst.roomAuthToken);

    // Encrypted crdt-update updates the Yjs document.
    const crdtMsg = await inst.encryptPayload({
      type: 'crdt-update',
      update: app.bytesToBase64(new TextEncoder().encode('hello from peer'))
    });
    await es.onmessage({ data: JSON.stringify(crdtMsg) });
    assert.equal(inst.ytext.toString(), 'hello from peer');

    // Encrypted sync-step2 updates the Yjs document.
    const step2Msg = await inst.encryptPayload({
      type: 'sync-step2',
      update: app.bytesToBase64(new TextEncoder().encode('synced text'))
    });
    await es.onmessage({ data: JSON.stringify(step2Msg) });
    assert.equal(inst.ytext.toString(), 'synced text');

    // Stale replayed file-share event is rejected.
    const staleFileMsg = await inst.encryptPayload({
      type: 'file-share',
      sentAt: Date.now() - app.FILE_REPLAY_WINDOW_MS - 5000,
      file: {
        id: 'stale-1',
        name: 'stale.txt',
        size: '0.5 KB',
        time: '11:55:00',
        dataUrl: 'data:text/plain;base64,SGVsbG8='
      }
    });
    await es.onmessage({ data: JSON.stringify(staleFileMsg) });
    assert.equal(app.sharedFiles.get().length, 0);

    // Fresh encrypted incoming file-share event adds the ephemeral file.
    const encryptedFileMsg = await inst.encryptPayload({
      type: 'file-share',
      sentAt: Date.now(),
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

    inst.leaveRoom();
    assert.equal(es.closed, true);
    assert.equal(app.isJoined.get(), false);
    assert.equal(app.roomName.get(), '');
    assert.equal(app.roomPass.get(), '');
    assert.equal(inst.roomAuthToken, null);
    assert.equal(sessionStorage.getItem('pd_room'), null);
    assert.equal(sessionStorage.getItem('pd_pass'), null);
  });

  it('handles sendEncryptedPayload size limits, retries, and 429 file alerts', async () => {
    const inst = createAppInstance();
    const { cryptoKey, serverRoomId, roomAuthToken } = await inst.deriveKey('pass-for-send-1234', 'sendRoom12');
    inst.cryptoKey = cryptoKey;
    inst.serverRoomId = serverRoomId;
    inst.roomAuthToken = roomAuthToken;

    const tooLarge = await inst.sendEncryptedPayload({ data: 'x'.repeat(300 * 1024) }, 0, false);
    assert.equal(tooLarge, false);
    assert.equal(envState.fetches.length, 0);

    let attempts = 0;
    envState.fetchHandler = async () => {
      attempts++;
      if (attempts === 1) return { ok: false, status: 429 };
      return { ok: true, status: 200 };
    };
    const sent = await inst.sendEncryptedPayload({ type: 'crdt-update', update: 'AA==' }, 1, false);
    assert.equal(sent, true);
    assert.equal(attempts, 2);

    envState.fetchHandler = async () => ({ ok: false, status: 429 });
    const fileSent = await inst.sendEncryptedPayload({ type: 'file-share' }, 2, true);
    assert.equal(fileSent, false);
    assert.equal(envState.alerts.length, 1);
  });

  it('handles editor UI controls, scroll sync, Tab, Paste, and renders both views', async () => {
    const inst = createAppInstance();

    // Render returns template object for both join and workspace views.
    const joinTpl = inst.render();
    assert.ok(joinTpl && Array.isArray(joinTpl.strings));
    app.isJoined.set(true);
    const workspaceTpl = inst.render();
    assert.ok(workspaceTpl && Array.isArray(workspaceTpl.strings));

    // Toggle controls persist preferences and update body class.
    inst.toggleWrap();
    assert.equal(inst.isWrap, true);
    assert.equal(localStorage.getItem('pd_wrap'), 'true');

    inst.handleLangChange({ target: { value: 'powershell' } });
    assert.equal(inst.selectedLang, 'powershell');
    assert.equal(localStorage.getItem('pd_lang'), 'powershell');
    assert.equal(inst.getDisplayLang(), 'PowerShell');

    inst.toggleShowPass({ preventDefault() {} });
    assert.equal(app.showPass.get(), true);

    inst.toggleMaximize();
    assert.equal(inst.isMaximized, true);
    assert.equal(document.body.classList.contains('is-maximized'), true);
    inst.toggleMaximize();
    assert.equal(inst.isMaximized, false);
    assert.equal(document.body.classList.contains('is-maximized'), false);
    await new Promise((r) => setTimeout(r, 60));

    // Scroll sync propagates to #highlight-pre and #line-numbers.
    const pre = createMockNode(1, 'PRE');
    const gutter = createMockNode(1, 'DIV');
    inst.querySelector = (sel) => (sel === '#highlight-pre' ? pre : sel === '#line-numbers' ? gutter : null);
    inst.handleScroll({ target: { scrollTop: 40, scrollLeft: 12 } });
    assert.equal(pre.scrollTop, 40);
    assert.equal(pre.scrollLeft, 12);
    assert.equal(gutter.scrollTop, 40);

    // Tab and Paste editing.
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
