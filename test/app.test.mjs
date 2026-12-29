import { describe, it, before, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { loadApp, resetEnv, envState, createMockNode, createMockSSEResponse } from './helpers/env.mjs';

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
    inst.disconnectedCallback();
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

  it('validates joinRoom inputs and completes authenticated SSE join/snapshot/sync/file flow', async () => {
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

    let sseHandle = null;
    envState.fetchHandler = async (url, init) => {
      if (url === '/api/events') {
        sseHandle = createMockSSEResponse(init.signal);
        return sseHandle.response;
      }
      return { ok: true, status: 200 };
    };

    app.roomName.set('validRoom123');
    app.roomPass.set('secret-pass-1234');
    await inst.joinRoom(null);
    await new Promise((r) => setTimeout(r, 30));

    assert.equal(app.isJoined.get(), true);
    assert.equal(sessionStorage.getItem('pd_pass'), null);
    assert.equal(app.connStatus.get(), 'Connected');

    const sseCall = envState.fetches.find((f) => f.url === '/api/events');
    assert.ok(sseCall, 'expected authenticated fetch to /api/events with no query string');
    assert.equal(sseCall.init.headers['X-Room-Id'], inst.serverRoomId);
    assert.equal(sseCall.init.headers['X-Room-Auth'], inst.roomAuthToken);

    const sendCall = envState.fetches.find((f) => f.url === '/api/send');
    assert.ok(sendCall, 'expected initial sync-request POST to /api/send with no query string');
    assert.equal(sendCall.init.headers['X-Room-Id'], inst.serverRoomId);
    assert.equal(sendCall.init.headers['X-Room-Auth'], inst.roomAuthToken);

    // Encrypted text-snapshot from an unverified sender triggers liveness-ping instead of applying immediately.
    envState.fetches.length = 0;
    const snapMsg = await inst.encryptPayload({
      type: 'text-snapshot',
      id: 'snap-id-0001',
      senderId: 'peer-sender-1',
      seq: 1,
      lamport: 1,
      sentAt: Date.now(),
      text: 'hello from peer'
    });
    sseHandle.push(`data: ${JSON.stringify(snapMsg)}\n\n`);
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(inst.currentText, '', 'unverified snapshot must wait for liveness-pong');

    const pingFetch = envState.fetches.find((f) => f.url === '/api/send');
    assert.ok(pingFetch, 'expected liveness-ping POST');
    const pingEnc = JSON.parse(pingFetch.init.body);
    const pingPlain = JSON.parse(new TextDecoder().decode(await inst.decryptPayload(pingEnc.ciphertext, pingEnc.iv)));
    assert.equal(pingPlain.type, 'liveness-ping');
    assert.equal(pingPlain.targetSenderId, 'peer-sender-1');

    // Responding with a matching liveness-pong verifies the sender and applies the snapshot.
    const pongMsg = await inst.encryptPayload({
      type: 'liveness-pong',
      nonce: pingPlain.nonce,
      senderId: 'peer-sender-1',
      sentAt: Date.now()
    });
    await inst.handleIncomingMessage(JSON.stringify(pongMsg));
    assert.equal(inst.currentText, 'hello from peer');

    // Replayed sync-response with wrong nonce is rejected.
    const badSyncResp = await inst.encryptPayload({
      type: 'sync-response',
      nonce: 'wrong-nonce-123456',
      senderId: 'peer-sender-1',
      lamport: 99,
      authorId: 'peer-sender-1',
      sentAt: Date.now(),
      text: 'stale replay'
    });
    await inst.handleIncomingMessage(JSON.stringify(badSyncResp));
    assert.equal(inst.currentText, 'hello from peer');

    // Valid sync-response with matching nonce applies once, then rejects replay.
    const validNonce = inst.pendingSyncNonce;
    assert.ok(validNonce);
    const goodSyncResp = await inst.encryptPayload({
      type: 'sync-response',
      nonce: validNonce,
      senderId: 'peer-sender-2',
      lamport: 2,
      authorId: 'peer-sender-2',
      sentAt: Date.now(),
      text: 'synced text'
    });
    await inst.handleIncomingMessage(JSON.stringify(goodSyncResp));
    assert.equal(inst.currentText, 'synced text');

    const replaySyncResp = await inst.encryptPayload({
      type: 'sync-response',
      nonce: validNonce,
      senderId: 'peer-sender-2',
      lamport: 50,
      authorId: 'peer-sender-2',
      sentAt: Date.now(),
      text: 'replayed sync text'
    });
    await inst.handleIncomingMessage(JSON.stringify(replaySyncResp));
    assert.equal(inst.currentText, 'synced text');

    // Stale replayed file-share event (>5m skew) is rejected WITH visible warning toast.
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
    await inst.handleIncomingMessage(JSON.stringify(staleFileMsg));
    assert.equal(app.sharedFiles.get().length, 0);
    assert.equal(app.statusToast.get().level, 'warning');
    assert.match(app.statusToast.get().title, /clock skew/i);

    // Moderate clock skew (90s — previously dropped at 60s) now succeeds.
    const skewedFileMsg = await inst.encryptPayload({
      type: 'file-share',
      sentAt: Date.now() - 90 * 1000,
      file: {
        id: 'incoming-90s',
        name: 'report90.txt',
        size: '0.5 KB',
        time: '12:00:30',
        dataUrl: 'data:text/plain;base64,SGVsbG8='
      }
    });
    await inst.handleIncomingMessage(JSON.stringify(skewedFileMsg));
    assert.equal(app.sharedFiles.get().length, 1);
    assert.equal(app.sharedFiles.get()[0].name, 'report90.txt');

    inst.leaveRoom();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(sseHandle.isAborted(), true);
    assert.equal(app.isJoined.get(), false);
    assert.equal(app.roomName.get(), '');
    assert.equal(app.roomPass.get(), '');
    assert.equal(inst.roomAuthToken, null);
    assert.equal(inst.currentText, '');
    assert.equal(sessionStorage.getItem('pd_room'), null);
    assert.equal(sessionStorage.getItem('pd_pass'), null);
  });

  it('converges concurrent edits on the same line without duplicating text and notifies both peers', async () => {
    const peerA = createAppInstance();
    const peerB = createAppInstance();
    const secrets = await peerA.deriveKey('shared-secret-1234', 'concurrentRoom');
    for (const peer of [peerA, peerB]) {
      peer.cryptoKey = secrets.cryptoKey;
      peer.serverRoomId = secrets.serverRoomId;
      peer.roomAuthToken = secrets.roomAuthToken;
      peer.isReady = true;
    }
    peerA.clientId = 'peer-aaa-0001';
    peerB.clientId = 'peer-bbb-0002';
    peerA.markSenderLive(peerB.clientId);
    peerB.markSenderLive(peerA.clientId);

    const sentFrames = [];
    envState.fetchHandler = async (_url, init) => {
      sentFrames.push(init.body);
      return { ok: true, status: 200 };
    };

    const taA = createMockNode(1, 'TEXTAREA');
    taA.value = 'Remove-Item C:\\temp\\a.log';
    const taB = createMockNode(1, 'TEXTAREA');
    taB.value = 'Remove-Item C:\\temp\\b.log';

    peerA.handleTextEdit({ target: taA });
    peerB.handleTextEdit({ target: taB });
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(sentFrames.length, 2);

    // Cross-deliver both concurrent snapshots; both peers get explicit conflict toasts.
    await peerA.handleIncomingMessage(sentFrames[1]);
    assert.match(app.statusToast.get().title, /concurrent edit resolved/i);
    await peerB.handleIncomingMessage(sentFrames[0]);
    assert.match(app.statusToast.get().title, /concurrent edit discarded/i);

    assert.equal(peerA.currentText, 'Remove-Item C:\\temp\\b.log');
    assert.equal(peerB.currentText, 'Remove-Item C:\\temp\\b.log');
    assert.equal(peerA.currentText.split('\n').length, 1);
    assert.equal(peerB.currentText.split('\n').length, 1);
  });

  it('syncs late joiners past Lamport 10,000 even when the pad is empty', async () => {
    const existing = createAppInstance();
    const newcomer = createAppInstance();
    const secrets = await existing.deriveKey('late-join-pass-1234', 'lateJoinRoom1');
    for (const peer of [existing, newcomer]) {
      peer.cryptoKey = secrets.cryptoKey;
      peer.serverRoomId = secrets.serverRoomId;
      peer.roomAuthToken = secrets.roomAuthToken;
      peer.isReady = true;
    }
    existing.clientId = 'peer-existing-1';
    newcomer.clientId = 'peer-newcomer-2';
    existing.textLamport = 10500;
    existing.textAuthorId = existing.clientId;
    existing.localSeq = 42;
    existing.currentText = ''; // Empty pad after many prior edits!

    const sent = [];
    envState.fetchHandler = async (_url, init) => {
      sent.push(init.body);
      return { ok: true, status: 200 };
    };

    newcomer.pendingSyncNonce = 'newcomer-sync-nonce-1';
    const syncReq = await newcomer.encryptPayload({
      type: 'sync-request',
      nonce: newcomer.pendingSyncNonce,
      senderId: newcomer.clientId,
      sentAt: Date.now()
    });
    await existing.handleIncomingMessage(JSON.stringify(syncReq));
    await new Promise((r) => setTimeout(r, 380));
    assert.equal(sent.length, 1, 'existing peer must answer sync-request even when text is empty');

    await newcomer.handleIncomingMessage(sent[0]);
    assert.equal(newcomer.textLamport, 10500);
    assert.equal(newcomer.verifiedLiveSenders.has(existing.clientId), true);
    assert.equal(newcomer.senderLastSeq.get(existing.clientId), 42);

    // Subsequent edit at lamport 10501 is accepted instead of rejected as a jump.
    const nextEdit = await existing.encryptPayload({
      type: 'text-snapshot',
      id: 'snap-after-empty',
      senderId: existing.clientId,
      seq: 43,
      lamport: 10501,
      sentAt: Date.now(),
      text: 'Write-Host "recovered"'
    });
    await newcomer.handleIncomingMessage(JSON.stringify(nextEdit));
    assert.equal(newcomer.currentText, 'Write-Host "recovered"');
  });

  it('enforces Receive-Only (PAW) mode with explicit Accept/Discard staging', async () => {
    const paw = createAppInstance();
    const secrets = await paw.deriveKey('paw-mode-pass-1234', 'pawModeRoom1');
    paw.cryptoKey = secrets.cryptoKey;
    paw.serverRoomId = secrets.serverRoomId;
    paw.roomAuthToken = secrets.roomAuthToken;
    paw.isReady = true;
    paw.currentText = 'initial script';
    paw.textLamport = 1;
    paw.markSenderLive('tier2-sender-1');
    app.receiveOnlyMode.set(true);

    // Local edits and pastes are blocked.
    const ta = createMockNode(1, 'TEXTAREA');
    ta.value = 'local tampering';
    paw.handleTextEdit({ target: ta });
    assert.equal(paw.currentText, 'initial script');
    assert.equal(ta.value, 'initial script');

    let pastePrevented = false;
    paw.handlePaste({
      target: ta,
      preventDefault() { pastePrevented = true; },
      clipboardData: { getData: () => 'pasted text' }
    });
    assert.equal(pastePrevented, true);
    assert.equal(paw.currentText, 'initial script');

    // Incoming update is staged, NOT applied automatically.
    const incoming1 = await paw.encryptPayload({
      type: 'text-snapshot',
      id: 'paw-snap-0001',
      senderId: 'tier2-sender-1',
      seq: 1,
      lamport: 2,
      sentAt: Date.now(),
      text: 'unwanted update'
    });
    await paw.handleIncomingMessage(JSON.stringify(incoming1));
    assert.equal(paw.currentText, 'initial script');
    assert.equal(app.pendingRemoteUpdate.get().text, 'unwanted update');

    // Discard leaves currentText untouched while advancing Lamport counter.
    paw.discardPendingUpdate();
    assert.equal(app.pendingRemoteUpdate.get(), null);
    assert.equal(paw.currentText, 'initial script');
    assert.equal(paw.textLamport, 2);

    // Accept applies the next staged update.
    const incoming2 = await paw.encryptPayload({
      type: 'text-snapshot',
      id: 'paw-snap-0002',
      senderId: 'tier2-sender-1',
      seq: 2,
      lamport: 3,
      sentAt: Date.now(),
      text: 'approved script'
    });
    await paw.handleIncomingMessage(JSON.stringify(incoming2));
    assert.equal(paw.currentText, 'initial script');
    paw.acceptPendingUpdate();
    assert.equal(app.pendingRemoteUpdate.get(), null);
    assert.equal(paw.currentText, 'approved script');
    assert.equal(paw.textLamport, 3);
  });

  it('flags hidden BiDi and Unicode Tag characters inside shared file contents without altering bytes', async () => {
    const inst = createAppInstance();
    const scriptText = 'Write-Host "\u202Eevil\u{E0041}"';
    const b64 = app.bytesToBase64(new TextEncoder().encode(scriptText));
    const dataUrl = `data:text/plain;base64,${b64}`;

    inst.addEphemeralFile({
      id: 'hidden-unicode-file',
      name: 'helper.ps1',
      size: '0.1 KB',
      time: '12:00:00',
      dataUrl
    });

    assert.equal(app.sharedFiles.get().length, 1);
    assert.equal(app.sharedFiles.get()[0].hiddenUnicodeCount, 2);
    assert.equal(app.sharedFiles.get()[0].dataUrl, `data:application/octet-stream;base64,${b64}`);
    assert.equal(app.statusToast.get().level, 'warning');
    assert.match(app.statusToast.get().title, /hidden unicode/i);
  });

  it('rejects replayed text snapshots (duplicate id, old seq, and stale sentAt)', async () => {
    const inst = createAppInstance();
    const { cryptoKey, serverRoomId, roomAuthToken } = await inst.deriveKey('replay-pass-1234', 'replayRoom1');
    inst.cryptoKey = cryptoKey;
    inst.serverRoomId = serverRoomId;
    inst.roomAuthToken = roomAuthToken;
    inst.markSenderLive('sender-alpha-1');

    const first = await inst.encryptPayload({
      type: 'text-snapshot',
      id: 'txt-id-0001',
      senderId: 'sender-alpha-1',
      seq: 2,
      lamport: 2,
      sentAt: Date.now(),
      text: 'version 2'
    });
    await inst.handleIncomingMessage(JSON.stringify(first));
    assert.equal(inst.currentText, 'version 2');

    // Duplicate message ID rejected.
    const dupId = await inst.encryptPayload({
      type: 'text-snapshot',
      id: 'txt-id-0001',
      senderId: 'sender-alpha-1',
      seq: 3,
      lamport: 3,
      sentAt: Date.now(),
      text: 'version 3 dup'
    });
    await inst.handleIncomingMessage(JSON.stringify(dupId));
    assert.equal(inst.currentText, 'version 2');

    // Non-increasing seq rejected.
    const oldSeq = await inst.encryptPayload({
      type: 'text-snapshot',
      id: 'txt-id-0002',
      senderId: 'sender-alpha-1',
      seq: 1,
      lamport: 99,
      sentAt: Date.now(),
      text: 'old seq attack'
    });
    await inst.handleIncomingMessage(JSON.stringify(oldSeq));
    assert.equal(inst.currentText, 'version 2');

    // Stale sentAt rejected with clock-skew warning toast.
    const staleText = await inst.encryptPayload({
      type: 'text-snapshot',
      id: 'txt-id-0003',
      senderId: 'sender-alpha-1',
      seq: 5,
      lamport: 100,
      sentAt: Date.now() - app.TEXT_REPLAY_WINDOW_MS - 5000,
      text: 'replayed old text'
    });
    await inst.handleIncomingMessage(JSON.stringify(staleText));
    assert.equal(inst.currentText, 'version 2');
    assert.equal(app.statusToast.get().level, 'warning');
    assert.match(app.statusToast.get().title, /clock skew/i);
  });

  it('defends against adversarial in-room peers (Lamport freeze, malicious files, sync flood)', async () => {
    const inst = createAppInstance();
    const { cryptoKey, serverRoomId, roomAuthToken } = await inst.deriveKey('adv-peer-pass-1234', 'adversarialRoom');
    inst.cryptoKey = cryptoKey;
    inst.serverRoomId = serverRoomId;
    inst.roomAuthToken = roomAuthToken;
    inst.isReady = true;
    inst.currentText = 'safe baseline';
    inst.textLamport = 1;
    inst.textAuthorId = inst.clientId;

    // 1. Lamport MAX_SAFE_INTEGER and excessive jump snapshots are rejected.
    const maxSafeSnap = await inst.encryptPayload({
      type: 'text-snapshot',
      id: 'adv-snap-max',
      senderId: 'evil-peer-0001',
      seq: 1,
      lamport: Number.MAX_SAFE_INTEGER,
      sentAt: Date.now(),
      text: 'freeze attack'
    });
    await inst.handleIncomingMessage(JSON.stringify(maxSafeSnap));
    assert.equal(inst.currentText, 'safe baseline');
    assert.equal(inst.textLamport, 1);

    const jumpSnap = await inst.encryptPayload({
      type: 'text-snapshot',
      id: 'adv-snap-jump',
      senderId: 'evil-peer-0001',
      seq: 2,
      lamport: inst.textLamport + app.MAX_LAMPORT_JUMP + 1,
      sentAt: Date.now(),
      text: 'jump attack'
    });
    await inst.handleIncomingMessage(JSON.stringify(jumpSnap));
    assert.equal(inst.currentText, 'safe baseline');
    assert.equal(inst.textLamport, 1);

    // Honest local edit still increments Lamport and sends normally.
    const ta = createMockNode(1, 'TEXTAREA');
    ta.value = 'honest edit after attack';
    inst.handleTextEdit({ target: ta });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(inst.currentText, 'honest edit after attack');
    assert.equal(inst.textLamport, 2);

    // 2. Malicious sync-response with MAX_SAFE_INTEGER lamport is rejected.
    inst.pendingSyncNonce = 'valid-sync-nonce-123456';
    const maxSafeSync = await inst.encryptPayload({
      type: 'sync-response',
      nonce: 'valid-sync-nonce-123456',
      senderId: 'evil-peer-0001',
      lamport: Number.MAX_SAFE_INTEGER,
      authorId: 'evil-peer-0001',
      sentAt: Date.now(),
      text: 'sync freeze attack'
    });
    await inst.handleIncomingMessage(JSON.stringify(maxSafeSync));
    assert.equal(inst.currentText, 'honest edit after attack');
    assert.equal(inst.textLamport, 2);

    // 3. Malicious file-share records are rejected or sanitized safely.
    const jsFile = await inst.encryptPayload({
      type: 'file-share',
      sentAt: Date.now(),
      file: {
        id: 'evil-file-1',
        name: 'payload.html',
        size: '1 KB',
        time: '12:00:00',
        dataUrl: 'javascript:alert(1)'
      }
    });
    const longNameFile = await inst.encryptPayload({
      type: 'file-share',
      sentAt: Date.now(),
      file: {
        id: 'evil-file-2',
        name: 'a'.repeat(300),
        size: '1 KB',
        time: '12:00:00',
        dataUrl: 'data:text/plain;base64,SGVsbG8='
      }
    });
    const bidiFile = await inst.encryptPayload({
      type: 'file-share',
      sentAt: Date.now(),
      file: {
        id: 'bidi-file-3',
        name: '\u202Egpj.exe',
        size: '1 KB',
        time: '12:00:00',
        dataUrl: 'data:text/html;base64,PGI+eDwvYj4='
      }
    });
    await inst.handleIncomingMessage(JSON.stringify(jsFile));
    await inst.handleIncomingMessage(JSON.stringify(longNameFile));
    assert.equal(app.sharedFiles.get().length, 0);
    await inst.handleIncomingMessage(JSON.stringify(bidiFile));
    assert.equal(app.sharedFiles.get().length, 1);
    assert.equal(app.sharedFiles.get()[0].name, '_gpj.exe');
    assert.equal(app.sharedFiles.get()[0].dataUrl, 'data:application/octet-stream;base64,PGI+eDwvYj4=');

    // 4. Rapid sync-request flood coalesces into a single reply timer (no amplification).
    envState.fetches.length = 0;
    for (let i = 0; i < 5; i++) {
      const req = await inst.encryptPayload({
        type: 'sync-request',
        nonce: `flood-nonce-000000${i}`,
        senderId: 'evil-peer-0002',
        sentAt: Date.now()
      });
      await inst.handleIncomingMessage(JSON.stringify(req));
    }
    await new Promise((r) => setTimeout(r, 380));
    assert.equal(envState.fetches.length, 1);
  });

  it('handles sendEncryptedPayload size limits (single-base64 capacity), error toasts, retries, and 429 file alerts', async () => {
    const inst = createAppInstance();
    const { cryptoKey, serverRoomId, roomAuthToken } = await inst.deriveKey('pass-for-send-1234', 'sendRoom12');
    inst.cryptoKey = cryptoKey;
    inst.serverRoomId = serverRoomId;
    inst.roomAuthToken = roomAuthToken;

    // 170 KB plain text now fits within 256 KiB (no double-base64 overhead).
    const fits170k = await inst.sendEncryptedPayload({ type: 'text-snapshot', text: 'x'.repeat(170 * 1024) }, 0, false);
    assert.equal(fits170k, true);

    envState.fetches.length = 0;
    const tooLarge = await inst.sendEncryptedPayload({ data: 'x'.repeat(300 * 1024) }, 0, false);
    assert.equal(tooLarge, false);
    assert.equal(envState.fetches.length, 0);
    assert.equal(app.statusToast.get().level, 'error');
    assert.match(app.statusToast.get().title, /too large/i);

    let attempts = 0;
    envState.fetchHandler = async () => {
      attempts++;
      if (attempts === 1) return { ok: false, status: 429 };
      return { ok: true, status: 200 };
    };
    const sent = await inst.sendEncryptedPayload({ type: 'text-snapshot', text: 'ok' }, 1, false);
    assert.equal(sent, true);
    assert.equal(attempts, 2);

    envState.fetchHandler = async () => ({ ok: false, status: 429 });
    const fileSent = await inst.sendEncryptedPayload({ type: 'file-share' }, 2, true);
    assert.equal(fileSent, false);
    assert.equal(envState.alerts.length, 1);
  });

  it('strips BiDi/zero-width chars on paste with warning toast and handles editor UI controls', async () => {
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

    // Tab and Paste editing with BiDi + zero-width stripping warning.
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
      clipboardData: { getData: () => 'X\r\n\u202E\u200B\x00Y' }
    });
    assert.equal(pastePrevented, true);
    assert.equal(ta.value, 'a\tX\nYb');
    assert.equal(app.statusToast.get().level, 'warning');
    assert.match(app.statusToast.get().title, /hidden characters/i);
  });
});
