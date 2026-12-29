import './prism.js';
import { LitElement } from 'lit';
import { SignalWatcher } from '@lit-labs/signals';

import {
  MAX_FILE_SIZE_BYTES,
  FILE_RATE_LIMIT_MS,
  FILE_TTL_MS,
  FILE_REPLAY_WINDOW_MS,
  TEXT_REPLAY_WINDOW_MS,
  MIN_PASSWORD_LENGTH,
  MAX_SHARED_FILES,
  MAX_SEEN_FILE_IDS,
  MAX_SEEN_TEXT_IDS,
  MAX_TRACKED_SENDERS,
  MAX_TEXT_BODY_BYTES,
  MAX_FILE_BODY_BYTES,
  MAX_LAMPORT_JUMP,
  MAX_LAMPORT_VALUE,
  LIVENESS_TIMEOUT_MS,
  MAX_PENDING_LIVENESS,
  MAX_SEEN_PING_NONCES,
  ROOM_NAME_RE
} from './constants.js';
import {
  purgeLegacyCredentials,
  roomName,
  roomPass,
  isJoined,
  connStatus,
  sharedFiles,
  showPass,
  showJoinedPass,
  fileToast,
  statusToast,
  showStartupNotifPrompt,
  receiveOnlyMode,
  pendingRemoteUpdate
} from './state.js';
import {
  isSafeDataUrl,
  toSafeOctetStreamDataUrl,
  bytesToBase64,
  base64ToBytes,
  isValidFileRecord,
  sanitizeDownloadName,
  inspectAndSanitizeSharedText,
  inspectFileDataUrlForHiddenUnicode,
  sanitizeSharedText,
  escapeHtml
} from './encoding.js';
import {
  deriveRoomSecrets,
  encryptJsonPayload,
  decryptJsonPayload,
  generateRandomBase64Url
} from './crypto.js';
import { openAuthenticatedSSE } from './sse.js';
import {
  detectLanguage,
  buildSafeTokenClassName,
  fallbackTokenize,
  fallbackHighlight,
  serializePrismTokensSafely,
  appendTokensToDom,
  highlightCode,
  renderHighlightedCode,
  formatDisplayLang
} from './highlight.js';
import { renderApp } from './templates.js';

function isValidIdString(val, minLen = 8, maxLen = 64) {
  return typeof val === 'string' && val.length >= minLen && val.length <= maxLen;
}

class TierDropApp extends SignalWatcher(LitElement) {
  // Use Light DOM so style.css applies cleanly everywhere
  createRenderRoot() {
    return this;
  }

  static properties = {
    selectedLang: { type: String },
    isWrap: { type: Boolean },
    isMaximized: { type: Boolean },
    copySuccess: { type: Boolean },
    showPass: { type: Boolean }
  };

  constructor() {
    super();
    this.sseClient = null;
    this.cryptoKey = null;
    this.serverRoomId = null;
    this.roomAuthToken = null;
    this.lastFileSentAt = 0;
    this.fileTimers = new Map();
    this.localFileIds = new Set();
    this.seenFileIds = new Set();
    this.seenTextIds = new Set();
    this.senderLastSeq = new Map();
    this.verifiedLiveSenders = new Set();
    this.pendingUnverifiedSnapshots = new Map();
    this.seenPingNonces = new Set();
    this.syncReplyTimer = null;
    this.toastTimer = null;
    this.statusToastTimer = null;

    this.selectedLang = localStorage.getItem('pd_lang') || 'auto';
    this.isWrap = localStorage.getItem('pd_wrap') === 'true';
    this.isMaximized = false;
    this.copySuccess = false;
    this.showPass = false;
    this.detectedLang = 'javascript';
    this._editorReady = false;

    this.resetSyncState();

    if (roomName.get() && roomPass.get()) {
      this.joinRoom(null);
    }
  }

  showStatusToast(level, title, message, durationMs = 6000) {
    if (this.statusToastTimer) {
      clearTimeout(this.statusToastTimer);
      this.statusToastTimer = null;
    }
    statusToast.set({ level, title, message });
    if (durationMs > 0) {
      this.statusToastTimer = setTimeout(() => {
        this.statusToastTimer = null;
        statusToast.set(null);
      }, durationMs);
    }
  }

  clearStatusToast() {
    if (this.statusToastTimer) {
      clearTimeout(this.statusToastTimer);
      this.statusToastTimer = null;
    }
    statusToast.set(null);
  }

  warnClockSkew(label, skewMs, windowMs, throttle = false) {
    const now = Date.now();
    if (throttle && now - this.lastSkewWarnAt < 10000) return;
    if (throttle) this.lastSkewWarnAt = now;
    const skewSec = Math.round(skewMs / 1000);
    const maxSec = Math.round(windowMs / 1000);
    this.showStatusToast(
      'warning',
      `${label} rejected (clock skew)`,
      `Clocks differ by ~${skewSec}s (max ${maxSec}s). Check system time.`,
      8000
    );
  }

  clearEphemeralFiles() {
    if (this.fileTimers) {
      for (const timerId of this.fileTimers.values()) {
        clearTimeout(timerId);
      }
      this.fileTimers.clear();
    }
    if (this.localFileIds) {
      this.localFileIds.clear();
    }
    if (this.toastTimer) {
      clearTimeout(this.toastTimer);
      this.toastTimer = null;
    }
    fileToast.set(null);
    sharedFiles.set([]);
  }

  clearPendingLiveness() {
    if (!this.pendingUnverifiedSnapshots) return;
    for (const entry of this.pendingUnverifiedSnapshots.values()) {
      clearTimeout(entry.timer);
    }
    this.pendingUnverifiedSnapshots.clear();
  }

  resetSyncState() {
    if (this.syncReplyTimer) {
      clearTimeout(this.syncReplyTimer);
      this.syncReplyTimer = null;
    }
    this.clearPendingLiveness();
    this.currentText = '';
    this.textLamport = 0;
    this.textAuthorId = '';
    this.localSeq = 0;
    this.clientId = generateRandomBase64Url(12);
    this.pendingSyncNonce = null;
    this.pendingSyncReplyNonce = null;
    this.lastSkewWarnAt = 0;
    this.seenTextIds = new Set();
    this.senderLastSeq = new Map();
    this.verifiedLiveSenders = new Set();
    this.pendingUnverifiedSnapshots = new Map();
    this.seenPingNonces = new Set();
    this.seenFileIds = new Set();
    pendingRemoteUpdate.set(null);
    this.clearEphemeralFiles();
    this.clearStatusToast();
  }

  markSenderLive(senderId) {
    if (!isValidIdString(senderId, 8, 64)) return;
    if (this.verifiedLiveSenders.has(senderId)) {
      this.verifiedLiveSenders.delete(senderId);
    }
    this.verifiedLiveSenders.add(senderId);
    if (this.verifiedLiveSenders.size > MAX_TRACKED_SENDERS) {
      const oldest = this.verifiedLiveSenders.values().next().value;
      this.verifiedLiveSenders.delete(oldest);
    }
  }

  recordSeenPingNonce(nonce) {
    this.seenPingNonces.add(nonce);
    if (this.seenPingNonces.size > MAX_SEEN_PING_NONCES) {
      const oldest = this.seenPingNonces.values().next().value;
      this.seenPingNonces.delete(oldest);
    }
  }

  stagePendingUpdate(cleanText, lamport, authorId, strippedInvisibleCount) {
    pendingRemoteUpdate.set({
      text: cleanText,
      lamport,
      authorId,
      strippedInvisibleCount,
      lines: cleanText.split('\n').length,
      chars: cleanText.length
    });
  }

  toggleReceiveOnlyMode() {
    receiveOnlyMode.set(!receiveOnlyMode.get());
  }

  acceptPendingUpdate() {
    const pending = pendingRemoteUpdate.get();
    if (!pending) return;
    pendingRemoteUpdate.set(null);
    this.textLamport = Math.max(this.textLamport, pending.lamport);
    this.textAuthorId = pending.authorId;
    this.currentText = pending.text;
    this.applyTextToDom(pending.text);
    if (pending.strippedInvisibleCount > 0) {
      this.showStatusToast(
        'warning',
        'Hidden characters removed',
        `Stripped ${pending.strippedInvisibleCount} hidden BiDi/zero-width/tag character(s) from accepted text.`
      );
    }
  }

  discardPendingUpdate() {
    const pending = pendingRemoteUpdate.get();
    if (!pending) return;
    pendingRemoteUpdate.set(null);
    // Advance Lamport counter so future edits are not rejected as an implausible jump.
    this.textLamport = Math.max(this.textLamport, pending.lamport);
  }

  recordSeenTextId(id) {
    this.seenTextIds.add(id);
    if (this.seenTextIds.size > MAX_SEEN_TEXT_IDS) {
      const oldest = this.seenTextIds.values().next().value;
      this.seenTextIds.delete(oldest);
    }
  }

  recordSenderSeq(senderId, seq) {
    if (this.senderLastSeq.has(senderId)) {
      this.senderLastSeq.delete(senderId);
    }
    this.senderLastSeq.set(senderId, seq);
    if (this.senderLastSeq.size > MAX_TRACKED_SENDERS) {
      const oldest = this.senderLastSeq.keys().next().value;
      this.senderLastSeq.delete(oldest);
    }
  }

  async requestNotificationPermission() {
    if (typeof window === 'undefined' || !('Notification' in window)) {
      showStartupNotifPrompt.set(false);
      return 'unsupported';
    }
    if (Notification.permission === 'granted' || Notification.permission === 'denied') {
      showStartupNotifPrompt.set(false);
      return Notification.permission;
    }
    // Never call Notification.requestPermission() without transient user activation,
    // otherwise Chromium/Edge will automatically block notifications for the origin.
    if (navigator.userActivation && !navigator.userActivation.isActive) {
      return Notification.permission;
    }
    try {
      const perm = await Notification.requestPermission();
      if (perm !== 'default') {
        showStartupNotifPrompt.set(false);
      }
      return perm;
    } catch (_) {
      return Notification.permission;
    }
  }

  ensureNotificationsAtStartup() {
    if (typeof window === 'undefined' || !('Notification' in window)) return;
    if (Notification.permission === 'default') {
      showStartupNotifPrompt.set(true);
      const onFirstInteraction = (e) => {
        window.removeEventListener('click', onFirstInteraction, true);
        window.removeEventListener('keydown', onFirstInteraction, true);
        this.boundStartupNotif = null;
        if (e && e.target && e.target.closest && e.target.closest('.startup-notif-dismiss')) {
          showStartupNotifPrompt.set(false);
          return;
        }
        if (Notification.permission === 'default') {
          this.requestNotificationPermission();
        } else {
          showStartupNotifPrompt.set(false);
        }
      };
      this.boundStartupNotif = onFirstInteraction;
      window.addEventListener('click', onFirstInteraction, true);
      window.addEventListener('keydown', onFirstInteraction, true);
    }
  }

  spawnBrowserNotification(fileRecord) {
    try {
      const notif = new Notification('Tier-Drop — File Shared', {
        body: `${fileRecord.name} (${fileRecord.size}) was added in room ${roomName.get()}`,
        icon: 'favicon.svg',
        tag: `tier-drop-file-${fileRecord.id}`
      });
      notif.onclick = () => {
        window.focus();
        notif.close();
      };
    } catch (_) {}
  }

  notifyFileShared(fileRecord) {
    // 1. Show in-app toast banner for immediate visual feedback on receiving clients
    if (this.toastTimer) {
      clearTimeout(this.toastTimer);
    }
    fileToast.set({
      name: fileRecord.name,
      size: fileRecord.size,
      time: fileRecord.time
    });
    this.toastTimer = setTimeout(() => {
      this.toastTimer = null;
      fileToast.set(null);
    }, 4500);

    // 2. Trigger native Browser Notification API (only if already granted; never requestPermission here
    // because SSE onmessage has no user gesture and browsers will auto-block unsolicited requests)
    if (typeof window !== 'undefined' && 'Notification' in window && Notification.permission === 'granted') {
      this.spawnBrowserNotification(fileRecord);
    }
  }

  addEphemeralFile(rawRecord) {
    if (!isValidFileRecord(rawRecord)) return;
    if (this.seenFileIds.has(rawRecord.id)) return;
    let current = sharedFiles.get();
    if (current.some(item => item.id === rawRecord.id)) return;

    // Cap sharedFiles to bound client memory by evicting the oldest entry first.
    if (current.length >= MAX_SHARED_FILES) {
      const oldest = current[0];
      const oldTimer = this.fileTimers.get(oldest.id);
      if (oldTimer) {
        clearTimeout(oldTimer);
        this.fileTimers.delete(oldest.id);
      }
      this.localFileIds.delete(oldest.id);
      current = current.slice(1);
    }

    const safeRecord = {
      id: rawRecord.id,
      name: sanitizeDownloadName(rawRecord.name),
      size: rawRecord.size,
      time: rawRecord.time,
      dataUrl: toSafeOctetStreamDataUrl(rawRecord.dataUrl),
      hiddenUnicodeCount: 0
    };

    const { hiddenUnicodeCount } = inspectFileDataUrlForHiddenUnicode(safeRecord.dataUrl);
    safeRecord.hiddenUnicodeCount = hiddenUnicodeCount;

    this.seenFileIds.add(safeRecord.id);
    if (this.seenFileIds.size > MAX_SEEN_FILE_IDS) {
      const firstSeen = this.seenFileIds.values().next().value;
      this.seenFileIds.delete(firstSeen);
    }

    sharedFiles.set([...current, safeRecord]);
    if (!this.localFileIds.has(safeRecord.id)) {
      this.notifyFileShared(safeRecord);
    }
    if (hiddenUnicodeCount > 0) {
      this.showStatusToast(
        'warning',
        'Hidden Unicode in file',
        `"${safeRecord.name}" contains ${hiddenUnicodeCount} hidden BiDi/zero-width/tag character(s). Inspect carefully before running.`,
        9000
      );
    }

    const timerId = setTimeout(() => {
      this.fileTimers.delete(safeRecord.id);
      this.localFileIds.delete(safeRecord.id);
      sharedFiles.set(sharedFiles.get().filter(item => item.id !== safeRecord.id));
    }, FILE_TTL_MS);
    this.fileTimers.set(safeRecord.id, timerId);
  }

  get root() {
    return this.renderRoot || this;
  }

  connectedCallback() {
    super.connectedCallback();
    this.ensureNotificationsAtStartup();
    this.boundKeydown = (e) => {
      if (e.key === 'Escape' && this.isMaximized) {
        this.toggleMaximize();
      }
    };
    window.addEventListener('keydown', this.boundKeydown);
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    window.removeEventListener('keydown', this.boundKeydown);
    if (this.boundStartupNotif) {
      window.removeEventListener('click', this.boundStartupNotif, true);
      window.removeEventListener('keydown', this.boundStartupNotif, true);
      this.boundStartupNotif = null;
    }
    if (this.sseClient) {
      this.sseClient.close();
      this.sseClient = null;
    }
    this.clearPendingLiveness();
    this.clearEphemeralFiles();
    this.clearStatusToast();
    if (this.syncReplyTimer) {
      clearTimeout(this.syncReplyTimer);
      this.syncReplyTimer = null;
    }
  }

  firstUpdated() {}

  updated(changedProperties) {
    super.updated(changedProperties);
    const textarea = this.root.querySelector('#sync-textarea');
    if (textarea) {
      const syncedText = sanitizeSharedText(this.currentText);
      if (!this._editorReady || textarea.value !== syncedText) {
        this._editorReady = true;
        textarea.value = syncedText;
        this.updateHighlight();
        this.updateCursorStats();
      } else if (changedProperties.has('isMaximized') || changedProperties.has('isWrap') || changedProperties.has('selectedLang')) {
        this.updateHighlight();
        this.updateCursorStats();
      }
    }
  }

  applyTextToDom(cleanText) {
    const textarea = this.root.querySelector('#sync-textarea');
    if (!textarea || textarea.value === cleanText) return;
    const maxPos = cleanText.length;
    const start = Math.min(textarea.selectionStart || 0, maxPos);
    const end = Math.min(textarea.selectionEnd || 0, maxPos);
    textarea.value = cleanText;
    try { textarea.setSelectionRange(start, end); } catch (_) {}
    this.updateHighlight();
    this.updateCursorStats();
  }

  updateHighlight() {
    const textarea = this.root.querySelector('#sync-textarea');
    const codeEl = this.root.querySelector('#highlight-code');
    const gutter = this.root.querySelector('#line-numbers');
    if (!textarea || !codeEl) return;

    const text = sanitizeSharedText(textarea.value || '');
    this.detectedLang = detectLanguage(text);

    let codeToHighlight = text;
    if (codeToHighlight.endsWith('\n')) {
      codeToHighlight += ' ';
    }

    const effectiveLang = this.selectedLang === 'auto' ? this.detectedLang : this.selectedLang;
    renderHighlightedCode(codeEl, codeToHighlight, effectiveLang);

    if (gutter) {
      const count = text.split('\n').length;
      let nums = '';
      for (let i = 1; i <= count; i++) {
        nums += i + '\n';
      }
      gutter.textContent = nums;
    }

    // Direct DOM update for language badges
    const badgeEl = this.root.querySelector('#badge-lang');
    const statLangEl = this.root.querySelector('#stat-lang');
    const display = this.getDisplayLang();
    if (badgeEl) badgeEl.textContent = display;
    if (statLangEl) statLangEl.textContent = display;
  }

  updateCursorStats() {
    const textarea = this.root.querySelector('#sync-textarea');
    if (!textarea) return;
    const val = textarea.value || '';
    const beforeCursor = val.substring(0, textarea.selectionStart || 0);
    const lines = beforeCursor.split('\n');
    const line = lines.length;
    const col = lines[lines.length - 1].length + 1;
    const totalLines = val.split('\n').length;
    const totalChars = val.length;

    // Direct DOM updates: 0 virtual DOM overhead, 0 re-render loops
    const posEl = this.root.querySelector('#stat-pos');
    const linesEl = this.root.querySelector('#stat-lines');
    const charsEl = this.root.querySelector('#stat-chars');
    if (posEl) posEl.textContent = `Ln ${line}, Col ${col}`;
    if (linesEl) linesEl.textContent = `${totalLines} ${totalLines === 1 ? 'line' : 'lines'}`;
    if (charsEl) charsEl.textContent = `${totalChars} chars`;
  }

  handleScroll(e) {
    const ta = e.target;
    const pre = this.root.querySelector('#highlight-pre');
    const gutter = this.root.querySelector('#line-numbers');
    if (pre) {
      pre.scrollTop = ta.scrollTop;
      pre.scrollLeft = ta.scrollLeft;
    }
    if (gutter) {
      gutter.scrollTop = ta.scrollTop;
    }
  }

  handlePaste(e) {
    if (receiveOnlyMode.get()) {
      e.preventDefault();
      return;
    }
    const clipboard = e.clipboardData || window.clipboardData;
    if (!clipboard) return;
    e.preventDefault();
    const rawText = clipboard.getData('text/plain') || '';
    const { text: cleanText, strippedInvisibleCount } = inspectAndSanitizeSharedText(rawText);
    if (strippedInvisibleCount > 0) {
      this.showStatusToast(
        'warning',
        'Hidden characters removed',
        `Stripped ${strippedInvisibleCount} hidden BiDi/zero-width/tag character(s) from pasted text.`
      );
    }
    const ta = e.target;
    const start = ta.selectionStart ?? ta.value.length;
    const end = ta.selectionEnd ?? ta.value.length;
    ta.value = ta.value.substring(0, start) + cleanText + ta.value.substring(end);
    ta.selectionStart = ta.selectionEnd = start + cleanText.length;
    this.handleTextEdit({ target: ta });
  }

  handleTextEdit(e) {
    if (receiveOnlyMode.get()) {
      if (e && e.target && e.target.value !== this.currentText) {
        e.target.value = this.currentText;
      }
      return;
    }
    const { text: val, strippedInvisibleCount } = inspectAndSanitizeSharedText(e.target.value);
    if (strippedInvisibleCount > 0) {
      this.showStatusToast(
        'warning',
        'Hidden characters removed',
        `Stripped ${strippedInvisibleCount} hidden BiDi/zero-width/tag character(s) from text.`
      );
    }
    if (e.target.value !== val) {
      const pos = Math.min(e.target.selectionStart || 0, val.length);
      e.target.value = val;
      try { e.target.setSelectionRange(pos, pos); } catch (_) {}
    }
    if (val !== this.currentText) {
      this.currentText = val;
      this.localSeq += 1;
      this.textLamport += 1;
      this.textAuthorId = this.clientId;
      const msgId = generateRandomBase64Url(12);
      this.recordSeenTextId(msgId);
      if (this.isReady) {
        this.sendEncryptedPayload({
          type: 'text-snapshot',
          id: msgId,
          senderId: this.clientId,
          seq: this.localSeq,
          lamport: this.textLamport,
          sentAt: Date.now(),
          text: val
        });
      }
    }
    this.updateHighlight();
    this.updateCursorStats();
  }

  handleKeyDown(e) {
    if (receiveOnlyMode.get()) return;
    if (e.key === 'Tab') {
      e.preventDefault();
      const ta = e.target;
      const start = ta.selectionStart;
      const end = ta.selectionEnd;
      ta.value = ta.value.substring(0, start) + '\t' + ta.value.substring(end);
      ta.selectionStart = ta.selectionEnd = start + 1;
      this.handleTextEdit(e);
    }
  }

  toggleMaximize() {
    this.isMaximized = !this.isMaximized;
    document.body.classList.toggle('is-maximized', this.isMaximized);
    setTimeout(() => {
      const ta = this.root.querySelector('#sync-textarea');
      if (ta) ta.focus();
    }, 50);
  }

  toggleWrap() {
    this.isWrap = !this.isWrap;
    localStorage.setItem('pd_wrap', this.isWrap);
  }

  handleLangChange(e) {
    this.selectedLang = e.target.value;
    localStorage.setItem('pd_lang', this.selectedLang);
    this.updateHighlight();
  }

  async copyCode() {
    const ta = this.root.querySelector('#sync-textarea');
    if (!ta) return;
    try {
      await navigator.clipboard.writeText(ta.value);
      this.copySuccess = true;
      setTimeout(() => { this.copySuccess = false; }, 2000);
    } catch (_) {
      ta.select();
      document.execCommand('copy');
      this.copySuccess = true;
      setTimeout(() => { this.copySuccess = false; }, 2000);
    }
  }

  getDisplayLang() {
    return formatDisplayLang(this.selectedLang, this.detectedLang);
  }

  deriveKey(password, salt) {
    return deriveRoomSecrets(password, salt);
  }

  encryptPayload(obj) {
    return encryptJsonPayload(this.cryptoKey, this.serverRoomId, obj);
  }

  decryptPayload(cipherInput, ivInput) {
    return decryptJsonPayload(this.cryptoKey, this.serverRoomId, cipherInput, ivInput);
  }

  generateRoom() {
    // 16 cryptographically random bytes = 128 bits of entropy (22 base64url chars)
    const generated = generateRandomBase64Url(16);
    roomName.set(generated);
    sessionStorage.setItem('pd_room', generated);
  }

  generatePass() {
    // 18 cryptographically random bytes = 144 bits of entropy (24 base64url chars)
    const generated = generateRandomBase64Url(18);
    roomPass.set(generated);
    showPass.set(true);
    const input = this.root.querySelector('#pass-input');
    if (input) input.type = 'text';
  }

  toggleShowPass(e) {
    if (e) e.preventDefault();
    const next = !showPass.get();
    showPass.set(next);
    const input = this.root.querySelector('#pass-input');
    if (input) input.type = next ? 'text' : 'password';
  }

  async copyText(text) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.className = 'sr-copy-textarea';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
  }

  applyVerifiedTextSnapshot(msg) {
    if (this.seenTextIds.has(msg.id)) return;
    const lastSeq = this.senderLastSeq.get(msg.senderId) || 0;
    if (msg.seq <= lastSeq) return;
    this.recordSeenTextId(msg.id);
    this.recordSenderSeq(msg.senderId, msg.seq);

    const { text: cleanText, strippedInvisibleCount } = inspectAndSanitizeSharedText(msg.text);
    const isNewer =
      msg.lamport > this.textLamport ||
      (msg.lamport === this.textLamport && msg.senderId > this.textAuthorId);

    if (!isNewer) {
      if (
        msg.lamport === this.textLamport &&
        msg.senderId !== this.textAuthorId &&
        cleanText !== this.currentText
      ) {
        this.showStatusToast(
          'info',
          'Concurrent edit discarded',
          'A peer edited at the same time; your version was kept.',
          6000
        );
      }
      return;
    }

    if (receiveOnlyMode.get()) {
      this.stagePendingUpdate(cleanText, msg.lamport, msg.senderId, strippedInvisibleCount);
      return;
    }

    const hadConcurrentSameLamport =
      msg.lamport === this.textLamport &&
      this.textAuthorId === this.clientId &&
      this.currentText !== cleanText;

    if (strippedInvisibleCount > 0) {
      this.showStatusToast(
        'warning',
        'Hidden characters removed',
        `Stripped ${strippedInvisibleCount} hidden BiDi/zero-width/tag character(s) from received text.`
      );
    } else if (hadConcurrentSameLamport) {
      this.showStatusToast(
        'info',
        'Concurrent edit resolved',
        'Synced newer peer edit; your conflicting edit was replaced.',
        6000
      );
    }

    this.textLamport = msg.lamport;
    this.textAuthorId = msg.senderId;
    this.currentText = cleanText;
    this.applyTextToDom(cleanText);
  }

  requestSenderLiveness(msg) {
    const existing = this.pendingUnverifiedSnapshots.get(msg.senderId);
    if (existing) {
      const prev = existing.msg;
      if (
        msg.lamport > prev.lamport ||
        (msg.lamport === prev.lamport && msg.seq > prev.seq)
      ) {
        existing.msg = msg;
      }
      return;
    }
    if (this.pendingUnverifiedSnapshots.size >= MAX_PENDING_LIVENESS) {
      const oldestKey = this.pendingUnverifiedSnapshots.keys().next().value;
      const oldestEntry = this.pendingUnverifiedSnapshots.get(oldestKey);
      if (oldestEntry) clearTimeout(oldestEntry.timer);
      this.pendingUnverifiedSnapshots.delete(oldestKey);
    }
    const nonce = generateRandomBase64Url(16);
    const timer = setTimeout(() => {
      const current = this.pendingUnverifiedSnapshots.get(msg.senderId);
      if (current && current.nonce === nonce) {
        this.pendingUnverifiedSnapshots.delete(msg.senderId);
      }
    }, LIVENESS_TIMEOUT_MS);
    this.pendingUnverifiedSnapshots.set(msg.senderId, { nonce, msg, timer });
    this.sendEncryptedPayload({
      type: 'liveness-ping',
      nonce,
      targetSenderId: msg.senderId,
      senderId: this.clientId,
      sentAt: Date.now()
    });
  }

  buildSenderSeqsSnapshot() {
    const out = {};
    for (const [sid, seq] of this.senderLastSeq.entries()) {
      out[sid] = seq;
    }
    if (this.localSeq > 0) {
      out[this.clientId] = this.localSeq;
    }
    return out;
  }

  mergeSenderSeqs(senderSeqs) {
    if (!senderSeqs || typeof senderSeqs !== 'object' || Array.isArray(senderSeqs)) return;
    let count = 0;
    for (const [sid, seq] of Object.entries(senderSeqs)) {
      if (count >= MAX_TRACKED_SENDERS) break;
      if (sid === this.clientId || !isValidIdString(sid, 8, 64)) continue;
      if (!Number.isSafeInteger(seq) || seq <= 0) continue;
      const existing = this.senderLastSeq.get(sid) || 0;
      if (seq > existing) {
        this.recordSenderSeq(sid, seq);
      }
      count++;
    }
  }

  async handleIncomingMessage(rawData) {
    try {
      const data = JSON.parse(rawData);
      if (!data || typeof data !== 'object' || data.type === 'connected') return;
      if (typeof data.ciphertext !== 'string' || typeof data.iv !== 'string') return;

      const decryptedBuf = await this.decryptPayload(data.ciphertext, data.iv);
      const msg = JSON.parse(new TextDecoder().decode(decryptedBuf));
      if (!msg || typeof msg !== 'object') return;

      if (msg.type === 'text-snapshot') {
        if (msg.senderId === this.clientId) return;
        if (
          !isValidIdString(msg.id, 8, 64) ||
          !isValidIdString(msg.senderId, 8, 64) ||
          !Number.isSafeInteger(msg.seq) ||
          msg.seq <= 0 ||
          !Number.isSafeInteger(msg.lamport) ||
          msg.lamport <= 0 ||
          msg.lamport > MAX_LAMPORT_VALUE ||
          msg.lamport > this.textLamport + MAX_LAMPORT_JUMP ||
          typeof msg.text !== 'string'
        ) {
          return;
        }
        if (typeof msg.sentAt !== 'number' || !Number.isFinite(msg.sentAt)) {
          this.warnClockSkew('Text update', 0, TEXT_REPLAY_WINDOW_MS, true);
          return;
        }
        const skewMs = Math.abs(Date.now() - msg.sentAt);
        if (skewMs > TEXT_REPLAY_WINDOW_MS) {
          this.warnClockSkew('Text update', skewMs, TEXT_REPLAY_WINDOW_MS, true);
          return;
        }
        if (this.seenTextIds.has(msg.id)) return;
        const lastSeq = this.senderLastSeq.get(msg.senderId) || 0;
        if (msg.seq <= lastSeq) return;

        if (!this.verifiedLiveSenders.has(msg.senderId)) {
          this.requestSenderLiveness(msg);
          return;
        }
        this.applyVerifiedTextSnapshot(msg);
      } else if (msg.type === 'liveness-ping') {
        if (
          msg.targetSenderId !== this.clientId ||
          msg.senderId === this.clientId ||
          !isValidIdString(msg.nonce, 16, 64) ||
          typeof msg.sentAt !== 'number' ||
          !Number.isFinite(msg.sentAt) ||
          Math.abs(Date.now() - msg.sentAt) > TEXT_REPLAY_WINDOW_MS ||
          this.seenPingNonces.has(msg.nonce)
        ) {
          return;
        }
        this.recordSeenPingNonce(msg.nonce);
        this.sendEncryptedPayload({
          type: 'liveness-pong',
          nonce: msg.nonce,
          senderId: this.clientId,
          sentAt: Date.now()
        });
      } else if (msg.type === 'liveness-pong') {
        if (
          msg.senderId === this.clientId ||
          !isValidIdString(msg.senderId, 8, 64) ||
          !isValidIdString(msg.nonce, 16, 64) ||
          typeof msg.sentAt !== 'number' ||
          !Number.isFinite(msg.sentAt) ||
          Math.abs(Date.now() - msg.sentAt) > TEXT_REPLAY_WINDOW_MS
        ) {
          return;
        }
        const entry = this.pendingUnverifiedSnapshots.get(msg.senderId);
        if (!entry || entry.nonce !== msg.nonce) return;
        clearTimeout(entry.timer);
        this.pendingUnverifiedSnapshots.delete(msg.senderId);
        this.markSenderLive(msg.senderId);
        this.applyVerifiedTextSnapshot(entry.msg);
      } else if (msg.type === 'sync-request') {
        if (
          msg.senderId === this.clientId ||
          !isValidIdString(msg.senderId, 8, 64) ||
          !isValidIdString(msg.nonce, 16, 64) ||
          (this.currentText.length === 0 && this.textLamport === 0)
        ) {
          return;
        }
        if (typeof msg.sentAt !== 'number' || !Number.isFinite(msg.sentAt)) return;
        const skewMs = Math.abs(Date.now() - msg.sentAt);
        if (skewMs > TEXT_REPLAY_WINDOW_MS) {
          this.warnClockSkew('Sync request', skewMs, TEXT_REPLAY_WINDOW_MS, true);
          return;
        }
        if (this.syncReplyTimer) clearTimeout(this.syncReplyTimer);
        const nonce = msg.nonce;
        this.pendingSyncReplyNonce = nonce;
        const delayMs = 80 + Math.floor(Math.random() * 250);
        this.syncReplyTimer = setTimeout(() => {
          this.syncReplyTimer = null;
          this.pendingSyncReplyNonce = null;
          if (!this.isReady || (this.currentText.length === 0 && this.textLamport === 0)) return;
          this.sendEncryptedPayload({
            type: 'sync-response',
            nonce,
            senderId: this.clientId,
            lamport: this.textLamport,
            authorId: this.textAuthorId || this.clientId,
            senderSeqs: this.buildSenderSeqsSnapshot(),
            text: this.currentText,
            sentAt: Date.now()
          });
        }, delayMs);
      } else if (msg.type === 'sync-response') {
        if (this.syncReplyTimer && msg.nonce && this.pendingSyncReplyNonce === msg.nonce) {
          clearTimeout(this.syncReplyTimer);
          this.syncReplyTimer = null;
          this.pendingSyncReplyNonce = null;
        }
        if (
          !this.pendingSyncNonce ||
          msg.nonce !== this.pendingSyncNonce ||
          msg.senderId === this.clientId ||
          !Number.isSafeInteger(msg.lamport) ||
          msg.lamport < 0 ||
          msg.lamport > MAX_LAMPORT_VALUE ||
          (this.textLamport > 0 && msg.lamport > this.textLamport + MAX_LAMPORT_JUMP) ||
          typeof msg.text !== 'string'
        ) {
          return;
        }
        if (typeof msg.sentAt !== 'number' || !Number.isFinite(msg.sentAt)) {
          this.warnClockSkew('Sync response', 0, TEXT_REPLAY_WINDOW_MS, true);
          return;
        }
        const skewMs = Math.abs(Date.now() - msg.sentAt);
        if (skewMs > TEXT_REPLAY_WINDOW_MS) {
          this.warnClockSkew('Sync response', skewMs, TEXT_REPLAY_WINDOW_MS, true);
          return;
        }
        // Consume nonce so replayed sync-response frames can never be applied later.
        this.pendingSyncNonce = null;
        this.markSenderLive(msg.senderId);
        this.mergeSenderSeqs(msg.senderSeqs);

        const incomingAuthor = isValidIdString(msg.authorId, 8, 64)
          ? msg.authorId
          : isValidIdString(msg.senderId, 8, 64)
            ? msg.senderId
            : '';
        const shouldApply =
          (this.textLamport === 0 && msg.lamport > 0) ||
          msg.lamport > this.textLamport ||
          (msg.lamport === this.textLamport && incomingAuthor > this.textAuthorId);
        if (!shouldApply) return;

        const { text: cleanText, strippedInvisibleCount } = inspectAndSanitizeSharedText(msg.text);
        if (receiveOnlyMode.get() && cleanText !== this.currentText) {
          this.stagePendingUpdate(cleanText, msg.lamport, incomingAuthor, strippedInvisibleCount);
          return;
        }
        if (strippedInvisibleCount > 0) {
          this.showStatusToast(
            'warning',
            'Hidden characters removed',
            `Stripped ${strippedInvisibleCount} hidden BiDi/zero-width/tag character(s) from synced text.`
          );
        }
        this.textLamport = msg.lamport;
        this.textAuthorId = incomingAuthor;
        this.currentText = cleanText;
        this.applyTextToDom(cleanText);
      } else if (msg.type === 'file-share') {
        if (typeof msg.sentAt !== 'number' || !Number.isFinite(msg.sentAt)) {
          this.showStatusToast(
            'warning',
            'File rejected (clock skew)',
            'Incoming file is missing a valid timestamp.',
            8000
          );
          return;
        }
        const skewMs = Math.abs(Date.now() - msg.sentAt);
        if (skewMs > FILE_REPLAY_WINDOW_MS) {
          this.warnClockSkew('File', skewMs, FILE_REPLAY_WINDOW_MS, false);
          return;
        }
        this.addEphemeralFile(msg.file);
      }
    } catch (err) {
      console.error('Decryption or sync error:', err);
    }
  }

  async joinRoom(e) {
    if (e) e.preventDefault();
    const r = roomName.get().trim();
    const p = roomPass.get().trim();
    if (!r || !p) {
      alert('Please provide both room name and password.');
      return;
    }
    if (!ROOM_NAME_RE.test(r)) {
      alert("Room name must be between 8 and 64 characters of [a-zA-Z0-9_-]. Consider using the 'Generate' button for a high-entropy room name.");
      return;
    }
    if (p.length < MIN_PASSWORD_LENGTH) {
      alert(`Room password must be at least ${MIN_PASSWORD_LENGTH} characters. Consider using the 'Generate' button for a high-entropy password.`);
      return;
    }

    sessionStorage.setItem('pd_room', r);
    sessionStorage.removeItem('pd_pass');

    if (e) {
      this.requestNotificationPermission();
    }

    // Ensure fresh state so previous room data never leaks into a newly joined room
    this.resetSyncState();
    const { cryptoKey, serverRoomId, roomAuthToken } = await this.deriveKey(p, r);
    this.cryptoKey = cryptoKey;
    this.serverRoomId = serverRoomId;
    this.roomAuthToken = roomAuthToken;

    isJoined.set(true);
    connStatus.set('Connecting...');
    this.isReady = false;
    this._editorReady = false;

    if (this.sseClient) {
      this.sseClient.close();
      this.sseClient = null;
    }

    this.sseClient = openAuthenticatedSSE({
      url: '/api/events',
      roomId: this.serverRoomId,
      roomAuthToken: this.roomAuthToken,
      onOpen: () => {
        connStatus.set('Connected');
        this.isReady = true;
        this.pendingSyncNonce = generateRandomBase64Url(16);
        this.sendEncryptedPayload({
          type: 'sync-request',
          nonce: this.pendingSyncNonce,
          senderId: this.clientId,
          sentAt: Date.now()
        });
      },
      onStatus: (status, httpCode) => {
        connStatus.set(status);
        if (httpCode === 429 || httpCode === 503) {
          this.showStatusToast(
            'warning',
            'Connection delayed',
            `Server returned HTTP ${httpCode}; retrying automatically.`
          );
        }
      },
      onFatalError: (httpCode) => {
        this.isReady = false;
        connStatus.set('Error');
        this.showStatusToast(
          'error',
          'Connection rejected',
          `Authenticated stream failed with HTTP ${httpCode}. Check room credentials and try again.`,
          0
        );
      },
      onMessage: (rawData) => this.handleIncomingMessage(rawData)
    });
  }

  async sendEncryptedPayload(payload, retries = 2, isFile = false) {
    if (!this.cryptoKey || !this.serverRoomId || !this.roomAuthToken) return false;
    const encrypted = await this.encryptPayload(payload);
    const body = JSON.stringify(encrypted);
    const maxBytes = isFile ? MAX_FILE_BODY_BYTES : MAX_TEXT_BODY_BYTES;
    if (body.length > maxBytes) {
      const limitLabel = isFile ? '20 MiB' : '256 KiB';
      const sizeKiB = (body.length / 1024).toFixed(1);
      console.error(`Encrypted payload exceeds server ${limitLabel} limit; dropping send.`);
      this.showStatusToast(
        'error',
        isFile ? 'File too large to send' : 'Text too large to sync',
        `Encrypted size (${sizeKiB} KiB) exceeds the ${limitLabel} relay limit. Shorten the text or share it as a file.`,
        8000
      );
      return false;
    }
    const url = isFile ? '/api/send?kind=file' : '/api/send';
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Room-Id': this.serverRoomId,
          'X-Room-Auth': this.roomAuthToken
        },
        body
      });
      if (res.status === 429) {
        if (isFile) {
          alert('File rate limit exceeded: you can only share 1 file every 20 seconds.');
          return false;
        }
        if (retries > 0) {
          console.warn('Text send rate-limited; retrying in 150ms...');
          await new Promise(r => setTimeout(r, 150));
          return this.sendEncryptedPayload(payload, retries - 1, false);
        }
        this.showStatusToast(
          'warning',
          'Rate limit exceeded',
          'Too many updates sent too quickly. Wait a moment and edit again.'
        );
        return false;
      }
      if (res.status === 413) {
        this.showStatusToast(
          'error',
          isFile ? 'File too large to send' : 'Text too large to sync',
          `Server rejected payload as too large (HTTP 413).`,
          8000
        );
        return false;
      }
      if (!res.ok) {
        console.error(`Failed to send payload: HTTP ${res.status}`);
        this.showStatusToast(
          'error',
          isFile ? 'File upload failed' : 'Sync failed',
          `Server rejected message with HTTP ${res.status}.`
        );
        return false;
      }
      return true;
    } catch (err) {
      console.error('Failed to send payload:', err);
      this.showStatusToast(
        'error',
        isFile ? 'File upload failed' : 'Sync failed',
        'Network error while sending encrypted payload.'
      );
      return false;
    }
  }

  // Drag and Drop File Handling
  handleDragOver(e) {
    e.preventDefault();
    this.root.querySelector('.dropzone')?.classList.add('dragover');
  }

  handleDragLeave(e) {
    e.preventDefault();
    this.root.querySelector('.dropzone')?.classList.remove('dragover');
  }

  async handleDrop(e) {
    e.preventDefault();
    this.root.querySelector('.dropzone')?.classList.remove('dragover');
    if (receiveOnlyMode.get()) {
      this.showStatusToast('info', 'Receive-Only (PAW) Mode', 'File uploads are disabled while PAW Mode is active.');
      return;
    }
    const files = e.dataTransfer.files;
    if (!files.length) return;

    this.requestNotificationPermission();

    const now = Date.now();
    const elapsed = now - this.lastFileSentAt;
    if (elapsed < FILE_RATE_LIMIT_MS) {
      const waitSec = Math.ceil((FILE_RATE_LIMIT_MS - elapsed) / 1000);
      alert(`Rate limit: please wait ${waitSec}s before sharing another file (1 file per 20 seconds).`);
      return;
    }

    if (files.length > 1) {
      alert('Only 1 file can be shared every 20 seconds. Uploading the first selected file.');
    }

    const file = files[0];
    if (file.size > MAX_FILE_SIZE_BYTES) {
      alert(`File "${file.name}" exceeds the 10 MB encrypted relay limit.`);
      return;
    }

    const reader = new FileReader();
    reader.onload = async () => {
      if (typeof reader.result !== 'string' || !isSafeDataUrl(reader.result)) {
        alert(`File "${file.name}" could not be encoded safely.`);
        return;
      }
      const fileRecord = {
        id: bytesToBase64(crypto.getRandomValues(new Uint8Array(12))),
        name: sanitizeDownloadName(file.name),
        size: (file.size / 1024).toFixed(1) + ' KB',
        dataUrl: toSafeOctetStreamDataUrl(reader.result),
        time: new Date().toLocaleTimeString()
      };
      this.lastFileSentAt = Date.now();
      this.localFileIds.add(fileRecord.id);
      const sent = await this.sendEncryptedPayload({ type: 'file-share', sentAt: Date.now(), file: fileRecord }, 0, true);
      if (sent) {
        this.addEphemeralFile(fileRecord);
      } else {
        this.localFileIds.delete(fileRecord.id);
        this.lastFileSentAt = 0;
      }
    };
    reader.readAsDataURL(file);
  }

  handleFileSelect(e) {
    const files = e.target.files;
    if (!files.length) return;
    const dt = { files };
    this.handleDrop({ preventDefault: () => {}, dataTransfer: dt });
    e.target.value = '';
  }

  leaveRoom() {
    if (this.sseClient) {
      this.sseClient.close();
      this.sseClient = null;
    }
    this.isReady = false;
    this.cryptoKey = null;
    this.serverRoomId = null;
    this.roomAuthToken = null;
    purgeLegacyCredentials();
    sessionStorage.removeItem('pd_room');
    roomName.set('');
    roomPass.set('');
    isJoined.set(false);
    connStatus.set('Disconnected');
    this._editorReady = false;
    this.resetSyncState();
  }

  render() {
    return renderApp(this);
  }
}

customElements.define('tier-drop', TierDropApp);

export {
  MAX_FILE_SIZE_BYTES,
  FILE_RATE_LIMIT_MS,
  FILE_TTL_MS,
  FILE_REPLAY_WINDOW_MS,
  TEXT_REPLAY_WINDOW_MS,
  MIN_PASSWORD_LENGTH,
  MAX_SHARED_FILES,
  MAX_SEEN_FILE_IDS,
  MAX_LAMPORT_JUMP,
  MAX_LAMPORT_VALUE,
  isSafeDataUrl,
  toSafeOctetStreamDataUrl,
  bytesToBase64,
  base64ToBytes,
  isValidFileRecord,
  sanitizeDownloadName,
  detectLanguage,
  inspectAndSanitizeSharedText,
  inspectFileDataUrlForHiddenUnicode,
  sanitizeSharedText,
  escapeHtml,
  buildSafeTokenClassName,
  fallbackTokenize,
  fallbackHighlight,
  serializePrismTokensSafely,
  appendTokensToDom,
  highlightCode,
  renderHighlightedCode,
  TierDropApp,
  roomName,
  roomPass,
  isJoined,
  connStatus,
  sharedFiles,
  showPass,
  showJoinedPass,
  fileToast,
  statusToast,
  showStartupNotifPrompt,
  receiveOnlyMode,
  pendingRemoteUpdate
};
