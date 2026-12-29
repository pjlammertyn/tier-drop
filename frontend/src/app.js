import './prism.js';
import { LitElement } from 'lit';
import { SignalWatcher } from '@lit-labs/signals';
import * as Y from 'yjs';

import {
  MAX_FILE_SIZE_BYTES,
  FILE_RATE_LIMIT_MS,
  FILE_TTL_MS,
  FILE_REPLAY_WINDOW_MS,
  MIN_PASSWORD_LENGTH,
  MAX_SHARED_FILES,
  MAX_SEEN_FILE_IDS,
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
  showStartupNotifPrompt
} from './state.js';
import {
  isSafeDataUrl,
  toSafeOctetStreamDataUrl,
  bytesToBase64,
  base64ToBytes,
  isValidFileRecord,
  sanitizeDownloadName,
  sanitizeSharedText,
  escapeHtml
} from './encoding.js';
import {
  deriveRoomSecrets,
  encryptJsonPayload,
  decryptJsonPayload,
  generateRandomBase64Url
} from './crypto.js';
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
    this.eventSource = null;
    this.cryptoKey = null;
    this.serverRoomId = null;
    this.roomAuthToken = null;
    this.lastFileSentAt = 0;
    this.fileTimers = new Map();
    this.localFileIds = new Set();
    this.seenFileIds = new Set();
    this.syncStep2Timer = null;
    this.toastTimer = null;

    this.selectedLang = localStorage.getItem('pd_lang') || 'auto';
    this.isWrap = localStorage.getItem('pd_wrap') === 'true';
    this.isMaximized = false;
    this.copySuccess = false;
    this.showPass = false;
    this.detectedLang = 'javascript';
    this._editorReady = false;

    // Yjs CRDT Document setup
    this.initYDoc();

    if (roomName.get() && roomPass.get()) {
      this.joinRoom(null);
    }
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
      dataUrl: toSafeOctetStreamDataUrl(rawRecord.dataUrl)
    };

    this.seenFileIds.add(safeRecord.id);
    if (this.seenFileIds.size > MAX_SEEN_FILE_IDS) {
      const firstSeen = this.seenFileIds.values().next().value;
      this.seenFileIds.delete(firstSeen);
    }

    sharedFiles.set([...current, safeRecord]);
    if (!this.localFileIds.has(safeRecord.id)) {
      this.notifyFileShared(safeRecord);
    }

    const timerId = setTimeout(() => {
      this.fileTimers.delete(safeRecord.id);
      this.localFileIds.delete(safeRecord.id);
      sharedFiles.set(sharedFiles.get().filter(item => item.id !== safeRecord.id));
    }, FILE_TTL_MS);
    this.fileTimers.set(safeRecord.id, timerId);
  }

  initYDoc() {
    if (this.syncStep2Timer) {
      clearTimeout(this.syncStep2Timer);
      this.syncStep2Timer = null;
    }
    if (this.ydoc) {
      try { this.ydoc.destroy(); } catch (_) {}
    }
    this.ydoc = new Y.Doc();
    this.ytext = this.ydoc.getText('shared-text');
    this.seenFileIds = new Set();
    this.clearEphemeralFiles();

    // Observe Yjs text changes
    this.ytext.observe(() => {
      const textarea = this.root.querySelector('#sync-textarea');
      const incoming = sanitizeSharedText(this.ytext.toString());
      if (textarea && textarea.value !== incoming) {
        const start = textarea.selectionStart;
        const end = textarea.selectionEnd;
        textarea.value = incoming;
        try { textarea.setSelectionRange(start, end); } catch (_) {}
        this.updateHighlight();
        this.updateCursorStats();
      }
    });

    // Broadcast local Yjs CRDT updates to peers via encrypted POST
    this.ydoc.on('update', (update, origin) => {
      if (origin !== 'remote' && this.isReady) {
        this.sendEncryptedPayload({ type: 'crdt-update', update: bytesToBase64(update) });
      }
    });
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
    this.clearEphemeralFiles();
    if (this.syncStep2Timer) {
      clearTimeout(this.syncStep2Timer);
      this.syncStep2Timer = null;
    }
  }

  firstUpdated() {
    // Observers are bound per-document in initYDoc()
  }

  updated(changedProperties) {
    super.updated(changedProperties);
    const textarea = this.root.querySelector('#sync-textarea');
    if (textarea) {
      const syncedText = sanitizeSharedText(this.ytext.toString());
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
    const clipboard = e.clipboardData || window.clipboardData;
    if (!clipboard) return;
    e.preventDefault();
    const rawText = clipboard.getData('text/plain') || '';
    const cleanText = sanitizeSharedText(rawText);
    const ta = e.target;
    const start = ta.selectionStart ?? ta.value.length;
    const end = ta.selectionEnd ?? ta.value.length;
    ta.value = ta.value.substring(0, start) + cleanText + ta.value.substring(end);
    ta.selectionStart = ta.selectionEnd = start + cleanText.length;
    this.handleTextEdit({ target: ta });
  }

  handleTextEdit(e) {
    const val = sanitizeSharedText(e.target.value);
    if (e.target.value !== val) {
      const pos = e.target.selectionStart;
      e.target.value = val;
      try { e.target.setSelectionRange(pos, pos); } catch (_) {}
    }
    if (val !== this.ytext.toString()) {
      this.ydoc.transact(() => {
        this.ytext.delete(0, this.ytext.length);
        this.ytext.insert(0, val);
      }, 'local');
    }
    this.updateHighlight();
    this.updateCursorStats();
  }

  handleKeyDown(e) {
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

    // Ensure fresh CRDT state so previous room data never leaks into a newly joined room
    this.initYDoc();
    const { cryptoKey, serverRoomId, roomAuthToken } = await this.deriveKey(p, r);
    this.cryptoKey = cryptoKey;
    this.serverRoomId = serverRoomId;
    this.roomAuthToken = roomAuthToken;

    isJoined.set(true);
    connStatus.set('Connecting...');
    this.isReady = false;
    this._editorReady = false;

    if (this.eventSource) this.eventSource.close();
    this.eventSource = new EventSource(`/api/events?room=${encodeURIComponent(this.serverRoomId)}`);

    this.eventSource.onopen = () => {
      connStatus.set('Connected');
      this.isReady = true;
      const stateVector = Y.encodeStateVector(this.ydoc);
      this.sendEncryptedPayload({ type: 'sync-step1', vector: bytesToBase64(stateVector) });
    };

    this.eventSource.onerror = () => connStatus.set('Reconnecting...');

    this.eventSource.onmessage = async (event) => {
      try {
        const data = JSON.parse(event.data);
        if (!data || typeof data !== 'object' || data.type === 'connected') return;
        if (typeof data.ciphertext !== 'string' || typeof data.iv !== 'string') return;

        const decryptedBuf = await this.decryptPayload(data.ciphertext, data.iv);
        const msg = JSON.parse(new TextDecoder().decode(decryptedBuf));
        if (!msg || typeof msg !== 'object') return;

        if (msg.type === 'crdt-update') {
          Y.applyUpdate(this.ydoc, base64ToBytes(msg.update), 'remote');
        } else if (msg.type === 'sync-step1') {
          if (this.ytext.length === 0) return;
          const remoteVec = base64ToBytes(msg.vector);
          if (this.syncStep2Timer) clearTimeout(this.syncStep2Timer);
          const delayMs = 80 + Math.floor(Math.random() * 250);
          this.syncStep2Timer = setTimeout(() => {
            this.syncStep2Timer = null;
            const diffUpdate = Y.encodeStateAsUpdate(this.ydoc, remoteVec);
            if (diffUpdate.byteLength > 2) {
              this.sendEncryptedPayload({ type: 'sync-step2', update: bytesToBase64(diffUpdate) });
            }
          }, delayMs);
        } else if (msg.type === 'sync-step2') {
          if (this.syncStep2Timer) {
            clearTimeout(this.syncStep2Timer);
            this.syncStep2Timer = null;
          }
          Y.applyUpdate(this.ydoc, base64ToBytes(msg.update), 'remote');
        } else if (msg.type === 'file-share') {
          if (
            typeof msg.sentAt !== 'number' ||
            !Number.isFinite(msg.sentAt) ||
            Math.abs(Date.now() - msg.sentAt) > FILE_REPLAY_WINDOW_MS
          ) {
            return;
          }
          this.addEphemeralFile(msg.file);
        }
      } catch (err) {
        console.error('Decryption or sync error:', err);
      }
    };
  }

  async sendEncryptedPayload(payload, retries = 2, isFile = false) {
    if (!this.cryptoKey || !this.serverRoomId || !this.roomAuthToken) return false;
    const encrypted = await this.encryptPayload(payload);
    const body = JSON.stringify(encrypted);
    const maxBytes = isFile ? 20 * 1024 * 1024 : 256 * 1024;
    if (body.length > maxBytes) {
      console.error(`Encrypted payload exceeds server ${isFile ? '20 MiB' : '256 KiB'} limit; dropping send.`);
      return false;
    }
    const url = isFile
      ? `/api/send?room=${encodeURIComponent(this.serverRoomId)}&kind=file`
      : `/api/send?room=${encodeURIComponent(this.serverRoomId)}`;
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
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
          console.warn('CRDT send rate-limited; retrying in 150ms...');
          await new Promise(r => setTimeout(r, 150));
          return this.sendEncryptedPayload(payload, retries - 1, false);
        }
      }
      if (!res.ok) {
        console.error(`Failed to send payload: HTTP ${res.status}`);
        return false;
      }
      return true;
    } catch (err) {
      console.error('Failed to send payload:', err);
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
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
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
    this.initYDoc();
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
  MIN_PASSWORD_LENGTH,
  MAX_SHARED_FILES,
  MAX_SEEN_FILE_IDS,
  isSafeDataUrl,
  toSafeOctetStreamDataUrl,
  bytesToBase64,
  base64ToBytes,
  isValidFileRecord,
  sanitizeDownloadName,
  detectLanguage,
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
  showStartupNotifPrompt
};
