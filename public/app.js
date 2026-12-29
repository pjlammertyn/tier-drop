import { LitElement, html } from 'https://esm.sh/lit@3.2.1';
import { SignalWatcher, signal } from 'https://esm.sh/@lit-labs/signals@0.1.2';
import * as Y from 'https://esm.sh/yjs@13.6.18';

// Prevent Prism from automatically scanning and mutating DOM elements on load
if (typeof window !== 'undefined') {
  window.Prism = window.Prism || {};
  window.Prism.manual = true;
}

// Purge any legacy plaintext credentials stored in persistent localStorage
try {
  localStorage.removeItem('pd_room');
  localStorage.removeItem('pd_pass');
} catch (_) {}

// Reactive State (scoped to sessionStorage so secrets do not persist after tab close)
const roomName = signal(sessionStorage.getItem('pd_room') || '');
const roomPass = signal(sessionStorage.getItem('pd_pass') || '');
const isJoined = signal(false);
const connStatus = signal('Disconnected');
const sharedFiles = signal([]);
const showPass = signal(false);
const showJoinedPass = signal(false);
const fileToast = signal(null);
const showStartupNotifPrompt = signal(false);

const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB raw file limit
const FILE_RATE_LIMIT_MS = 20 * 1000;         // 1 file per 20 seconds
const FILE_TTL_MS = 5 * 60 * 1000;            // Ephemeral shared files disappear after 5 minutes
const SAFE_DATA_URL_HEADER_RE = /^data:[a-zA-Z0-9.+/-]{1,127};base64$/;

function isSafeDataUrl(url) {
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

function toSafeOctetStreamDataUrl(url) {
  if (!isSafeDataUrl(url)) return '#';
  const commaIdx = url.indexOf(',');
  return `data:application/octet-stream;base64,${url.slice(commaIdx + 1)}`;
}

function bytesToBase64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < u8.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, u8.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(input) {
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

function isValidFileRecord(f) {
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

function sanitizeDownloadName(name) {
  return String(name || 'download').replace(/[\\/:*?"<>|\x00-\x1f]/g, '_');
}

// Fast, linear-time language detection with zero regex backtracking
function detectLanguage(code) {
  if (!code || typeof code !== 'string') return 'javascript';
  const trimmed = code.trim();
  if (!trimmed) return 'javascript';

  // PowerShell patterns
  if (
    /\$(PSScriptRoot|env:|PSVersionTable|args|true|false|null)\b/i.test(code) ||
    /\b(Get|Set|New|Remove|Start|Stop|Restart|Invoke|Test|Select|Where|Sort|Format|Out|Export|Import|Clear|Copy|Move|Write)-[a-zA-Z0-9]+\b/i.test(code) ||
    /\[(CmdletBinding|Parameter)\b/i.test(code) ||
    /\bparam\s*\(/i.test(code) ||
    /\s-(eq|ne|gt|lt|ge|le|like|notlike|match|notmatch|contains|notcontains|in|notin|replace|split|join|band|bor)\s/i.test(code)
  ) {
    return 'powershell';
  }

  // Go
  if (/^\s*package\s+[a-zA-Z_]\w*/m.test(code) || /\bfunc\s+(\([^)]+\)\s*)?[a-zA-Z_]\w*\(/.test(code) || /:=/.test(code)) {
    return 'go';
  }

  // HTML / XML
  if (/^<(!DOCTYPE|html|div|svg|span|p|head|body|template)/i.test(trimmed)) {
    return 'markup';
  }

  // JSON
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    if (trimmed.includes('"') && trimmed.includes(':')) {
      try { JSON.parse(trimmed); return 'json'; } catch (_) {}
    }
  }

  // Python
  if (/\bdef\s+[a-zA-Z_]\w*\s*\(/.test(code) || /\b(import\s+\w+|from\s+\w+\s+import|elif\s+|if\s+__name__\s*==\s*['"]__main__['"])/.test(code)) {
    return 'python';
  }

  // CSS
  if (/^[.#][\w-]+\s*\{/m.test(code) || /@(media|keyframes|import)\b/.test(code)) {
    return 'css';
  }

  // TypeScript
  if (/\b(interface\s+[A-Z]\w*|type\s+[A-Z]\w*\s*=|:\s*(string|number|boolean|any|unknown|never)\b)/.test(code)) {
    return 'typescript';
  }

  // Bash
  if (/^#!(\/bin\/bash|\/bin\/sh|\/usr\/bin\/env\s+bash)/m.test(code) || /\b(sudo\s+|chmod\s+|grep\s+|echo\s+["']|curl\s+-[A-Za-z])/.test(code)) {
    return 'bash';
  }

  // Markdown
  if (/^#{1,6}\s+[\w\s]+/m.test(code) || /```[a-z]*/.test(code)) {
    return 'markdown';
  }

  return 'javascript';
}

function sanitizeSharedText(input) {
  if (typeof input !== 'string') return '';
  return input
    .replace(/\r\n?/g, '\n')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\//g, '&#x2F;')
    .replace(/`/g, '&#96;');
}

const SAFE_TOKEN_CLASS_RE = /^[a-zA-Z0-9_-]{1,64}$/;

function buildSafeTokenClassName(type, alias) {
  const classes = ['token'];
  const addClass = (cls) => {
    if (typeof cls !== 'string') return;
    for (const part of cls.split(/\s+/)) {
      if (SAFE_TOKEN_CLASS_RE.test(part) && !classes.includes(part)) {
        classes.push(part);
      }
    }
  };
  addClass(type);
  if (Array.isArray(alias)) {
    alias.forEach(addClass);
  } else if (alias) {
    addClass(alias);
  }
  return classes.join(' ');
}

const FALLBACK_DEFAULT_TOKEN_RE = /(\/\/[^\n]*|#[^\n]*|\/\*[\s\S]*?\*\/|<!--[\s\S]*?-->)|("[^"\n\\]*(?:\\.[^"\n\\]*)*"|'[^'\n\\]*(?:\\.[^'\n\\]*)*'|`[^`\n\\]*(?:\\.[^`\n\\]*)*`)|\b(await|async|break|case|catch|class|const|continue|debugger|default|delete|do|else|export|extends|finally|for|function|if|import|in|instanceof|new|return|super|switch|this|throw|try|typeof|var|void|while|with|yield|package|func|type|struct|chan|select|defer|go|range|def|elif|lambda|from|as|pass|raise|except|None|True|False|null|undefined|true|false|param|filter|workflow|process|begin|end|elseif|foreach)\b|\b(\d+(?:\.\d+)?)\b/g;

const FALLBACK_POWERSHELL_TOKEN_RE = /(\/\/[^\n]*|#[^\n]*|\/\*[\s\S]*?\*\/|<!--[\s\S]*?-->)|("[^"\n\\]*(?:\\.[^"\n\\]*)*"|'[^'\n\\]*(?:\\.[^'\n\\]*)*'|`[^`\n\\]*(?:\\.[^`\n\\]*)*`)|(\$[a-zA-Z0-9_:]+)|\b([A-Z][a-zA-Z0-9]+-[A-Z][a-zA-Z0-9]+)\b|(?<![a-zA-Z0-9_-])(-(?:eq|ne|gt|lt|ge|le|like|notlike|match|notmatch|contains|notcontains|in|notin|replace|split|join|band|bor|and|or|not))\b|\b(await|async|break|case|catch|class|const|continue|debugger|default|delete|do|else|export|extends|finally|for|function|if|import|in|instanceof|new|return|super|switch|this|throw|try|typeof|var|void|while|with|yield|package|func|type|struct|chan|select|defer|go|range|def|elif|lambda|from|as|pass|raise|except|None|True|False|null|undefined|true|false|param|filter|workflow|process|begin|end|elseif|foreach)\b|\b(\d+(?:\.\d+)?)\b/gi;

// Single-pass linear-time fallback tokenizer (never runs regexes over emitted HTML tags)
function fallbackTokenize(code, lang) {
  const tokens = [];
  const isPs = lang === 'powershell';
  const re = new RegExp(
    (isPs ? FALLBACK_POWERSHELL_TOKEN_RE : FALLBACK_DEFAULT_TOKEN_RE).source,
    isPs ? 'gi' : 'g'
  );
  let lastIndex = 0;
  let match;
  while ((match = re.exec(code)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ type: null, content: code.slice(lastIndex, match.index) });
    }
    let type = 'keyword';
    if (isPs) {
      if (match[1] !== undefined) type = 'comment';
      else if (match[2] !== undefined) type = 'string';
      else if (match[3] !== undefined) type = 'variable';
      else if (match[4] !== undefined) type = 'function';
      else if (match[5] !== undefined) type = 'operator';
      else if (match[6] !== undefined) type = 'keyword';
      else if (match[7] !== undefined) type = 'number';
    } else {
      if (match[1] !== undefined) type = 'comment';
      else if (match[2] !== undefined) type = 'string';
      else if (match[3] !== undefined) type = 'keyword';
      else if (match[4] !== undefined) type = 'number';
    }
    tokens.push({ type, content: match[0] });
    lastIndex = re.lastIndex;
  }
  if (lastIndex < code.length) {
    tokens.push({ type: null, content: code.slice(lastIndex) });
  }
  return tokens;
}

// Instant, linear-time fallback highlighter (O(N), single-pass, strictly escaped)
function fallbackHighlight(code, lang) {
  const tokens = fallbackTokenize(code, lang);
  let out = '';
  for (const tok of tokens) {
    const escaped = escapeHtml(tok.content);
    if (tok.type) {
      out += `<span class="${buildSafeTokenClassName(tok.type)}">${escaped}</span>`;
    } else {
      out += escaped;
    }
  }
  return out;
}

function serializePrismTokensSafely(tokens, depth = 0) {
  if (depth > 16 || tokens == null) return '';
  if (typeof tokens === 'string') {
    return escapeHtml(tokens);
  }
  if (Array.isArray(tokens)) {
    let out = '';
    for (const item of tokens) {
      out += serializePrismTokensSafely(item, depth + 1);
    }
    return out;
  }
  if (typeof tokens === 'object' && typeof tokens.type === 'string') {
    const className = buildSafeTokenClassName(tokens.type, tokens.alias);
    const inner = serializePrismTokensSafely(tokens.content, depth + 1);
    return `<span class="${className}">${inner}</span>`;
  }
  return '';
}

function appendTokensToDom(parent, tokens, depth = 0) {
  if (depth > 16 || tokens == null) return;
  if (typeof tokens === 'string') {
    parent.appendChild(document.createTextNode(tokens));
    return;
  }
  if (Array.isArray(tokens)) {
    for (const item of tokens) {
      appendTokensToDom(parent, item, depth + 1);
    }
    return;
  }
  if (typeof tokens === 'object') {
    if (typeof tokens.type === 'string' && tokens.type.length > 0) {
      const span = document.createElement('span');
      span.className = buildSafeTokenClassName(tokens.type, tokens.alias);
      appendTokensToDom(span, tokens.content, depth + 1);
      parent.appendChild(span);
    } else if (typeof tokens.content === 'string') {
      parent.appendChild(document.createTextNode(tokens.content));
    }
  }
}

function highlightCode(code, lang) {
  const safeCode = sanitizeSharedText(code);
  if (!safeCode) return '';
  let effectiveLang = lang;
  if (!effectiveLang || effectiveLang === 'auto') {
    effectiveLang = detectLanguage(safeCode);
  }
  if (effectiveLang === 'plaintext') {
    return escapeHtml(safeCode);
  }

  const prismLang = effectiveLang === 'html' ? 'markup' : effectiveLang;
  if (window.Prism && typeof window.Prism.tokenize === 'function' && window.Prism.languages && window.Prism.languages[prismLang]) {
    try {
      const tokens = window.Prism.tokenize(safeCode, window.Prism.languages[prismLang]);
      return serializePrismTokensSafely(tokens);
    } catch (_) {
      // ignore error and fallback safely
    }
  }
  return fallbackHighlight(safeCode, effectiveLang);
}

// Safely renders syntax-highlighted code into a DOM container using ONLY Text nodes and
// class-validated <span> elements (never uses innerHTML, so iframes/scripts can never be injected).
function renderHighlightedCode(codeEl, code, lang) {
  if (!codeEl) return;
  const safeCode = sanitizeSharedText(code);
  if (!safeCode) {
    codeEl.textContent = '';
    return;
  }

  let effectiveLang = lang;
  if (!effectiveLang || effectiveLang === 'auto') {
    effectiveLang = detectLanguage(safeCode);
  }
  if (effectiveLang === 'plaintext') {
    codeEl.textContent = safeCode;
    return;
  }

  const frag = document.createDocumentFragment();
  const prismLang = effectiveLang === 'html' ? 'markup' : effectiveLang;
  if (window.Prism && typeof window.Prism.tokenize === 'function' && window.Prism.languages && window.Prism.languages[prismLang]) {
    try {
      const tokens = window.Prism.tokenize(safeCode, window.Prism.languages[prismLang]);
      appendTokensToDom(frag, tokens);
      codeEl.replaceChildren(frag);
      return;
    } catch (_) {
      // ignore error and fallback safely
    }
  }

  const fallbackTokens = fallbackTokenize(safeCode, effectiveLang);
  appendTokensToDom(frag, fallbackTokens);
  codeEl.replaceChildren(frag);
}

class TierDropApp extends SignalWatcher(LitElement) {
  // Use Light DOM so public/style.css applies cleanly everywhere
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
    this.lastFileSentAt = 0;
    this.fileTimers = new Map();
    this.localFileIds = new Set();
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
    const current = sharedFiles.get();
    if (current.some(item => item.id === rawRecord.id)) return;

    const safeRecord = {
      id: rawRecord.id,
      name: sanitizeDownloadName(rawRecord.name),
      size: rawRecord.size,
      time: rawRecord.time,
      dataUrl: toSafeOctetStreamDataUrl(rawRecord.dataUrl)
    };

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
      ta.value = ta.value.substring(0, start) + "\t" + ta.value.substring(end);
      ta.selectionStart = ta.selectionEnd = start + 1;
      this.handleTextEdit(e);
    }
  }

  toggleMaximize() {
    this.isMaximized = !this.isMaximized;
    if (this.isMaximized) {
      document.body.style.overflow = 'hidden';
    } else {
      document.body.style.overflow = '';
    }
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
    const langMap = {
      powershell: 'PowerShell',
      javascript: 'JS',
      typescript: 'TS',
      markdown: 'Markdown',
      plaintext: 'Plain Text'
    };
    if (this.selectedLang === 'auto') {
      const d = this.detectedLang || 'js';
      const name = langMap[d] || d.toUpperCase();
      return `Auto (${name})`;
    }
    return langMap[this.selectedLang] || this.selectedLang.toUpperCase();
  }

  async deriveKey(password, salt) {
    const enc = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
      "raw", enc.encode(password), { name: "PBKDF2" }, false, ["deriveBits"]
    );
    const derivedBits = await window.crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: enc.encode(`tier-drop-v1:${salt}`),
        iterations: 600000,
        hash: "SHA-256"
      },
      keyMaterial,
      512
    );
    const keyBytes = new Uint8Array(derivedBits, 0, 32);
    const roomBytes = new Uint8Array(derivedBits, 32, 32);
    const cryptoKey = await window.crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    const serverRoomId = bytesToBase64(roomBytes)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
    return { cryptoKey, serverRoomId };
  }

  generateRoom() {
    // 16 cryptographically random bytes = 128 bits of entropy
    const bytes = new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    // High-entropy 22-character base64url string [a-zA-Z0-9_-]
    const generated = bytesToBase64(bytes)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
    roomName.set(generated);
    sessionStorage.setItem('pd_room', generated);
  }

  generatePass() {
    // 18 cryptographically random bytes = 144 bits of entropy
    const bytes = new Uint8Array(18);
    window.crypto.getRandomValues(bytes);
    // High-entropy 24-character base64url string [a-zA-Z0-9_-]
    const generated = bytesToBase64(bytes)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
    roomPass.set(generated);
    sessionStorage.setItem('pd_pass', generated);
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
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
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
      alert("Please provide both room name and password.");
      return;
    }
    if (!/^[a-zA-Z0-9_\-]{8,64}$/.test(r)) {
      alert("Room name must be between 8 and 64 characters of [a-zA-Z0-9_-]. Consider using the 'Generate' button for a high-entropy room name.");
      return;
    }

    sessionStorage.setItem('pd_room', r);
    sessionStorage.setItem('pd_pass', p);

    if (e) {
      this.requestNotificationPermission();
    }

    // Ensure fresh CRDT state so previous room data never leaks into a newly joined room
    this.initYDoc();
    const { cryptoKey, serverRoomId } = await this.deriveKey(p, r);
    this.cryptoKey = cryptoKey;
    this.serverRoomId = serverRoomId;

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
          this.addEphemeralFile(msg.file);
        }
      } catch (err) {
        console.error("Decryption or sync error:", err);
      }
    };
  }

  async encryptPayload(obj) {
    const enc = new TextEncoder();
    const jsonStr = JSON.stringify(obj);
    const encoded = enc.encode(jsonStr);
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const additionalData = enc.encode(this.serverRoomId || '');
    const ciphertext = await window.crypto.subtle.encrypt(
      { name: "AES-GCM", iv, tagLength: 128, additionalData },
      this.cryptoKey,
      encoded
    );
    return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(ciphertext)) };
  }

  async decryptPayload(cipherInput, ivInput) {
    const ivBytes = base64ToBytes(ivInput);
    if (ivBytes.byteLength !== 12) {
      throw new Error('Invalid AES-GCM IV length');
    }
    const cipherBytes = base64ToBytes(cipherInput);
    const additionalData = new TextEncoder().encode(this.serverRoomId || '');
    return window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: ivBytes, tagLength: 128, additionalData },
      this.cryptoKey,
      cipherBytes
    );
  }

  async sendEncryptedPayload(payload, retries = 2, isFile = false) {
    if (!this.cryptoKey || !this.serverRoomId) return false;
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
        headers: { 'Content-Type': 'application/json' },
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
      const idBytes = new Uint8Array(12);
      window.crypto.getRandomValues(idBytes);
      const fileRecord = {
        id: bytesToBase64(idBytes),
        name: sanitizeDownloadName(file.name),
        size: (file.size / 1024).toFixed(1) + ' KB',
        dataUrl: toSafeOctetStreamDataUrl(reader.result),
        time: new Date().toLocaleTimeString()
      };
      this.lastFileSentAt = Date.now();
      this.localFileIds.add(fileRecord.id);
      const sent = await this.sendEncryptedPayload({ type: 'file-share', file: fileRecord }, 0, true);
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
    sessionStorage.removeItem('pd_room');
    sessionStorage.removeItem('pd_pass');
    localStorage.removeItem('pd_room');
    localStorage.removeItem('pd_pass');
    roomName.set('');
    roomPass.set('');
    isJoined.set(false);
    connStatus.set('Disconnected');
    this._editorReady = false;
    this.initYDoc();
  }

  render() {
    const joined = isJoined.get();
    const status = connStatus.get();
    const files = sharedFiles.get();
    const toast = fileToast.get();
    const askNotif = showStartupNotifPrompt.get();

    return html`
      ${askNotif ? html`
        <div class="startup-notif-banner" role="region" aria-label="Enable notifications">
          <span>🔔 Enable browser notifications to get alerted when files are shared in your room.</span>
          <div class="startup-notif-actions">
            <button type="button" class="startup-notif-allow" @click=${this.requestNotificationPermission}>Allow Notifications</button>
            <button type="button" class="startup-notif-dismiss" @click=${() => showStartupNotifPrompt.set(false)} title="Dismiss">✕</button>
          </div>
        </div>
      ` : ''}
      ${toast ? html`
        <div class="file-toast" role="status" aria-live="polite">
          <span class="file-toast-icon">📁</span>
          <div class="file-toast-body">
            <div class="file-toast-title">File Shared in Room</div>
            <div class="file-toast-sub">${toast.name} (${toast.size})</div>
          </div>
          <button type="button" class="file-toast-close" @click=${() => fileToast.set(null)} title="Dismiss">✕</button>
        </div>
      ` : ''}
      ${!joined ? html`
        <div class="header">
          <h1>
            <img src="favicon.svg" alt="Tier-Drop Logo" class="brand-logo" width="26" height="26" style="width:26px; height:26px; vertical-align:middle; flex-shrink:0;" />
            Tier-Drop
          </h1>
          <span class="badge ${status === 'Connected' ? 'connected' : ''}">${status.toUpperCase()}</span>
        </div>

        <div class="card" style="max-width: 560px; width: 100%; margin: 50px auto;">
          <form @submit=${this.joinRoom}>
            <label style="font-size:0.85rem; color:var(--muted)">Room Name</label>
            <div class="room-input-group">
              <input
                type="text"
                .value=${roomName.get()}
                @input=${e => roomName.set(e.target.value)}
                placeholder="≥ 8 chars"
                pattern="[a-zA-Z0-9_\\-]{8,64}"
                minlength="8"
                maxlength="64"
                title="Room name must be 8-64 characters of [a-zA-Z0-9_-]"
                required
              />
              <button
                type="button"
                class="generate-btn"
                @click=${this.generateRoom}
                title="Generate high-entropy room name (22-character base64url)"
              >
                🎲 Generate
              </button>
            </div>
            
            <label style="font-size:0.85rem; color:var(--muted)">Room Password (Encryption Key)</label>
            <div class="room-input-group">
              <input
                id="pass-input"
                type=${showPass.get() ? 'text' : 'password'}
                .type=${showPass.get() ? 'text' : 'password'}
                .value=${roomPass.get()}
                @input=${e => roomPass.set(e.target.value)}
                placeholder="Shared secret"
                required
              />
              <button
                type="button"
                class="toggle-pass-btn"
                @click=${this.toggleShowPass}
                title="${showPass.get() ? 'Hide password' : 'Show password'}"
              >
                ${showPass.get() ? '🙈' : '👁️'}
              </button>
              <button
                type="button"
                class="toggle-pass-btn"
                @click=${() => this.copyText(roomPass.get())}
                title="Copy password to clipboard"
              >
                📋
              </button>
              <button
                type="button"
                class="generate-btn"
                @click=${this.generatePass}
                title="Generate strong random password (24-character base64url)"
              >
                🎲 Generate
              </button>
            </div>

            <button type="submit" style="margin-top:10px;">Join / Create Room</button>
          </form>
        </div>
      ` : html`
        <div class="card header-bar">
          <div class="header-left">
            <h1>
              <img src="favicon.svg" alt="Tier-Drop Logo" class="brand-logo" width="26" height="26" style="width:26px; height:26px; vertical-align:middle; flex-shrink:0;" />
              Tier-Drop
            </h1>
            <span class="room-badge">
              Room: <b>${roomName.get()}</b>
              <button type="button" class="badge-icon-btn" @click=${() => this.copyText(roomName.get())} title="Copy Room Name">📋</button>
            </span>
            <span class="room-badge">
              Pass: <b>${showJoinedPass.get() ? roomPass.get() : '••••••••'}</b>
              <button type="button" class="badge-icon-btn" @click=${() => showJoinedPass.set(!showJoinedPass.get())} title="${showJoinedPass.get() ? 'Hide Password' : 'Show Password'}">${showJoinedPass.get() ? '🙈' : '👁️'}</button>
              <button type="button" class="badge-icon-btn" @click=${() => this.copyText(roomPass.get())} title="Copy Password">📋</button>
            </span>
          </div>
          <div class="header-right">
            <button class="combined-leave-btn ${status === 'Connected' ? 'connected' : ''}" @click=${this.leaveRoom} title="Leave Room">
              <span class="status-dot"></span>
              <span class="status-text">${status.toUpperCase()}</span>
              <span class="divider"></span>
              <span class="action-text">Leave Room</span>
            </button>
          </div>
        </div>

        <div class="workspace">
          <!-- Left Column: Shared Text Pad with Maximize & Syntax Highlighting -->
          <div class="editor-container ${this.isMaximized ? 'maximized' : ''}">
            <div class="editor-toolbar">
              <div class="editor-title-wrap">
                <span class="editor-title">Shared Text Pad</span>
                <span id="badge-lang" class="editor-badge">Auto (JS)</span>
                ${this.isMaximized ? html`<span class="editor-badge max">MAXIMIZED</span>` : ''}
              </div>

              <div class="toolbar-actions">
                <!-- Language Selector -->
                <select class="tool-select" .value=${this.selectedLang} @change=${this.handleLangChange} title="Select Syntax Highlighting Language">
                  <option value="auto">Auto-detect</option>
                  <option value="javascript">JavaScript</option>
                  <option value="typescript">TypeScript</option>
                  <option value="powershell">PowerShell</option>
                  <option value="go">Go</option>
                  <option value="python">Python</option>
                  <option value="json">JSON</option>
                  <option value="markup">HTML / XML</option>
                  <option value="css">CSS</option>
                  <option value="markdown">Markdown</option>
                  <option value="bash">Bash / Shell</option>
                  <option value="plaintext">Plain Text</option>
                </select>

                <!-- Wrap Toggle -->
                <button class="tool-btn ${this.isWrap ? 'active' : ''}" @click=${this.toggleWrap} title="Toggle Word Wrap">
                  ${this.isWrap ? 'Wrap: On' : 'Wrap: Off'}
                </button>

                <!-- Copy Code -->
                <button class="tool-btn" @click=${this.copyCode} title="Copy code to clipboard">
                  ${this.copySuccess ? '✓ Copied' : '📋 Copy'}
                </button>

                <!-- Maximize / Restore Toggle -->
                <button
                  class="tool-btn btn-maximize ${this.isMaximized ? 'restoring' : ''}"
                  @click=${this.toggleMaximize}
                  title="${this.isMaximized ? 'Restore View (Esc)' : 'Maximize Text Pad'}"
                >
                  ${this.isMaximized ? '🗗 Restore' : '⛶ Maximize'}
                </button>
              </div>
            </div>

            <!-- Editor Body with Synchronized Highlighting Layer -->
            <div class="editor-body">
              ${!this.isWrap ? html`
                <div id="line-numbers" class="line-numbers" aria-hidden="true">1</div>
              ` : ''}

              <div class="code-stage">
                <pre id="highlight-pre" class="code-layer ${this.isWrap ? 'wrap' : 'nowrap'}" aria-hidden="true"><code id="highlight-code"></code></pre>
                <textarea
                  id="sync-textarea"
                  class="code-layer sync-text ${this.isWrap ? 'wrap' : 'nowrap'}"
                  placeholder="Type or paste code/notes here. Changes sync instantly across peers..."
                  spellcheck="false"
                  autocomplete="off"
                  autocorrect="off"
                  autocapitalize="off"
                  @paste=${this.handlePaste}
                  @input=${this.handleTextEdit}
                  @scroll=${this.handleScroll}
                  @keydown=${this.handleKeyDown}
                  @keyup=${this.updateCursorStats}
                  @click=${this.updateCursorStats}
                ></textarea>
              </div>
            </div>

            <!-- Status Bar -->
            <div class="editor-statusbar">
              <div class="status-left">
                <span id="stat-pos">Ln 1, Col 1</span>
                <span class="status-sep">•</span>
                <span id="stat-lines">1 line</span>
                <span class="status-sep">•</span>
                <span id="stat-chars">0 chars</span>
              </div>
              <div class="status-right">
                <span id="stat-lang">JS</span>
                <span class="status-sep">•</span>
                <span>Tab: 4</span>
                <span class="status-sep">•</span>
                <span>UTF-8</span>
              </div>
            </div>
          </div>

          <!-- Right Column: Drag & Drop File Sharing & Shared File List -->
          <div class="sidebar">
            <div style="font-size:0.85rem; font-weight:600; margin-bottom:8px; color:#e2e8f0;">File Sharing</div>
            
            <div
              class="dropzone"
              @dragover=${this.handleDragOver}
              @dragleave=${this.handleDragLeave}
              @drop=${this.handleDrop}
              @click=${() => this.root.querySelector('#file-input').click()}
            >
              <div>📁 Drag & drop file here</div>
              <div style="font-size:0.7rem; margin-top:4px; opacity:0.7;">or click to browse (&lt;10MB • 1 per 20s • expires in 5m)</div>
              <input id="file-input" type="file" style="display:none;" @change=${this.handleFileSelect} />
            </div>

            <div style="font-size:0.8rem; font-weight:600; margin-bottom:6px; color:var(--muted);">Shared Files (${files.length})</div>
            <div class="file-list">
              ${files.length === 0 ? html`
                <div style="color:#64748b; text-align:center; font-size:0.8rem; margin-top:50px;">No files shared yet</div>
              ` : files.map((f) => html`
                <div class="file-item">
                  <div class="file-info">
                    <span class="file-name" title="${f.name}">${f.name}</span>
                    <span class="file-meta">${f.size} • ${f.time} (5m TTL)</span>
                  </div>
                  <a href="${toSafeOctetStreamDataUrl(f.dataUrl)}" download="${sanitizeDownloadName(f.name)}" rel="noopener noreferrer" style="background:#38bdf8; color:#0f172a; padding:4px 8px; border-radius:6px; font-size:0.75rem; font-weight:600; text-decoration:none; white-space:nowrap;">Download</a>
                </div>
              `)}
            </div>
          </div>
        </div>
      `}
    `;
  }
}

customElements.define('tier-drop', TierDropApp);

export {
  MAX_FILE_SIZE_BYTES,
  FILE_RATE_LIMIT_MS,
  FILE_TTL_MS,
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

