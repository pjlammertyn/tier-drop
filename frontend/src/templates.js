import { html } from 'lit';
import {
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
import { toSafeOctetStreamDataUrl, sanitizeDownloadName } from './encoding.js';

export function renderStartupNotifBanner(app) {
  if (!showStartupNotifPrompt.get()) return '';
  return html`
    <div class="startup-notif-banner" role="region" aria-label="Enable notifications">
      <span>🔔 Enable browser notifications to get alerted when files are shared in your room.</span>
      <div class="startup-notif-actions">
        <button type="button" class="startup-notif-allow" @click=${app.requestNotificationPermission}>Allow Notifications</button>
        <button type="button" class="startup-notif-dismiss" @click=${() => showStartupNotifPrompt.set(false)} title="Dismiss">✕</button>
      </div>
    </div>
  `;
}

export function renderFileToast() {
  const toast = fileToast.get();
  if (!toast) return '';
  return html`
    <div class="file-toast" role="status" aria-live="polite">
      <span class="file-toast-icon">📁</span>
      <div class="file-toast-body">
        <div class="file-toast-title">File Shared in Room</div>
        <div class="file-toast-sub">${toast.name} (${toast.size})</div>
      </div>
      <button type="button" class="file-toast-close" @click=${() => fileToast.set(null)} title="Dismiss">✕</button>
    </div>
  `;
}

export function renderStatusToast() {
  const toast = statusToast.get();
  if (!toast) return '';
  const level = toast.level === 'error' || toast.level === 'warning' ? toast.level : 'info';
  const icon = level === 'error' ? '⛔' : level === 'warning' ? '⚠️' : 'ℹ️';
  const role = level === 'info' ? 'status' : 'alert';
  const ariaLive = level === 'info' ? 'polite' : 'assertive';
  return html`
    <div class="status-toast status-toast-${level}" role="${role}" aria-live="${ariaLive}">
      <span class="status-toast-icon">${icon}</span>
      <div class="status-toast-body">
        <div class="status-toast-title">${toast.title}</div>
        <div class="status-toast-sub">${toast.message}</div>
      </div>
      <button type="button" class="status-toast-close" @click=${() => statusToast.set(null)} title="Dismiss">✕</button>
    </div>
  `;
}

export function renderJoinView(app, status) {
  return html`
    <div class="header">
      <h1>
        <img src="favicon.svg" alt="Tier-Drop Logo" class="brand-logo" width="26" height="26" />
        Tier-Drop
      </h1>
      <span class="badge ${status === 'Connected' ? 'connected' : ''}">${status.toUpperCase()}</span>
    </div>

    <div class="card login-card">
      <form @submit=${app.joinRoom}>
        <label class="field-label">Room Name</label>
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
            @click=${app.generateRoom}
            title="Generate high-entropy room name (22-character base64url)"
          >
            🎲 Generate
          </button>
        </div>

        <label class="field-label">Room Password (Encryption Key)</label>
        <div class="room-input-group">
          <input
            id="pass-input"
            type=${showPass.get() ? 'text' : 'password'}
            .type=${showPass.get() ? 'text' : 'password'}
            .value=${roomPass.get()}
            @input=${e => roomPass.set(e.target.value)}
            placeholder="≥ 12 chars shared secret"
            minlength="12"
            required
          />
          <button
            type="button"
            class="toggle-pass-btn"
            @click=${app.toggleShowPass}
            title="${showPass.get() ? 'Hide password' : 'Show password'}"
          >
            ${showPass.get() ? '🙈' : '👁️'}
          </button>
          <button
            type="button"
            class="toggle-pass-btn"
            @click=${() => app.copyText(roomPass.get())}
            title="Copy password to clipboard"
          >
            📋
          </button>
          <button
            type="button"
            class="generate-btn"
            @click=${app.generatePass}
            title="Generate strong random password (24-character base64url)"
          >
            🎲 Generate
          </button>
        </div>

        <label class="paw-checkbox-row">
          <input
            type="checkbox"
            .checked=${receiveOnlyMode.get()}
            @change=${e => receiveOnlyMode.set(Boolean(e.target.checked))}
          />
          <span>Receive-Only (PAW) Mode &mdash; lock editing &amp; require explicit Accept for updates</span>
        </label>

        <button type="submit" class="join-submit-btn">Join / Create Room</button>
      </form>
    </div>
  `;
}

export function renderWorkspaceView(app, status, files) {
  const pawMode = receiveOnlyMode.get();
  const pending = pendingRemoteUpdate.get();
  return html`
    <div class="card header-bar">
      <div class="header-left">
        <h1>
          <img src="favicon.svg" alt="Tier-Drop Logo" class="brand-logo" width="26" height="26" />
          Tier-Drop
        </h1>
        <span class="room-badge">
          Room: <b>${roomName.get()}</b>
          <button type="button" class="badge-icon-btn" @click=${() => app.copyText(roomName.get())} title="Copy Room Name">📋</button>
        </span>
        <span class="room-badge">
          Pass: <b>${showJoinedPass.get() ? roomPass.get() : '••••••••'}</b>
          <button type="button" class="badge-icon-btn" @click=${() => showJoinedPass.set(!showJoinedPass.get())} title="${showJoinedPass.get() ? 'Hide Password' : 'Show Password'}">${showJoinedPass.get() ? '🙈' : '👁️'}</button>
          <button type="button" class="badge-icon-btn" @click=${() => app.copyText(roomPass.get())} title="Copy Password">📋</button>
        </span>
      </div>
      <div class="header-right">
        <button class="combined-leave-btn ${status === 'Connected' ? 'connected' : ''}" @click=${app.leaveRoom} title="Leave Room">
          <span class="status-dot"></span>
          <span class="status-text">${status.toUpperCase()}</span>
          <span class="divider"></span>
          <span class="action-text">Leave Room</span>
        </button>
      </div>
    </div>

    <div class="workspace">
      <!-- Left Column: Shared Text Pad with Maximize & Syntax Highlighting -->
      <div class="editor-container ${app.isMaximized ? 'maximized' : ''}">
        <div class="editor-toolbar">
          <div class="editor-title-wrap">
            <span class="editor-title">Shared Text Pad</span>
            <span id="badge-lang" class="editor-badge">Auto (JS)</span>
            ${app.isMaximized ? html`<span class="editor-badge max">MAXIMIZED</span>` : ''}
          </div>

          <div class="toolbar-actions">
            <!-- Language Selector -->
            <select class="tool-select" .value=${app.selectedLang} @change=${app.handleLangChange} title="Select Syntax Highlighting Language">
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

            <!-- Receive-Only (PAW) Mode Toggle -->
            <button
              class="tool-btn ${pawMode ? 'active paw-active' : ''}"
              @click=${app.toggleReceiveOnlyMode}
              title="Lock pad and require explicit Accept before incoming updates replace the text"
            >
              ${pawMode ? '🔒 PAW: On' : '🔓 PAW: Off'}
            </button>

            <!-- Wrap Toggle -->
            <button class="tool-btn ${app.isWrap ? 'active' : ''}" @click=${app.toggleWrap} title="Toggle Word Wrap">
              ${app.isWrap ? 'Wrap: On' : 'Wrap: Off'}
            </button>

            <!-- Copy Code -->
            <button class="tool-btn" @click=${app.copyCode} title="Copy code to clipboard">
              ${app.copySuccess ? '✓ Copied' : '📋 Copy'}
            </button>

            <!-- Maximize / Restore Toggle -->
            <button
              class="tool-btn btn-maximize ${app.isMaximized ? 'restoring' : ''}"
              @click=${app.toggleMaximize}
              title="${app.isMaximized ? 'Restore View (Esc)' : 'Maximize Text Pad'}"
            >
              ${app.isMaximized ? '🗗 Restore' : '⛶ Maximize'}
            </button>
          </div>
        </div>

        ${pending ? html`
          <div class="pending-update-banner" role="alert" aria-live="assertive">
            <span class="pending-update-text">
              Incoming update staged (${pending.lines} ${pending.lines === 1 ? 'line' : 'lines'}, ${pending.chars} chars)${pending.strippedInvisibleCount > 0 ? ` — ⚠️ ${pending.strippedInvisibleCount} hidden Unicode char(s) stripped` : ''}.
            </span>
            <div class="pending-update-actions">
              <button type="button" class="pending-accept-btn" @click=${app.acceptPendingUpdate}>Accept Update</button>
              <button type="button" class="pending-discard-btn" @click=${app.discardPendingUpdate}>Discard</button>
            </div>
          </div>
        ` : ''}

        <!-- Editor Body with Synchronized Highlighting Layer -->
        <div class="editor-body">
          ${!app.isWrap ? html`
            <div id="line-numbers" class="line-numbers" aria-hidden="true">1</div>
          ` : ''}

          <div class="code-stage">
            <pre id="highlight-pre" class="code-layer ${app.isWrap ? 'wrap' : 'nowrap'}" aria-hidden="true"><code id="highlight-code"></code></pre>
            <textarea
              id="sync-textarea"
              class="code-layer sync-text ${app.isWrap ? 'wrap' : 'nowrap'} ${pawMode ? 'readonly' : ''}"
              ?readonly=${pawMode}
              placeholder="${pawMode ? 'Receive-Only (PAW) Mode: incoming updates wait for your approval...' : 'Type or paste code/notes here. Changes sync instantly across peers...'}"
              spellcheck="false"
              autocomplete="off"
              autocorrect="off"
              autocapitalize="off"
              @paste=${app.handlePaste}
              @input=${app.handleTextEdit}
              @scroll=${app.handleScroll}
              @keydown=${app.handleKeyDown}
              @keyup=${app.updateCursorStats}
              @click=${app.updateCursorStats}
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
        <div class="sidebar-title">File Sharing</div>

        ${pawMode ? html`
          <div class="dropzone dropzone-disabled" role="note">
            <div>🔒 Receive-Only (PAW) Mode</div>
            <div class="dropzone-hint">Uploads disabled; downloads remain available</div>
          </div>
        ` : html`
          <div
            class="dropzone"
            @dragover=${app.handleDragOver}
            @dragleave=${app.handleDragLeave}
            @drop=${app.handleDrop}
            @click=${() => app.root.querySelector('#file-input').click()}
          >
            <div>📁 Drag & drop file here</div>
            <div class="dropzone-hint">or click to browse (&lt;10MB • 1 per 20s • expires in 5m)</div>
            <input id="file-input" type="file" class="file-input-hidden" @change=${app.handleFileSelect} />
          </div>
        `}

        <div class="shared-files-heading">Shared Files (${files.length})</div>
        <div class="file-list">
          ${files.length === 0 ? html`
            <div class="empty-file-list">No files shared yet</div>
          ` : files.map((f) => html`
            <div class="file-item">
              <div class="file-info">
                <span class="file-name" title="${f.name}">${f.name}</span>
                <span class="file-meta">${f.size} • ${f.time} (5m TTL)</span>
                ${f.hiddenUnicodeCount > 0 ? html`
                  <span class="file-warning-badge">⚠️ ${f.hiddenUnicodeCount} hidden Unicode char(s)</span>
                ` : ''}
              </div>
              <a href="${toSafeOctetStreamDataUrl(f.dataUrl)}" download="${sanitizeDownloadName(f.name)}" rel="noopener noreferrer" class="file-download-btn">Download</a>
            </div>
          `)}
        </div>
      </div>
    </div>
  `;
}

export function renderApp(app) {
  const joined = isJoined.get();
  const status = connStatus.get();
  const files = sharedFiles.get();

  return html`
    ${renderStartupNotifBanner(app)}
    ${renderFileToast()}
    ${renderStatusToast()}
    ${!joined ? renderJoinView(app, status) : renderWorkspaceView(app, status, files)}
  `;
}
