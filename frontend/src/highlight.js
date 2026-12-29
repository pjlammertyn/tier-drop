import { SAFE_TOKEN_CLASS_RE } from './constants.js';
import { sanitizeSharedText, escapeHtml } from './encoding.js';

// Fast, linear-time language detection with zero regex backtracking
export function detectLanguage(code) {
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

export function buildSafeTokenClassName(type, alias) {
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
export function fallbackTokenize(code, lang) {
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
export function fallbackHighlight(code, lang) {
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

export function serializePrismTokensSafely(tokens, depth = 0) {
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

export function appendTokensToDom(parent, tokens, depth = 0) {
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

export function highlightCode(code, lang) {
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
export function renderHighlightedCode(codeEl, code, lang) {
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

const DISPLAY_LANG_MAP = {
  powershell: 'PowerShell',
  javascript: 'JS',
  typescript: 'TS',
  markdown: 'Markdown',
  plaintext: 'Plain Text'
};

export function formatDisplayLang(selectedLang, detectedLang) {
  if (selectedLang === 'auto') {
    const d = detectedLang || 'js';
    const name = DISPLAY_LANG_MAP[d] || d.toUpperCase();
    return `Auto (${name})`;
  }
  return DISPLAY_LANG_MAP[selectedLang] || selectedLang.toUpperCase();
}
