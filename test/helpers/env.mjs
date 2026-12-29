import { registerHooks } from 'node:module';

let hooksInstalled = false;

function makeStorage() {
  const map = new Map();
  return {
    getItem(k) {
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(String(k), String(v));
    },
    removeItem(k) {
      map.delete(String(k));
    },
    clear() {
      map.clear();
    }
  };
}

function makeClassList(el) {
  const set = new Set();
  const sync = () => {
    el._className = Array.from(set).join(' ');
  };
  return {
    add(...names) {
      for (const n of names) {
        if (n) set.add(n);
      }
      sync();
    },
    remove(...names) {
      for (const n of names) set.delete(n);
      sync();
    },
    contains(name) {
      return set.has(name);
    },
    toggle(name, force) {
      const shouldAdd = force !== undefined ? Boolean(force) : !set.has(name);
      if (shouldAdd) set.add(name);
      else set.delete(name);
      sync();
      return shouldAdd;
    },
    _replaceFromString(str) {
      set.clear();
      for (const part of String(str || '').split(/\s+/)) {
        if (part) set.add(part);
      }
    }
  };
}

export function createMockNode(nodeType, tagName = '') {
  const node = {
    nodeType,
    tagName,
    childNodes: [],
    style: {},
    value: '',
    type: '',
    selectionStart: 0,
    selectionEnd: 0,
    scrollTop: 0,
    scrollLeft: 0,
    _text: '',
    _className: '',
    get className() {
      return this._className;
    },
    set className(val) {
      this._className = String(val || '');
      this.classList._replaceFromString(this._className);
    },
    get textContent() {
      if (this.nodeType === 3) return this._text;
      if (this.childNodes.length === 0) return this._text;
      return this.childNodes.map((c) => c.textContent).join('');
    },
    set textContent(val) {
      const s = String(val ?? '');
      this.childNodes = [];
      this._text = s;
    },
    appendChild(child) {
      if (child && child.nodeType === 11) {
        this.childNodes.push(...child.childNodes);
        child.childNodes = [];
      } else if (child) {
        this.childNodes.push(child);
      }
      return child;
    },
    replaceChildren(...nodes) {
      this.childNodes = [];
      this._text = '';
      for (const n of nodes) {
        this.appendChild(n);
      }
    },
    setSelectionRange(start, end) {
      this.selectionStart = start;
      this.selectionEnd = end;
    },
    focus() {},
    select() {},
    click() {},
    querySelector() {
      return null;
    }
  };
  node.classList = makeClassList(node);
  return node;
}

export function createMockDocument() {
  const body = createMockNode(1, 'BODY');
  body.removeChild = () => {};
  return {
    body,
    execCommand() {
      return true;
    },
    createElement(tag) {
      return createMockNode(1, String(tag).toUpperCase());
    },
    createTextNode(text) {
      const node = createMockNode(3);
      node._text = String(text ?? '');
      return node;
    },
    createDocumentFragment() {
      return createMockNode(11);
    }
  };
}

export const envState = {
  alerts: [],
  fetches: [],
  fetchHandler: async () => ({ ok: true, status: 200 }),
  eventSources: [],
  notifications: [],
  clipboardWrites: [],
  definedElements: new Map()
};

function installMockHooks() {
  if (hooksInstalled) return;
  hooksInstalled = true;

  const litMock = `
export class LitElement {
  connectedCallback() {}
  disconnectedCallback() {}
  updated() {}
  querySelector() { return null; }
}
export const html = (strings, ...values) => ({ strings, values });
`;

  const signalsMock = `
export const SignalWatcher = (Base) => Base;
export const signal = (initial) => {
  let value = initial;
  return {
    get() { return value; },
    set(next) { value = next; }
  };
};
`;

  const yjsMock = `
class MockText {
  constructor() {
    this._value = '';
    this._observers = [];
  }
  get length() { return this._value.length; }
  toString() { return this._value; }
  observe(fn) { this._observers.push(fn); }
  delete(index, len) {
    this._value = this._value.slice(0, index) + this._value.slice(index + len);
    this._emit();
  }
  insert(index, str) {
    this._value = this._value.slice(0, index) + str + this._value.slice(index);
    this._emit();
  }
  _emit() {
    for (const fn of this._observers) fn();
  }
}

export class Doc {
  constructor() {
    this._texts = new Map();
    this._listeners = new Map();
  }
  getText(name) {
    if (!this._texts.has(name)) {
      this._texts.set(name, new MockText());
    }
    return this._texts.get(name);
  }
  on(event, fn) {
    if (!this._listeners.has(event)) {
      this._listeners.set(event, []);
    }
    this._listeners.get(event).push(fn);
  }
  transact(fn, origin) {
    fn();
    const handlers = this._listeners.get('update') || [];
    const payload = new TextEncoder().encode(this.getText('shared-text').toString());
    for (const h of handlers) h(payload, origin);
  }
  destroy() {
    this._texts.clear();
    this._listeners.clear();
  }
}

export const encodeStateVector = () => new Uint8Array([1, 2, 3]);
export const encodeStateAsUpdate = (doc) => new TextEncoder().encode(doc.getText('shared-text').toString());
export const applyUpdate = (doc, update) => {
  const txt = doc.getText('shared-text');
  txt.delete(0, txt.length);
  txt.insert(0, new TextDecoder().decode(update));
};
`;

  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (
        specifier === 'lit' ||
        specifier === '@lit-labs/signals' ||
        specifier === 'yjs' ||
        specifier === './prism.js'
      ) {
        return {
          url: `mock-pkg:${specifier}`,
          shortCircuit: true,
          format: 'module'
        };
      }
      return nextResolve(specifier, context);
    },
    load(url, context, nextLoad) {
      if (url === 'mock-pkg:lit') {
        return { format: 'module', shortCircuit: true, source: litMock };
      }
      if (url === 'mock-pkg:@lit-labs/signals') {
        return { format: 'module', shortCircuit: true, source: signalsMock };
      }
      if (url === 'mock-pkg:yjs') {
        return { format: 'module', shortCircuit: true, source: yjsMock };
      }
      if (url === 'mock-pkg:./prism.js') {
        return { format: 'module', shortCircuit: true, source: '' };
      }
      return nextLoad(url, context);
    }
  });
}

class MockEventSource {
  constructor(url) {
    this.url = url;
    this.closed = false;
    this.onopen = null;
    this.onerror = null;
    this.onmessage = null;
    envState.eventSources.push(this);
  }
  close() {
    this.closed = true;
  }
}

class MockNotification {
  static permission = 'granted';
  static async requestPermission() {
    return MockNotification.permission;
  }
  constructor(title, options) {
    this.title = title;
    this.options = options;
    this.onclick = null;
    this.closed = false;
    envState.notifications.push(this);
  }
  close() {
    this.closed = true;
  }
}

function installGlobals() {
  const localStorage = makeStorage();
  const sessionStorage = makeStorage();
  const document = createMockDocument();
  const listeners = new Map();

  const windowObj = {
    Prism: {},
    crypto: globalThis.crypto,
    localStorage,
    sessionStorage,
    document,
    Notification: MockNotification,
    clipboardData: null,
    focus() {},
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx !== -1) list.splice(idx, 1);
    }
  };

  globalThis.window = windowObj;
  globalThis.document = document;
  globalThis.localStorage = localStorage;
  globalThis.sessionStorage = sessionStorage;
  globalThis.Notification = MockNotification;
  globalThis.EventSource = MockEventSource;
  globalThis.customElements = {
    define(name, ctor) {
      envState.definedElements.set(name, ctor);
    }
  };
  globalThis.alert = (msg) => {
    envState.alerts.push(String(msg));
  };
  globalThis.fetch = async (url, init) => {
    envState.fetches.push({ url, init });
    return envState.fetchHandler(url, init);
  };
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    writable: true,
    value: {
      userActivation: { isActive: true },
      clipboard: {
        async writeText(text) {
          envState.clipboardWrites.push(String(text));
        }
      }
    }
  });
}

let globalsInstalled = false;

export function ensureGlobals() {
  if (globalsInstalled) return;
  globalsInstalled = true;
  installGlobals();
}

let loadedModule = null;

export async function loadApp() {
  if (loadedModule) return loadedModule;
  installMockHooks();
  ensureGlobals();
  loadedModule = await import('../../frontend/src/app.js');
  return loadedModule;
}

export function resetEnv(mod) {
  globalThis.localStorage.clear();
  globalThis.sessionStorage.clear();
  globalThis.window.Prism = {};
  globalThis.Notification.permission = 'granted';
  envState.alerts.length = 0;
  envState.fetches.length = 0;
  envState.fetchHandler = async () => ({ ok: true, status: 200 });
  envState.eventSources.length = 0;
  envState.notifications.length = 0;
  envState.clipboardWrites.length = 0;

  if (mod) {
    mod.roomName.set('');
    mod.roomPass.set('');
    mod.isJoined.set(false);
    mod.connStatus.set('Disconnected');
    mod.sharedFiles.set([]);
    mod.showPass.set(false);
    mod.showJoinedPass.set(false);
    mod.fileToast.set(null);
    mod.showStartupNotifPrompt.set(false);
  }
}
