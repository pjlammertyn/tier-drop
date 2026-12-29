import { describe, it, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { ensureGlobals, createMockNode } from './helpers/env.mjs';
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
} from '../frontend/src/highlight.js';

before(() => {
  ensureGlobals();
});

beforeEach(() => {
  globalThis.window.Prism = {};
});

describe('highlight.js', () => {
  it('detects supported languages accurately', () => {
    assert.equal(detectLanguage('Get-Process -Name node | Where-Object { $_ -eq $true }'), 'powershell');
    assert.equal(detectLanguage('package main\nfunc main() { x := 1 }'), 'go');
    assert.equal(detectLanguage('<!DOCTYPE html><html></html>'), 'markup');
    assert.equal(detectLanguage('{"hello": "world"}'), 'json');
    assert.equal(detectLanguage('{not valid json: 1}'), 'javascript');
    assert.equal(detectLanguage('def hello():\n    return 1'), 'python');
    assert.equal(detectLanguage('.btn { color: red; }'), 'css');
    assert.equal(detectLanguage('interface User { name: string }'), 'typescript');
    assert.equal(detectLanguage('#!/bin/bash\necho "hi"'), 'bash');
    assert.equal(detectLanguage('# Heading\nSome text'), 'markdown');
    assert.equal(detectLanguage('const x = 1;'), 'javascript');
    assert.equal(detectLanguage('   '), 'javascript');
    assert.equal(detectLanguage(null), 'javascript');
  });

  it('filters unsafe CSS class names in buildSafeTokenClassName', () => {
    assert.equal(buildSafeTokenClassName('keyword', ['extra-1', 'bad"onclick=alert(1)', 'keyword']), 'token keyword extra-1');
    assert.equal(buildSafeTokenClassName('<script>', 'ok_cls'), 'token ok_cls');
  });

  it('tokenizes default and PowerShell code safely without matching hyphenated identifiers as operators', () => {
    const jsTokens = fallbackTokenize('const x = 42; // <script>', 'javascript');
    assert.ok(jsTokens.some((t) => t.type === 'keyword' && t.content === 'const'));
    assert.ok(jsTokens.some((t) => t.type === 'number' && t.content === '42'));
    assert.ok(jsTokens.some((t) => t.type === 'comment' && t.content.includes('<script>')));

    const psTokens = fallbackTokenize('$env:FOO Get-Item -eq 1 foo-eq 2', 'powershell');
    assert.ok(psTokens.some((t) => t.type === 'variable' && t.content === '$env:FOO'));
    assert.ok(psTokens.some((t) => t.type === 'function' && t.content === 'Get-Item'));
    assert.ok(psTokens.some((t) => t.type === 'operator' && t.content === '-eq'));
    assert.ok(!psTokens.some((t) => t.type === 'operator' && t.content === 'foo-eq'));

    const htmlOut = fallbackHighlight('<img src=x onerror=alert(1)>', 'javascript');
    assert.ok(!htmlOut.includes('<img'));
    assert.ok(htmlOut.includes('&lt;img'));
  });

  it('serializes Prism tokens safely with depth limit and fallback on throw', () => {
    const out = serializePrismTokensSafely([
      { type: 'keyword', alias: 'evil"x', content: '<b>let</b>' },
      ' x'
    ]);
    assert.equal(out, '<span class="token keyword">&lt;b&gt;let&lt;&#x2F;b&gt;</span> x');

    let nested = 'leaf';
    for (let i = 0; i < 20; i++) nested = [nested];
    assert.equal(serializePrismTokensSafely(nested), '');

    window.Prism = {
      languages: { markup: {} },
      tokenize() {
        return [{ type: 'tag', content: '<p>' }];
      }
    };
    assert.equal(highlightCode('<p>', 'html'), '<span class="token tag">&lt;p&gt;</span>');

    window.Prism = {
      languages: { javascript: {} },
      tokenize() {
        throw new Error('boom');
      }
    };
    const safe = highlightCode('const a = "<x>";', 'javascript');
    assert.ok(safe.includes('<span class="token keyword">const</span>'));
    assert.ok(!safe.includes('<x>'));
  });

  it('appends and renders tokens strictly as Text and SPAN DOM nodes', () => {
    const parent = createMockNode(1, 'CODE');
    appendTokensToDom(parent, [{ type: 'keyword', alias: 'bad"cls', content: 'const' }, ' x', { content: '!' }]);
    assert.equal(parent.childNodes.length, 3);
    assert.equal(parent.childNodes[0].className, 'token keyword');
    assert.equal(parent.textContent, 'const x!');

    const codeEl = createMockNode(1, 'CODE');
    renderHighlightedCode(codeEl, 'const x = "<script>alert(1)</script>";', 'javascript');
    assert.ok(codeEl.childNodes.length > 0);
    for (const child of codeEl.childNodes) {
      assert.ok(child.nodeType === 3 || child.tagName === 'SPAN');
    }
    assert.equal(codeEl.textContent, 'const x = "<script>alert(1)</script>";');

    renderHighlightedCode(codeEl, 'plain <b>text</b>', 'plaintext');
    assert.equal(codeEl.childNodes.length, 0);
    assert.equal(codeEl.textContent, 'plain <b>text</b>');

    renderHighlightedCode(codeEl, '', 'auto');
    assert.equal(codeEl.textContent, '');
  });

  it('formats display language labels', () => {
    assert.equal(formatDisplayLang('auto', 'powershell'), 'Auto (PowerShell)');
    assert.equal(formatDisplayLang('auto', 'go'), 'Auto (GO)');
    assert.equal(formatDisplayLang('typescript', 'javascript'), 'TS');
    assert.equal(formatDisplayLang('plaintext', 'go'), 'Plain Text');
  });
});
