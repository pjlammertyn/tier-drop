import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const read = (rel) => fs.readFileSync(path.join(root, rel), 'utf8');

describe('Static web assets and CSP alignment', () => {
  it('ships required Vite frontend source files and builds public/ output', () => {
    for (const rel of [
      'package.json',
      'vite.config.js',
      'frontend/index.html',
      'frontend/public/favicon.svg',
      'frontend/src/constants.js',
      'frontend/src/state.js',
      'frontend/src/encoding.js',
      'frontend/src/crypto.js',
      'frontend/src/highlight.js',
      'frontend/src/templates.js',
      'frontend/src/sse.js',
      'frontend/src/app.js',
      'frontend/src/style.css',
      'frontend/src/prism-init.js',
      'frontend/src/prism.js',
      'public/index.html',
      'public/favicon.svg'
    ]) {
      const stat = fs.statSync(path.join(root, rel));
      assert.ok(stat.isFile() && stat.size > 0, `${rel} should be a non-empty file`);
    }

    const assetsDir = path.join(root, 'public/assets');
    const builtAssets = fs.readdirSync(assetsDir);
    assert.ok(builtAssets.some((f) => f.endsWith('.js')), 'expected Vite-built JS bundle in public/assets/');
    assert.ok(builtAssets.some((f) => f.endsWith('.css')), 'expected Vite-built CSS bundle in public/assets/');
  });

  it('hardens script tags and contains no inline executable scripts in frontend and built HTML', () => {
    for (const rel of ['frontend/index.html', 'public/index.html']) {
      const html = read(rel);
      assert.ok(html.includes('<tier-drop></tier-drop>'), `${rel} missing <tier-drop> root element`);
      const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
      assert.ok(scripts.length > 0, `expected script tags in ${rel}`);
      for (const [, attrs, body] of scripts) {
        assert.equal(body.trim(), '', `unexpected inline script body in ${rel}: ${body.trim()}`);
        assert.doesNotMatch(attrs, /\bsrc="https?:\/\//i, `unexpected external script in ${rel}: ${attrs}`);
      }
    }
  });

  it('bundles all client scripts locally with strict CSP and pinned Dockerfile digests', () => {
    const srcFiles = fs.readdirSync(path.join(root, 'frontend/src')).filter((f) => f.endsWith('.js'));
    assert.ok(srcFiles.length >= 9, 'expected modular JS files under frontend/src/');
    for (const file of srcFiles) {
      const content = read(`frontend/src/${file}`);
      assert.doesNotMatch(content, /from\s+['"]https?:\/\//i, `frontend/src/${file} must not import from external URLs`);
      assert.doesNotMatch(content, /\bstyle="/i, `frontend/src/${file} must not contain inline style attributes`);
    }
    const pkg = JSON.parse(read('package.json'));
    assert.equal(pkg.dependencies.yjs, undefined, 'yjs dependency should be removed');
    const prismJs = read('frontend/src/prism.js');
    const securityGo = read('security.go');
    const dockerfile = read('Dockerfile');

    assert.ok(prismJs.includes('./prism-init.js'), 'prism.js must initialize Prism.manual before importing prismjs');

    const cspMatch = securityGo.match(/Content-Security-Policy",\s*"([^"]+)"/);
    assert.ok(cspMatch, 'CSP header not found in security.go');
    assert.ok(cspMatch[1].includes("script-src 'self';"), `CSP must lock script-src to 'self': ${cspMatch[1]}`);
    assert.ok(cspMatch[1].includes("style-src 'self';"), `CSP must lock style-src to 'self': ${cspMatch[1]}`);
    assert.ok(!cspMatch[1].includes("'unsafe-inline'"), `CSP must not contain unsafe-inline: ${cspMatch[1]}`);

    const fromLines = [...dockerfile.matchAll(/^FROM\s+(\S+)/gm)].map((m) => m[1]);
    assert.ok(fromLines.length >= 3, 'expected multi-stage Dockerfile with web-builder, go-builder, and production stages');
    for (const img of fromLines) {
      assert.ok(img.includes('@sha256:'), `Dockerfile image must be digest-pinned: ${img}`);
    }
  });

  it('documents Tier 0, Tier 1, Tier 2 and all env vars in README.md', () => {
    const readme = read('README.md');
    for (const token of ['Tier 0', 'Tier 1', 'Tier 2', 'PAW', 'PowerShell', 'Vite', 'ADDR', 'ALLOWED_ORIGINS', 'TRUSTED_PROXIES', 'LOG_LEVEL', 'LOG_FORMAT', 'Threat Model', 'X-Room-Id']) {
      assert.ok(readme.includes(token), `README.md missing expected content: ${token}`);
    }
    assert.doesNotMatch(readme, /keyloggers/i, 'README.md must not claim protection against keyloggers');
    assert.ok(fs.statSync(path.join(root, 'SECURITY.md')).size > 0, 'SECURITY.md must exist and be non-empty');
  });

  it('ships a self-contained accessible static site under website/ for GitHub Pages', () => {
    for (const rel of ['website/index.html', 'website/styles.css', 'website/main.js', 'website/favicon.svg', '.github/workflows/pages.yml']) {
      const stat = fs.statSync(path.join(root, rel));
      assert.ok(stat.isFile() && stat.size > 0, `${rel} should be a non-empty file`);
    }
    assert.ok(fs.statSync(path.join(root, 'website/.nojekyll')).isFile(), 'website/.nojekyll must exist');

    const html = read('website/index.html');
    assert.match(html, /<meta\s+name="color-scheme"\s+content="light dark"\s*\/?>/i);
    assert.doesNotMatch(html, /keyloggers/i, 'website/index.html must not claim protection against keyloggers');
    assert.doesNotMatch(html, /trusting the relay server/i, 'website/index.html must align with Threat Model');
    assert.ok(html.includes('<nav '), 'website/index.html missing <nav>');
    assert.ok(html.includes('<main '), 'website/index.html missing <main>');
    for (const tier of ['Tier 0', 'Tier 1', 'Tier 2', 'PAW', 'PowerShell']) {
      assert.ok(html.includes(tier), `website/index.html missing ${tier}`);
    }

    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    assert.ok(scripts.length > 0, 'website/index.html should load main.js');
    for (const [, , body] of scripts) {
      assert.equal(body.trim(), '', `unexpected inline script body in website/index.html: ${body.trim()}`);
    }

    const copyTargets = [...html.matchAll(/commandfor="([^"]+)"/g)].map((m) => m[1]);
    assert.ok(copyTargets.length > 0, 'expected copy buttons with commandfor targets');
    for (const targetId of copyTargets) {
      assert.ok(html.includes(`id="${targetId}"`), `missing commandfor target id="${targetId}"`);
    }

    const pagesWorkflow = read('.github/workflows/pages.yml');
    assert.match(pagesWorkflow, /path:\s*website\b/);
    assert.ok(pagesWorkflow.includes('actions/deploy-pages@'));
  });
});
