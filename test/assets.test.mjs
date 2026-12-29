import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const read = (rel) => fs.readFileSync(path.join(root, rel), 'utf8');

describe('Static web assets and CSP alignment', () => {
  it('ships required non-empty assets in public/', () => {
    for (const rel of ['public/index.html', 'public/style.css', 'public/favicon.svg', 'public/app.js']) {
      const stat = fs.statSync(path.join(root, rel));
      assert.ok(stat.isFile() && stat.size > 0, `${rel} should be a non-empty file`);
    }
  });

  it('hardens script tags and contains no inline executable scripts in index.html', () => {
    const html = read('public/index.html');
    assert.ok(html.includes('<tier-drop></tier-drop>'), 'missing <tier-drop> root element');
    assert.match(html, /<script[^>]*type="module"[^>]*src="app\.js(\?[^"]*)?"/);

    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    assert.ok(scripts.length > 0, 'expected script tags in index.html');

    let sawPrismCore = false;
    for (const [, attrs, body] of scripts) {
      assert.equal(body.trim(), '', `unexpected inline script body: ${body.trim()}`);
      if (/\bsrc="https?:\/\//i.test(attrs)) {
        assert.match(attrs, /\bcrossorigin="anonymous"/i, `external script missing crossorigin: ${attrs}`);
        assert.match(attrs, /\breferrerpolicy="no-referrer"/i, `external script missing referrerpolicy: ${attrs}`);
        if (attrs.includes('prism.min.js')) {
          sawPrismCore = true;
          assert.match(attrs, /\bdata-manual\b/i, 'prism.min.js must include data-manual');
        }
      }
    }
    assert.ok(sawPrismCore, 'expected prism.min.js script tag');
  });

  it('aligns security.go Content-Security-Policy with external script origins', () => {
    const html = read('public/index.html');
    const appJs = read('public/app.js');
    const securityGo = read('security.go');

    const cspMatch = securityGo.match(/Content-Security-Policy",\s*"([^"]+)"/);
    assert.ok(cspMatch, 'CSP header not found in security.go');
    const scriptSrcMatch = cspMatch[1].match(/script-src\s+([^;]+)/);
    assert.ok(scriptSrcMatch, 'script-src directive not found in CSP');
    const scriptSrc = scriptSrcMatch[1];

    assert.ok(!scriptSrc.includes("'unsafe-inline'"), 'script-src must not allow unsafe-inline');

    const origins = new Set();
    for (const m of html.matchAll(/\bsrc="(https:\/\/[^/"]+)/gi)) {
      origins.add(m[1]);
    }
    for (const m of appJs.matchAll(/from\s+'(https:\/\/[^/']+)/gi)) {
      origins.add(m[1]);
    }
    assert.ok(origins.size > 0, 'expected at least one external script origin');

    for (const origin of origins) {
      assert.ok(scriptSrc.includes(origin), `CSP script-src missing origin ${origin}: ${scriptSrc}`);
    }
  });

  it('documents Tier 0, Tier 1, Tier 2 and all env vars in README.md', () => {
    const readme = read('README.md');
    for (const token of ['Tier 0', 'Tier 1', 'Tier 2', 'PAW', 'PowerShell', 'ADDR', 'ALLOWED_ORIGINS', 'TRUSTED_PROXIES', 'LOG_LEVEL', 'LOG_FORMAT']) {
      assert.ok(readme.includes(token), `README.md missing expected content: ${token}`);
    }
  });

  it('ships a self-contained accessible static site under website/ for GitHub Pages', () => {
    for (const rel of ['website/index.html', 'website/styles.css', 'website/main.js', 'website/favicon.svg', '.github/workflows/pages.yml']) {
      const stat = fs.statSync(path.join(root, rel));
      assert.ok(stat.isFile() && stat.size > 0, `${rel} should be a non-empty file`);
    }
    assert.ok(fs.statSync(path.join(root, 'website/.nojekyll')).isFile(), 'website/.nojekyll must exist');

    const html = read('website/index.html');
    assert.match(html, /<meta\s+name="color-scheme"\s+content="light dark"\s*\/?>/i);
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
