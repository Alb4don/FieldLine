import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inEachBrowser } from '../support/browsers.js';
import { html, response } from '../support/analysis.js';

inEachBrowser('Feature: analyze response headers', (session) => {
  const scenario = (name, { given = '/', when, then }) => test(`Scenario: ${name}`, async () => {
    const user = session();
    await user.open({ path: given });
    await when(user);
    await then(await user.state(), user);
    assert.deepEqual(user.problems, []);
  });

  scenario('the page waits for input', {
    when: async () => {},
    then: (page) => {
      assert.equal(page.state, 'idle');
      assert.deepEqual(page.counts, [0, 0, 0, 0]);
      assert.equal(page.exportable, false);
    }
  });

  scenario('a user pastes a response copied with CRLF line endings', {
    when: (user) => user.paste(html('Server: nginx/1.18.0', 'X-Frame-Options: DENY')),
    then: (page) => {
      assert.equal(page.state, 'ready');
      assert.ok(page.rules.some(([rule, status]) => rule === 'x-frame-options' && status === 'pass'));
      assert.ok(page.text.includes('nginx/1.18.0'));
      assert.equal(page.counts.reduce((a, b) => a + b), page.rules.length);
      assert.equal(page.exportable, true);
    }
  });

  scenario('a user types a response and sees results as the lines are completed', {
    when: async (user) => {
      await user.type('HTTP/1.1 2');
      assert.equal((await user.state()).state, 'pending');
      await user.type('00 OK');
      assert.equal((await user.state()).state, 'ready');
      await user.type('\nX-Powered-By');
      assert.equal((await user.state()).state, 'pending');
      await user.type(': PHP');
    },
    then: (page) => {
      assert.equal(page.state, 'ready');
      assert.ok(page.rules.some(([rule, status]) => rule === 'x-powered-by' && status === 'warning'));
    }
  });

  scenario('a user leaves a malformed line behind', {
    when: (user) => user.type('HTTP/1.1 200 OK\nnot a header\nA'),
    then: (page) => {
      assert.equal(page.state, 'discarded');
      assert.equal(page.value, '');
      assert.deepEqual(page.rules, []);
    }
  });

  scenario('a redirect does not raise document-only findings', {
    when: (user) => user.paste(response(['Location: https://a.example/'], 'HTTP/1.1 301 Moved Permanently')),
    then: (page) => {
      for (const id of ['content-security-policy', 'x-frame-options', 'cross-origin-opener-policy']) {
        assert.ok(page.rules.some(([rule, status]) => rule === id && status === 'not-applicable'), id);
      }
    }
  });

  scenario('a user loads the sample and then clears it', {
    when: async (user) => {
      await user.page.click('#load-sample');
      const loaded = await user.state();
      assert.equal(loaded.state, 'ready');
      assert.ok(loaded.counts[0] > 0);
      assert.equal(loaded.rules[0][1], 'fail');
      await user.page.click('#clear-input');
    },
    then: (page) => {
      assert.equal(page.state, 'idle');
      assert.equal(page.value, '');
      assert.deepEqual(page.rules, []);
      assert.equal(page.exportable, false);
    }
  });

  scenario('a user exports the report as JSON and as text', {
    when: (user) => user.page.click('#load-sample'),
    then: async (page, user) => {
      const json = JSON.parse(await user.download('#save-json', 'fieldline-report.json'));
      assert.deepEqual(json.findings.map((item) => [item.ruleId, item.status]), page.rules);
      const text = await user.download('#save-text', 'fieldline-report.txt');
      assert.ok(text.includes('[FAIL] Content-Security-Policy'));
      assert.equal((text + JSON.stringify(json)).includes('9f2c4b7e1a'), false);
    }
  });

  scenario('a user works with the keyboard only', {
    when: async (user) => {
      const focused = () => user.page.evaluate(() => {
        const node = document.activeElement;
        return { id: node.id || node.className, outline: getComputedStyle(node).outlineStyle };
      });
      const visited = [];
      for (let i = 0; i < 3; i += 1) {
        await user.page.keyboard.press('Tab');
        visited.push(await focused());
      }
      assert.deepEqual(visited.map((item) => item.id), ['skip', 'response-input', 'load-sample']);
      assert.ok(visited.every((item) => item.outline === 'solid'));
      await user.page.keyboard.press('Enter');
    },
    then: (page) => assert.equal(page.state, 'ready')
  });

  scenario('a user reloads and no input is restored', {
    when: async (user) => {
      await user.paste(html('X-Generator: private-marker'));
      await user.page.reload({ waitUntil: 'load' });
      await user.page.waitForSelector('#response-input:not([disabled])');
    },
    then: async (page, user) => {
      assert.equal(page.value, '');
      const stored = await user.page.evaluate(() => [localStorage.length, sessionStorage.length, document.cookie]);
      assert.deepEqual(stored, [0, 0, '']);
    }
  });
});
