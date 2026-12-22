import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LIMITS } from '../../public/js/core/validator.js';
import { inEachBrowser } from '../support/browsers.js';
import { html } from '../support/analysis.js';

const MARKER = 'marker7731';

const PAYLOADS = [
  `<img src=x onerror=alert('${MARKER}')>`,
  `<script>window.hit='${MARKER}'</script>`,
  `"><svg onload=alert(1)>${MARKER}`,
  `javascript:alert(1)//${MARKER}`,
  `{{constructor.constructor('alert(1)')()}}${MARKER}`,
  `</textarea><iframe src=//evil.example/${MARKER}>`
];

const HOSTILE = html(
  ...PAYLOADS.map((payload) => `X-Generator: ${payload}`),
  `Server: ${PAYLOADS[0]}`,
  `Content-Security-Policy: script-src ${PAYLOADS[1]}`,
  `Set-Cookie: <img/src=x/onerror=alert(1)>=${MARKER}; Secure`,
  `Referrer-Policy: ${PAYLOADS[2]}`,
  `Access-Control-Allow-Origin: ${PAYLOADS[3]}`,
  `X-Frame-Options: ${PAYLOADS[5]}`,
  '__proto__: polluted',
  'constructor: polluted'
);

function instrument() {
  const calls = [];
  Object.defineProperty(window, 'sinkCalls', { value: calls });
  const wrapSetter = (owner, name) => {
    const descriptor = Object.getOwnPropertyDescriptor(owner, name);
    if (descriptor?.set) {
      Object.defineProperty(owner, name, { ...descriptor, set() { calls.push(name); } });
    }
  };
  const wrapMethod = (owner, name) => {
    if (owner && typeof owner[name] === 'function') {
      owner[name] = () => { calls.push(name); };
    }
  };
  for (const name of ['innerHTML', 'outerHTML']) {
    wrapSetter(Element.prototype, name);
  }
  wrapSetter(ShadowRoot.prototype, 'innerHTML');
  wrapSetter(HTMLIFrameElement.prototype, 'srcdoc');
  for (const name of ['insertAdjacentHTML', 'setHTML', 'setHTMLUnsafe', 'setAttribute']) {
    wrapMethod(Element.prototype, name);
  }
  wrapMethod(Document.prototype, 'write');
  wrapMethod(Document.prototype, 'writeln');
  wrapMethod(Range.prototype, 'createContextualFragment');
  wrapMethod(DOMParser.prototype, 'parseFromString');
  wrapMethod(Navigator.prototype, 'sendBeacon');
  wrapMethod(XMLHttpRequest.prototype, 'open');
  for (const name of ['eval', 'fetch', 'alert', 'WebSocket', 'EventSource', 'Function']) {
    window[name] = () => { calls.push(name); };
  }
}

inEachBrowser('Security', (session, browser) => {
  test('hostile header values are shown as text and reach no markup or code sink', async () => {
    const user = session();
    await user.open({ prepare: instrument });
    await user.paste(HOSTILE);
    const page = await user.state();
    assert.equal(page.state, 'ready');
    for (const payload of PAYLOADS.slice(0, 3)) {
      assert.ok(page.text.includes(payload), payload);
    }
    const probe = await user.page.evaluate(() => ({
      calls: window.sinkCalls,
      hit: window.hit !== undefined,
      polluted: {}.polluted !== undefined,
      injected: document.querySelectorAll('#results img, #results script, #results iframe, #results svg, #results [onerror]').length,
      links: [...document.querySelectorAll('#results a')].filter((link) => link.protocol !== 'https:' || link.rel !== 'noopener noreferrer').length
    }));
    assert.deepEqual(probe, { calls: [], hit: false, polluted: false, injected: 0, links: 0 });
    assert.deepEqual(user.problems, []);
  });

  test('no network request is issued after the page has loaded', async () => {
    const user = session();
    await user.open();
    const loaded = user.requests.length;
    const served = user.server.requests.length;
    await user.paste(HOSTILE);
    await user.page.click('#load-sample');
    await user.download('#save-json', 'fieldline-report.json');
    await user.page.click('#clear-input');
    await user.type('HTTP/1.1 200 OK');
    await new Promise((done) => { setTimeout(done, 500); });
    assert.deepEqual(user.requests.slice(loaded).filter((url) => !url.startsWith('blob:') && !url.startsWith('data:')), []);
    assert.equal(user.server.requests.length, served);
    assert.ok(user.requests.slice(0, loaded).filter((url) => !url.startsWith('data:')).every((url) => url.startsWith(user.server.origin)));
  });

  for (const [name, text] of [
    ['bare CR', 'HTTP/1.1 200 OK\r\nA: b\rSet-Cookie: x=1\r\n'],
    ['escape character', 'HTTP/1.1 200 OK\r\nA: \u001b[31m\r\n'],
    ['non-ASCII text', 'HTTP/1.1 200 OK\r\nA: \u202e\r\n'],
    ['oversized input', `HTTP/1.1 200 OK\r\n${`A: ${'b'.repeat(16000)}\r\n`.repeat(5)}`],
    ['too many lines', `HTTP/1.1 200 OK\r\n${'A: b\r\n'.repeat(LIMITS.lines)}`],
    ['folded header', 'HTTP/1.1 200 OK\r\nA: b\r\n c\r\n'],
    ['text that is not a response', `random ${MARKER} text`]
  ]) {
    test(`pasted ${name} is discarded with the generic message`, async () => {
      const user = session();
      await user.open();
      await user.page.click('#load-sample');
      await user.page.evaluate(() => document.getElementById('response-input').select());
      await user.paste(text);
      const page = await user.state();
      assert.equal(page.state, 'discarded');
      assert.equal(page.message, 'The input was not accepted and has been discarded. See the accepted format below the input box.');
      assert.equal(page.value, '');
      assert.deepEqual(page.rules, []);
      assert.equal(page.exportable, false);
      assert.deepEqual(user.problems, []);
    });
  }

  test('NUL set directly in the field is discarded', async () => {
    const user = session();
    await user.open();
    await user.setInput('HTTP/1.1 200 OK\nA: b\0');
    assert.equal((await user.state()).state, 'discarded');
  });

  test('an internal fault is shown generically and nothing reaches the console', async () => {
    const user = session();
    await user.open({
      prepare: () => {
        const original = Document.prototype.createDocumentFragment;
        Document.prototype.createDocumentFragment = function createDocumentFragment() {
          if (this.getElementById('response-input')?.value) {
            throw new Error('internal detail');
          }
          return original.call(this);
        };
      }
    });
    await user.page.click('#load-sample');
    const page = await user.state();
    assert.equal(page.state, 'discarded');
    assert.equal(page.value, '');
    assert.equal(page.message.includes('internal'), false);
    assert.deepEqual(user.problems, []);
  });

  test('the page policy blocks inline script, evaluation and outbound requests', async () => {
    const user = session();
    await user.open();
    const violations = await user.page.evaluate(async () => {
      const seen = [];
      document.addEventListener('securitypolicyviolation', (event) => seen.push(event.effectiveDirective));
      const script = document.createElement('script');
      try {
        script.append(document.createTextNode('window.inlineRan = true'));
        document.head.append(script);
      } catch {
        seen.push('blocked');
      }
      const image = new Image();
      image.src = 'https://blocked.invalid/x.png';
      await fetch('/index.html').catch(() => {});
      await new Promise((done) => { setTimeout(done, 200); });
      return { seen, ran: window.inlineRan === true };
    });
    assert.equal(violations.ran, false);
    assert.ok(violations.seen.includes('connect-src'), JSON.stringify(violations));
    assert.ok(violations.seen.includes('img-src'), JSON.stringify(violations));
  });
});
