import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { createSuite, response } from '../support/analysis.js';
import { readDeploymentHeaders } from '../../tools/serve.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));

async function sources(directory, extensions) {
  const entries = await readdir(ROOT + directory, { recursive: true, withFileTypes: true });
  return Promise.all(entries
    .filter((entry) => entry.isFile() && extensions.some((extension) => entry.name.endsWith(extension)))
    .map(async (entry) => {
      const path = `${entry.parentPath}/${entry.name}`;
      return { path, text: await readFile(path, 'utf8') };
    }));
}

const withoutStrings = (text) => text.replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"/g, "''").replace(/`(?:\\.|[^`\\])*`/g, "''");

test('application code uses no markup, code-evaluation, network or storage API', async () => {
  const forbidden = [
    'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'setHTML', 'createContextualFragment', 'DOMParser', 'srcdoc', 'document.write',
    'eval(', 'Function(', 'fetch(', 'XMLHttpRequest', 'WebSocket', 'WebTransport', 'EventSource', 'RTCPeerConnection', 'sendBeacon',
    'importScripts', 'serviceWorker', 'Worker(', 'localStorage', 'sessionStorage', 'indexedDB', 'caches', '.cookie =', 'console.',
    'setAttribute(', 'import('
  ];
  for (const { path, text } of await sources('public/js', ['.js'])) {
    for (const name of forbidden) {
      assert.equal(withoutStrings(text).includes(name), false, `${name} in ${path}`);
    }
  }
});

test('application code contains no regular expressions', async () => {
  for (const { path, text } of await sources('public/js', ['.js'])) {
    assert.equal(/[=(,:!&|?;{}\n]\s*\/[^/*\s]/.test(withoutStrings(text)) || text.includes('RegExp'), false, path);
  }
});

test('source files contain no comments', async () => {
  const files = [
    ...await sources('public', ['.js', '.css', '.html', '.svg']), ...await sources('test', ['.js']),
    ...await sources('tools', ['.js']), ...await sources('deploy', ['.conf'])
  ];
  assert.ok(files.length > 30);
  for (const { path, text } of files) {
    const isScript = path.endsWith('.js');
    const plain = isScript ? withoutStrings(text) : text;
    if (isScript) {
      assert.equal(/(^|\s)\/\/|(^|\s)\/\*/m.test(plain), false, path);
    } else if (path.endsWith('.conf')) {
      assert.equal(/^\s*#/m.test(plain), false, path);
    } else {
      assert.equal(plain.includes('/*') || plain.includes('<!--'), false, path);
    }
  }
});

test('page has no inline script, inline style, event handler or external resource', async () => {
  const page = await readFile(`${ROOT}public/index.html`, 'utf8');
  assert.equal(/\son[a-z]+\s*=/i.test(page), false);
  assert.equal(/<style|\sstyle\s*=/i.test(page), false);
  assert.equal(/<script(?![^>]*\ssrc=)/i.test(page), false);
  assert.equal(/(?:src|href)="(?:https?:)?\/\//i.test(page), false);
  const style = await readFile(`${ROOT}public/css/style.css`, 'utf8');
  assert.equal(/url\(|@import|@font-face|gradient|animation|backdrop-filter/i.test(style), false);
});

test('meta policy equals the header policy except for frame-ancestors, which meta cannot carry', async () => {
  const page = await readFile(`${ROOT}public/index.html`, 'utf8');
  const meta = page.match(/http-equiv="Content-Security-Policy" content="([^"]*)"/)[1];
  const header = Object.fromEntries(await readDeploymentHeaders())['Content-Security-Policy'];
  assert.ok(header.includes("frame-ancestors 'none'"));
  assert.equal(meta, header.replace(" frame-ancestors 'none';", ''));
});

test('Nginx and Apache configurations send identical headers', async () => {
  const apache = await readFile(`${ROOT}deploy/fieldline.apache.conf`, 'utf8');
  const found = [...apache.matchAll(/Header always set (\S+) "([^\n]*)"/g)].map(([, name, value]) => [name, value]);
  assert.deepEqual(found, await readDeploymentHeaders());
});

test('the deployment headers pass every rule of the tool itself', async () => {
  const headers = (await readDeploymentHeaders()).map(([name, value]) => `${name}: ${value}`);
  const { report } = createSuite().analyze(response(['Content-Type: text/html; charset=utf-8', ...headers]));
  assert.deepEqual(report.findings.filter(({ status }) => status === 'fail' || status === 'warning').map(({ ruleId }) => ruleId), []);
});
