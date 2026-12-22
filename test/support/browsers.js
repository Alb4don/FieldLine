import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe } from 'node:test';
import puppeteer from 'puppeteer-core';
import { startServer } from '../../tools/serve.js';

const PROGRAMS = [process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)'], process.env.LOCALAPPDATA].filter(Boolean);

const CANDIDATES = {
  chrome: [
    process.env.CHROME_PATH, '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
    ...PROGRAMS.flatMap((base) => [join(base, 'Google/Chrome/Application/chrome.exe'), join(base, 'Microsoft/Edge/Application/msedge.exe')])
  ],
  firefox: [
    process.env.FIREFOX_PATH, '/usr/lib/firefox/firefox', '/usr/lib/firefox-esr/firefox-esr', '/opt/firefox/firefox',
    ...PROGRAMS.map((base) => join(base, 'Mozilla Firefox/firefox.exe'))
  ]
};

const wait = (ms) => new Promise((done) => { setTimeout(done, ms); });

export async function until(read, accept, limit = 8000) {
  const end = Date.now() + limit;
  let value = await read();
  while (!accept(value) && Date.now() < end) {
    await wait(50);
    value = await read();
  }
  return value;
}

async function launch(name, executablePath, downloads) {
  return puppeteer.launch({
    browser: name,
    executablePath,
    headless: true,
    args: name === 'chrome' && process.getuid?.() === 0 ? ['--no-sandbox'] : [],
    extraPrefsFirefox: {
      'browser.download.dir': downloads,
      'browser.download.folderList': 2,
      'browser.download.useDownloadDir': true,
      'browser.download.always_ask_before_handling_new_types': false
    }
  });
}

class Session {
  constructor(name, browser, server, downloads) {
    Object.assign(this, { name, browser, server, downloads });
  }

  async open({ prepare, path = '/' } = {}) {
    await this.page?.close();
    this.page = await this.browser.newPage();
    this.requests = [];
    this.problems = [];
    this.page.on('request', (request) => this.requests.push(request.url()));
    this.page.on('pageerror', (error) => this.problems.push(String(error)));
    this.page.on('console', (message) => {
      if (['error', 'warn', 'warning'].includes(message.type())) {
        this.problems.push(message.text());
      }
    });
    if (this.name === 'chrome') {
      const client = await this.page.createCDPSession();
      await client.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: this.downloads });
    }
    if (prepare) {
      await this.page.evaluateOnNewDocument(prepare);
    }
    await this.page.setViewport({ width: 1000, height: 800 });
    await this.page.goto(this.server.origin + path, { waitUntil: 'load' });
    await this.page.waitForSelector('#response-input:not([disabled])');
  }

  async copy(text) {
    const source = await this.browser.newPage();
    await source.goto('about:blank');
    await source.evaluate((raw) => {
      const area = document.createElement('textarea');
      area.value = 'x';
      document.body.append(area);
      area.focus();
      area.select();
      document.addEventListener('copy', (event) => {
        event.clipboardData.setData('text/plain', raw);
        event.preventDefault();
      });
    }, text);
    await source.bringToFront();
    await this.shortcut(source, 'c');
    await source.close();
    await this.page.bringToFront();
  }

  async shortcut(page, key) {
    await page.keyboard.down('Control');
    await page.keyboard.press(key);
    await page.keyboard.up('Control');
  }

  async paste(text) {
    await this.copy(text);
    await this.page.focus('#response-input');
    await this.shortcut(this.page, 'v');
    await wait(100);
  }

  async type(text) {
    await this.page.focus('#response-input');
    await this.page.keyboard.type(text);
  }

  async setInput(text) {
    await this.page.evaluate((value) => {
      const input = document.getElementById('response-input');
      input.value = value;
      input.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertFromPaste' }));
    }, text);
  }

  async state() {
    return this.page.evaluate(() => {
      const text = (id) => document.getElementById(id).textContent;
      return {
        state: document.getElementById('input-status').dataset.state,
        message: text('input-status'),
        value: document.getElementById('response-input').value,
        counts: ['fail', 'warning', 'pass', 'not-applicable'].map((key) => Number(text(`count-${key}`))),
        rules: [...document.querySelectorAll('.finding')].map((node) => [node.dataset.rule, node.dataset.status]),
        text: text('results'),
        exportable: !document.getElementById('save-text').disabled && !document.getElementById('save-json').disabled
      };
    });
  }

  async download(button, filename) {
    await this.page.click(button);
    const path = join(this.downloads, filename);
    await until(async () => (await readdir(this.downloads)).includes(filename), Boolean);
    return until(() => readFile(path, 'utf8'), (text) => text.length > 0);
  }
}

export function inEachBrowser(title, define) {
  for (const [name, paths] of Object.entries(CANDIDATES)) {
    const executable = paths.find((path) => path && existsSync(path));
    describe(`${title} [${name}]`, { skip: executable ? false : `${name} not found` }, () => {
      const holder = {};
      before(async () => {
        holder.downloads = await mkdtemp(join(tmpdir(), 'fieldline-'));
        holder.server = await startServer();
        holder.browser = await launch(name, executable, holder.downloads);
        holder.session = new Session(name, holder.browser, holder.server, holder.downloads);
      });
      after(async () => {
        await holder.browser?.close();
        await holder.server?.close();
        await rm(holder.downloads, { recursive: true, force: true, maxRetries: 5 });
      });
      define(() => holder.session, name);
    });
  }
}
