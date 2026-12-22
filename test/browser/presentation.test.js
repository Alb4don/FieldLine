import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inEachBrowser } from '../support/browsers.js';

const positions = (user) => user.page.evaluate(() =>
  ['response-input', 'load-sample', 'input-status', 'input-format', 'results-heading', 'count-fail', 'results']
    .map((id) => {
      const box = document.getElementById(id).getBoundingClientRect();
      return [id, Math.round(box.left), Math.round(box.top + window.scrollY), Math.round(box.width)];
    }));

function contrastFailures() {
  const parse = (color) => color.match(/[\d.]+/g).map(Number);
  const luminance = ([r, g, b]) => [r, g, b]
    .map((value) => value / 255)
    .map((value) => (value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4))
    .reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index], 0);
  const background = (node) => {
    for (let at = node; at; at = at.parentElement) {
      const color = parse(getComputedStyle(at).backgroundColor);
      if (color.length === 3 || color[3] > 0) {
        return color;
      }
    }
    return [255, 255, 255];
  };
  return [...document.body.querySelectorAll('*')]
    .filter((node) => [...node.childNodes].some((child) => child.nodeType === 3 && child.data.trim() !== ''))
    .filter((node) => node.tagName !== 'NOSCRIPT')
    .map((node) => {
      const pair = [luminance(parse(getComputedStyle(node).color)), luminance(background(node))].sort((a, b) => b - a);
      return { node: `${node.tagName}.${node.className}`, ratio: (pair[0] + 0.05) / (pair[1] + 0.05) };
    })
    .filter(({ ratio }) => ratio < 4.5);
}

inEachBrowser('Presentation', (session) => {
  for (const width of [1000, 320]) test(`controls and counters do not move between states at ${width} pixels`, async () => {
    const user = session();
    await user.open();
    await user.page.setViewport({ width, height: 800 });
    const idle = await positions(user);
    await user.page.click('#load-sample');
    assert.deepEqual(await positions(user), idle);
    await user.setInput('bad');
    assert.equal((await user.state()).state, 'discarded');
    assert.deepEqual(await positions(user), idle);
    await user.type('H');
    assert.equal((await user.state()).state, 'pending');
    assert.deepEqual(await positions(user), idle);
  });

  test('all text meets WCAG AA contrast in the idle, ready and discarded states', async () => {
    const user = session();
    await user.open();
    assert.deepEqual(await user.page.evaluate(contrastFailures), []);
    await user.page.click('#load-sample');
    assert.deepEqual(await user.page.evaluate(contrastFailures), []);
    await user.setInput('bad');
    assert.deepEqual(await user.page.evaluate(contrastFailures), []);
  });

  test('the page fits a 320 pixel wide viewport without horizontal scrolling', async () => {
    const user = session();
    await user.open();
    await user.page.setViewport({ width: 320, height: 640 });
    await user.page.click('#load-sample');
    const { scroll, client } = await user.page.evaluate(() => ({
      scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth
    }));
    assert.ok(scroll <= client, `${scroll} > ${client}`);
  });
});
