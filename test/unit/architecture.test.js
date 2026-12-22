import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createLogger } from '../../public/js/core/logger.js';
import { createRegistry } from '../../public/js/core/registry.js';
import { renderJson } from '../../public/js/render/json.js';
import { renderText } from '../../public/js/render/text.js';
import { SAMPLE } from '../../public/js/sample.js';
import { createSuite, html, response } from '../support/analysis.js';

const extra = (overrides = {}) => ({
  id: 'x-example',
  header: 'X-Example',
  fields: ['x-example'],
  applies: () => ({ level: 'full', reason: '' }),
  evaluate: ({ field }) => (field ? {} : { issues: [{ status: 'warning' }] }),
  severity: 'low',
  exposure: 'Example exposure.',
  recommended: 'on',
  remediation: 'Example remediation.',
  references: [{ label: 'Example', url: 'https://example.org/' }],
  ...overrides
});

test('a new rule works by registration alone and leaves other findings unchanged', () => {
  const before = createSuite().analyze(SAMPLE).report.findings;
  const after = createSuite((registry) => registry.register(extra())).analyze(SAMPLE).report.findings;
  assert.equal(after.length, before.length + 1);
  assert.deepEqual(after.filter((item) => item.ruleId !== 'x-example'), before);
  assert.equal(after.find((item) => item.ruleId === 'x-example').exposures[0], 'Example exposure.');
});

test('registry rejects duplicates and incomplete entries', () => {
  const registry = createRegistry();
  registry.register(extra());
  assert.throws(() => registry.register(extra()), TypeError);
  for (const bad of [
    null, {}, extra({ id: 'Bad Id' }), extra({ severity: 'critical' }), extra({ references: [] }), extra({ evaluate: 1 }),
    extra({ fields: ['X-Upper'] }), extra({ exposure: '' }), extra({ references: [{ label: 'x', url: 'javascript:alert(1)' }] })
  ]) {
    assert.throws(() => createRegistry().register(bad), TypeError);
  }
});

test('every registered rule cites an OWASP, MDN or RFC source', () => {
  const hosts = new Set(['cheatsheetseries.owasp.org', 'secure-headers-project.owasp.org', 'developer.mozilla.org', 'www.rfc-editor.org']);
  for (const rule of createSuite().registry.list()) {
    assert.ok(rule.references.every(({ url }) => hosts.has(new URL(url).hostname)), rule.id);
  }
});

test('findings share one frozen schema', () => {
  const { report } = createSuite().analyze(SAMPLE);
  const keys = Object.keys(report.findings[0]).sort();
  for (const item of report.findings) {
    assert.deepEqual(Object.keys(item).sort(), keys);
    assert.ok(Object.isFrozen(item) && Object.isFrozen(item.exposures) && Object.isFrozen(item.references[0]));
  }
  assert.throws(() => { report.counts.fail = 0; }, TypeError);
});

test('findings are sorted by severity, then passes, then not applicable, and counts agree', () => {
  const { findings, counts } = createSuite().analyze(SAMPLE).report;
  const order = ['high', 'medium', 'low', 'info'];
  const key = ({ status, severity }) => (status === 'pass' ? 10 : status === 'not-applicable' ? 20 : order.indexOf(severity));
  const keys = findings.map(key);
  assert.deepEqual(keys, [...keys].sort((a, b) => a - b));
  assert.equal(Object.values(counts).reduce((a, b) => a + b), findings.length);
  for (const [status, count] of Object.entries(counts)) {
    assert.equal(findings.filter((item) => item.status === status).length, count);
  }
});

test('a faulty rule fails closed and only its id is logged', () => {
  const { analyze, logger } = createSuite((registry) => registry.register(extra({
    evaluate: () => { throw new Error('secret detail'); }
  })));
  assert.deepEqual(analyze(html('X-Token: secretvalue')), { ok: false, code: 'fault', line: null });
  const [entry] = logger.entries();
  assert.equal(entry.ruleId, 'x-example');
  assert.equal(JSON.stringify(entry).includes('secret'), false);
});

test('a rule that returns a malformed issue fails closed', () => {
  const { analyze } = createSuite((registry) => registry.register(extra({ evaluate: () => ({ issues: [{ status: 'odd' }] }) })));
  assert.equal(analyze(html()).code, 'fault');
});

test('logger is bounded, stores three fields and drops free text', () => {
  const logger = createLogger({ isKnownRule: (id) => id === 'known', now: () => 5, capacity: 3 });
  logger.record('Set-Cookie: secret');
  logger.record('fault', 'secret value');
  logger.record('fault', 'known');
  logger.record('analyzed');
  logger.record('exported');
  assert.deepEqual(logger.entries(), [
    { category: 'fault', ruleId: 'known', timestamp: 5 },
    { category: 'analyzed', ruleId: null, timestamp: 5 },
    { category: 'exported', ruleId: null, timestamp: 5 }
  ]);
});

test('text and JSON exports carry the same findings', () => {
  const { report } = createSuite().analyze(SAMPLE);
  const text = renderText(report);
  const json = JSON.parse(renderJson(report));
  assert.deepEqual(json.findings, report.findings);
  for (const item of report.findings) {
    assert.ok(text.includes(`] ${item.header}`), item.ruleId);
  }
  assert.equal(text.includes('9f2c4b7e1a') || JSON.stringify(json).includes('9f2c4b7e1a'), false);
});

test('ignored content is announced in the text export', () => {
  const { report } = createSuite().analyze(`${response(['A: b'])}\r\n<html>`);
  assert.equal(report.ignoredLines, 1);
  assert.ok(renderText(report).includes('were not analyzed'));
});
