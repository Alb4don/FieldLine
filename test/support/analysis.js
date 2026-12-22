import { createAnalyzer } from '../../public/js/core/analyzer.js';
import { createLogger } from '../../public/js/core/logger.js';
import { createRegistry } from '../../public/js/core/registry.js';
import { registerRules } from '../../public/js/rules/index.js';

export function createSuite(extend = () => {}) {
  const registry = registerRules(createRegistry());
  extend(registry);
  const logger = createLogger({ isKnownRule: registry.has });
  return { registry, logger, analyze: createAnalyzer({ registry, logger }) };
}

const { analyze } = createSuite();

export { analyze };

export const response = (lines, status = 'HTTP/1.1 200 OK') => [status, ...lines, ''].join('\r\n');

export const html = (...lines) => response(['Content-Type: text/html; charset=utf-8', ...lines]);

export function finding(input, ruleId) {
  const outcome = analyze(input);
  if (!outcome.ok) {
    throw new Error(`rejected: ${outcome.code}`);
  }
  return outcome.report.findings.find((item) => item.ruleId === ruleId);
}

export const verdict = (input, ruleId) => {
  const { status, severity } = finding(input, ruleId);
  return severity === 'none' ? status : `${status}/${severity}`;
};
