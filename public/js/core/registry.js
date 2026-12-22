import { every, isDigit, isLower } from './chars.js';
import { deepFreeze } from './freeze.js';

export const SEVERITIES = deepFreeze(['info', 'low', 'medium', 'high']);

const isIdChar = (ch) => isLower(ch) || isDigit(ch) || ch === '-';

const isText = (value) => typeof value === 'string' && value !== '';

const isReference = (item) =>
  item !== null && typeof item === 'object' && isText(item.label) && isText(item.url) &&
  item.url.startsWith('https://');

function isValidRule(rule) {
  return rule !== null && typeof rule === 'object' &&
    isText(rule.id) && every(rule.id, isIdChar) &&
    isText(rule.header) &&
    Array.isArray(rule.fields) && rule.fields.every((key) => isText(key) && key === key.toLowerCase()) &&
    typeof rule.applies === 'function' &&
    typeof rule.evaluate === 'function' &&
    SEVERITIES.includes(rule.severity) &&
    isText(rule.exposure) && isText(rule.recommended) && isText(rule.remediation) &&
    (rule.difference === undefined || isText(rule.difference)) &&
    Array.isArray(rule.references) && rule.references.length > 0 && rule.references.every(isReference);
}

export function createRegistry() {
  const rules = new Map();
  return Object.freeze({
    register(rule) {
      if (!isValidRule(rule) || rules.has(rule.id)) {
        throw new TypeError('invalid rule');
      }
      rules.set(rule.id, deepFreeze({ ...rule }));
    },
    list() {
      return Object.freeze([...rules.values()]);
    },
    has(id) {
      return rules.has(id);
    }
  });
}
