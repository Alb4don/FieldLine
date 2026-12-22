import { splitPair } from '../core/chars.js';

export function parseSetCookie(value) {
  const [first, ...rest] = value.split(';');
  const pair = splitPair(first);
  const attributes = new Map();
  for (const part of rest) {
    const attribute = splitPair(part);
    if (attribute.name !== '') {
      attributes.set(attribute.name.toLowerCase(), attribute.value ?? '');
    }
  }
  return {
    wellFormed: pair.value !== null && pair.name !== '',
    name: pair.value === null ? '' : pair.name,
    valueLength: pair.value === null ? pair.name.length : pair.value.length,
    attributes
  };
}
