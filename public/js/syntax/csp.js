import { splitBlank } from '../core/chars.js';

function parsePolicy(text) {
  const directives = [];
  const duplicates = [];
  const seen = new Set();
  for (const part of text.split(';')) {
    const [name, ...values] = splitBlank(part);
    if (name !== undefined) {
      const key = name.toLowerCase();
      if (seen.has(key)) {
        duplicates.push(key);
      } else {
        seen.add(key);
        directives.push({ name: key, values });
      }
    }
  }
  return { directives, duplicates };
}

export function parsePolicies(value) {
  return value.split(',').map(parsePolicy).filter((policy) => policy.directives.length > 0);
}

export function sourceList(policy, ...names) {
  for (const name of names) {
    const directive = policy.directives.find((item) => item.name === name);
    if (directive) {
      return directive.values.map((source) => source.toLowerCase());
    }
  }
  return null;
}

export const isDenied = (sources) =>
  sources !== null && (sources.length === 0 || (sources.length === 1 && sources[0] === "'none'"));

const BROAD_SCHEMES = ['http:', 'https:', 'ws:', 'wss:'];

function hostOf(source) {
  const scheme = source.indexOf('://');
  return scheme === -1 ? source : source.slice(scheme + 3);
}

export function isBroad(source) {
  const host = hostOf(source);
  return BROAD_SCHEMES.includes(source) || host === '*' || host.startsWith('*:') || host.startsWith('*/');
}

export const isSubdomainWildcard = (source) => hostOf(source).startsWith('*.');

export const hasNonceOrHash = (sources) => sources.some((source) =>
  ["'nonce-", "'sha256-", "'sha384-", "'sha512-"].some((prefix) => source.startsWith(prefix)));
