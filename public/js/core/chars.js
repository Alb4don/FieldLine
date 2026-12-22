const TOKEN_SYMBOLS = "!#$%&'*+-.^_`|~";

export const isDigit = (ch) => ch >= '0' && ch <= '9' && ch.length === 1;

export const isLower = (ch) => ch >= 'a' && ch <= 'z' && ch.length === 1;

export const isAlpha = (ch) => isLower(ch) || (ch >= 'A' && ch <= 'Z' && ch.length === 1);

export const isTokenChar = (ch) =>
  ch.length === 1 && (isAlpha(ch) || isDigit(ch) || TOKEN_SYMBOLS.includes(ch));

export function every(text, predicate) {
  if (text.length === 0) {
    return false;
  }
  for (let i = 0; i < text.length; i += 1) {
    if (!predicate(text[i])) {
      return false;
    }
  }
  return true;
}

export const isToken = (text) => every(text, isTokenChar);

export const isDigits = (text) => every(text, isDigit);

const isBlank = (ch) => ch === ' ' || ch === '\t';

export function trimBlank(text) {
  let start = 0;
  let end = text.length;
  while (start < end && isBlank(text[start])) {
    start += 1;
  }
  while (end > start && isBlank(text[end - 1])) {
    end -= 1;
  }
  return text.slice(start, end);
}

export function splitBlank(text) {
  const parts = [];
  let current = '';
  for (const ch of text) {
    if (isBlank(ch)) {
      if (current !== '') {
        parts.push(current);
      }
      current = '';
    } else {
      current += ch;
    }
  }
  if (current !== '') {
    parts.push(current);
  }
  return parts;
}

export function splitQuoted(text, separator) {
  const parts = [];
  let start = 0;
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quoted && ch === '\\') {
      i += 1;
    } else if (ch === '"') {
      quoted = !quoted;
    } else if (!quoted && ch === separator) {
      parts.push(trimBlank(text.slice(start, i)));
      start = i + 1;
    }
  }
  parts.push(trimBlank(text.slice(start)));
  return parts;
}

export function splitPair(text) {
  const at = text.indexOf('=');
  if (at === -1) {
    return { name: trimBlank(text), value: null };
  }
  return { name: trimBlank(text.slice(0, at)), value: trimBlank(text.slice(at + 1)) };
}

export function unquote(text) {
  if (text.length < 2 || text[0] !== '"' || text[text.length - 1] !== '"') {
    return text;
  }
  let out = '';
  for (let i = 1; i < text.length - 1; i += 1) {
    if (text[i] === '\\' && i + 1 < text.length - 1) {
      i += 1;
    }
    out += text[i];
  }
  return out;
}
