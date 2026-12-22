import { isAlpha, isDigit, isLower, isTokenChar } from '../core/chars.js';

const isKeyStart = (ch) => isLower(ch) || ch === '*';

const isKeyChar = (ch) => isLower(ch) || isDigit(ch) || '_-.*'.includes(ch);

const isSfTokenChar = (ch) => isTokenChar(ch) || ch === ':' || ch === '/';

class SyntaxFault extends Error {}

class Cursor {
  constructor(text) {
    this.text = text;
    this.at = 0;
  }

  get done() {
    return this.at >= this.text.length;
  }

  peek() {
    return this.done ? '' : this.text[this.at];
  }

  next() {
    const ch = this.peek();
    this.at += 1;
    return ch;
  }

  expect(ch) {
    if (this.next() !== ch) {
      throw new SyntaxFault();
    }
  }

  skip(set) {
    while (!this.done && set.includes(this.peek())) {
      this.at += 1;
    }
  }

  take(predicate) {
    const start = this.at;
    while (!this.done && predicate(this.peek())) {
      this.at += 1;
    }
    return this.text.slice(start, this.at);
  }
}

function readKey(cursor) {
  if (cursor.done || !isKeyStart(cursor.peek())) {
    throw new SyntaxFault();
  }
  return cursor.take(isKeyChar);
}

function readString(cursor) {
  cursor.expect('"');
  let out = '';
  while (!cursor.done) {
    const ch = cursor.next();
    if (ch === '"') {
      return { type: 'string', value: out };
    }
    if (ch === '\\') {
      const escaped = cursor.next();
      if (escaped !== '"' && escaped !== '\\') {
        throw new SyntaxFault();
      }
      out += escaped;
    } else {
      out += ch;
    }
  }
  throw new SyntaxFault();
}

function readBare(cursor) {
  const ch = cursor.peek();
  if (ch === '"') {
    return readString(cursor);
  }
  if (ch === '?') {
    cursor.next();
    const flag = cursor.next();
    if (flag !== '0' && flag !== '1') {
      throw new SyntaxFault();
    }
    return { type: 'boolean', value: flag === '1' };
  }
  if (ch === '-' || isDigit(ch)) {
    const sign = ch === '-' ? cursor.next() : '';
    const whole = cursor.take(isDigit);
    let fraction = '';
    if (cursor.peek() === '.') {
      cursor.next();
      fraction = cursor.take(isDigit);
      if (fraction === '') {
        throw new SyntaxFault();
      }
    }
    if (whole === '') {
      throw new SyntaxFault();
    }
    return { type: 'number', value: Number(`${sign}${whole}.${fraction || '0'}`) };
  }
  if (isAlpha(ch) || ch === '*') {
    return { type: 'token', value: cursor.take(isSfTokenChar) };
  }
  throw new SyntaxFault();
}

function readParameters(cursor) {
  while (cursor.peek() === ';') {
    cursor.next();
    cursor.skip(' ');
    readKey(cursor);
    if (cursor.peek() === '=') {
      cursor.next();
      readBare(cursor);
    }
  }
}

function readItem(cursor) {
  const item = readBare(cursor);
  readParameters(cursor);
  return item;
}

function readMember(cursor) {
  if (cursor.peek() !== '(') {
    return readItem(cursor);
  }
  cursor.next();
  const items = [];
  while (!cursor.done) {
    cursor.skip(' ');
    if (cursor.peek() === ')') {
      cursor.next();
      readParameters(cursor);
      return { type: 'list', value: items };
    }
    items.push(readItem(cursor));
    if (cursor.peek() !== ' ' && cursor.peek() !== ')') {
      throw new SyntaxFault();
    }
  }
  throw new SyntaxFault();
}

function guard(read) {
  try {
    return read();
  } catch (error) {
    if (error instanceof SyntaxFault) {
      return null;
    }
    throw error;
  }
}

export function parseTokenItem(text) {
  return guard(() => {
    const cursor = new Cursor(text);
    const item = readItem(cursor);
    cursor.skip(' ');
    return cursor.done && item.type === 'token' ? item.value : null;
  });
}

export function parseDictionary(text) {
  return guard(() => {
    const cursor = new Cursor(text);
    const members = new Map();
    cursor.skip(' ');
    while (!cursor.done) {
      const key = readKey(cursor);
      if (cursor.peek() === '=') {
        cursor.next();
        members.set(key, readMember(cursor));
      } else {
        readParameters(cursor);
        members.set(key, { type: 'boolean', value: true });
      }
      cursor.skip(' \t');
      if (cursor.done) {
        return members;
      }
      cursor.expect(',');
      cursor.skip(' \t');
      if (cursor.done) {
        throw new SyntaxFault();
      }
    }
    return members;
  });
}
