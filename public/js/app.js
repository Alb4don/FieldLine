import { createAnalyzer } from './core/analyzer.js';
import { createLogger } from './core/logger.js';
import { createRegistry } from './core/registry.js';
import { validateRaw } from './core/validator.js';
import { saveBlob } from './download.js';
import { renderReport } from './render/dom.js';
import { renderJson } from './render/json.js';
import { renderText } from './render/text.js';
import { registerRules } from './rules/index.js';
import { SAMPLE } from './sample.js';

const MESSAGES = Object.freeze({
  idle: 'Waiting for input.',
  pending: 'The line being edited is not a complete header yet. If it is left that way, the input is discarded.',
  discarded: 'The input was not accepted and has been discarded. See the accepted format below the input box.',
  ready: 'Analysis complete. Results are listed below.'
});

const SYNTAX_CODES = new Set(['status-line', 'folding', 'field-line']);

const EXPORTS = Object.freeze({
  'save-text': { render: renderText, type: 'text/plain;charset=utf-8', filename: 'fieldline-report.txt' },
  'save-json': { render: renderJson, type: 'application/json', filename: 'fieldline-report.json' }
});

const COUNTERS = Object.freeze(['fail', 'warning', 'pass', 'not-applicable']);

export function startApp(document, { rules = registerRules } = {}) {
  const byId = (id) => document.getElementById(id);
  const input = byId('response-input');
  const status = byId('input-status');
  const results = byId('results');
  const registry = createRegistry();
  const logger = createLogger({ isKnownRule: registry.has });
  const analyze = createAnalyzer({ registry, logger });
  let report = null;

  function show(state, nextReport = null) {
    report = nextReport;
    status.dataset.state = state;
    if (status.textContent !== MESSAGES[state]) {
      status.textContent = MESSAGES[state];
    }
    for (const key of COUNTERS) {
      byId(`count-${key}`).textContent = String(report ? report.counts[key] : 0);
    }
    for (const id of Object.keys(EXPORTS)) {
      byId(id).disabled = report === null;
    }
    results.replaceChildren(...(report ? [renderReport(document, report)] : []));
  }

  function discard(category) {
    input.value = '';
    report = null;
    logger.record(category);
    show('discarded');
  }

  function isBeingEdited(line, inputType) {
    if (input.selectionStart === null) {
      return false;
    }
    const caretLine = input.value.slice(0, input.selectionStart).split('\n').length - 1;
    return line === caretLine || (inputType === 'insertLineBreak' && line === caretLine - 1);
  }

  const isTyping = (inputType) =>
    typeof inputType === 'string' && !['insertFromPaste', 'insertFromDrop', 'insertReplacementText'].includes(inputType);

  function update(inputType) {
    const outcome = analyze(input.value);
    if (outcome.ok) {
      show('ready', outcome.report);
    } else if (outcome.code === 'empty') {
      show('idle');
    } else if (outcome.code === 'fault') {
      input.value = '';
      show('discarded');
    } else if (SYNTAX_CODES.has(outcome.code) && isTyping(inputType) && isBeingEdited(outcome.line, inputType)) {
      show('pending');
    } else {
      discard('rejected');
    }
  }

  function guarded(action) {
    return (event) => {
      try {
        action(event);
      } catch {
        discard('fault');
      }
    };
  }

  const screenTransfer = (transfer) => (event) => {
    const text = transfer(event)?.getData('text/plain') ?? '';
    if (text !== '' && !validateRaw(text).ok) {
      event.preventDefault();
      discard('rejected');
    }
  };

  function exportReport(id) {
    if (report === null) {
      return;
    }
    const { render, type, filename } = EXPORTS[id];
    saveBlob(document, render(report), type, filename);
    logger.record('exported');
  }

  function clear() {
    input.value = '';
    logger.record('cleared');
    show('idle');
  }

  rules(registry);
  input.addEventListener('paste', guarded(screenTransfer((event) => event.clipboardData)));
  input.addEventListener('drop', guarded(screenTransfer((event) => event.dataTransfer)));
  input.addEventListener('input', guarded((event) => update(event.inputType)));
  byId('load-sample').addEventListener('click', guarded(() => {
    input.value = SAMPLE;
    update();
  }));
  byId('clear-input').addEventListener('click', guarded(() => {
    clear();
    input.focus();
  }));
  for (const id of Object.keys(EXPORTS)) {
    byId(id).addEventListener('click', guarded(() => exportReport(id)));
  }
  const view = document.defaultView;
  for (const type of ['error', 'unhandledrejection']) {
    view.addEventListener(type, (event) => {
      event.preventDefault();
      discard('fault');
    });
  }
  view.addEventListener('pagehide', guarded(clear));
  input.value = '';
  show('idle');
  input.disabled = false;
  byId('load-sample').disabled = false;
  byId('clear-input').disabled = false;
  return Object.freeze({ logEntries: logger.entries });
}
