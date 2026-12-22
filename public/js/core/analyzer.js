import { deriveContext } from './context.js';
import { evaluate, RuleFault } from './engine.js';
import { deepFreeze } from './freeze.js';
import { parseResponse } from './parser.js';
import { validateRaw } from './validator.js';

const failure = (code, line = null) => deepFreeze({ ok: false, code, line });

export function createAnalyzer({ registry, logger }) {
  return function analyze(input) {
    try {
      const validation = validateRaw(input);
      if (!validation.ok) {
        return failure(validation.code);
      }
      const parsed = parseResponse(input);
      if (!parsed.ok) {
        return failure(parsed.code, parsed.line);
      }
      const { response } = parsed;
      const context = deriveContext(response);
      const { counts, findings } = evaluate(registry.list(), response, context);
      logger.record('analyzed');
      return deepFreeze({
        ok: true,
        report: { context, counts, findings, ignoredLines: response.ignoredLines }
      });
    } catch (error) {
      logger.record('fault', error instanceof RuleFault ? error.ruleId : null);
      return failure('fault');
    }
  };
}
