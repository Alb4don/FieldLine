import { contentRules } from './content.js';
import { cookieRules } from './cookies.js';
import { corsRules } from './cors.js';
import { cspRules } from './csp.js';
import { deprecatedRules } from './deprecated.js';
import { disclosureRules } from './disclosure.js';
import { framingRules } from './framing.js';
import { isolationRules } from './isolation.js';
import { privacyRules } from './privacy.js';
import { repetitionRules } from './repetition.js';
import { transportRules } from './transport.js';

export const RULE_SETS = Object.freeze([
  transportRules,
  cspRules,
  framingRules,
  contentRules,
  privacyRules,
  isolationRules,
  corsRules,
  cookieRules,
  deprecatedRules,
  disclosureRules,
  repetitionRules
]);

export function registerRules(registry) {
  for (const set of RULE_SETS) {
    for (const rule of set) {
      registry.register(rule);
    }
  }
  return registry;
}
