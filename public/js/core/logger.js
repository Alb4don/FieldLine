export const LOG_CAPACITY = 100;

export const CATEGORIES = Object.freeze(['analyzed', 'rejected', 'fault', 'cleared', 'exported']);

export function createLogger({ isKnownRule = () => false, now = () => Date.now(), capacity = LOG_CAPACITY } = {}) {
  const buffer = [];
  return Object.freeze({
    record(category, ruleId = null) {
      if (!CATEGORIES.includes(category)) {
        return;
      }
      buffer.push(Object.freeze({
        category,
        ruleId: ruleId !== null && isKnownRule(ruleId) ? ruleId : null,
        timestamp: now()
      }));
      if (buffer.length > capacity) {
        buffer.shift();
      }
    },
    entries() {
      return Object.freeze([...buffer]);
    }
  });
}
