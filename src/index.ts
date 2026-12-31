export {
  createScrubber,
  redactString,
  scrubSentryEvent,
  scrubSentrySpan,
  defaultKeys,
  type KeyPatterns,
  type ScrubbableEvent,
  type ScrubbableSpan,
  type ScrubOptions,
  type Scrubber,
} from './scrubber.js';

export {
  buildSweepRegex,
  defaultRules,
  keyValueRule,
  type SweepRule,
} from './rules.js';
