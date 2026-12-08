/**
 * Single source of truth for the CLI name and version.
 *
 * Kept as a constant (rather than reading package.json at runtime) so the same
 * value works from `dist/` and from compiled tests. `test/report.test.ts`
 * asserts that this matches package.json.
 */
export const TOOL_NAME = "what-can-it-do";
export const VERSION = "0.1.0";
