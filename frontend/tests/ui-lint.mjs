// Frontend security lint (SPEC 12.2): banned DOM sinks and storage.
// One narrow exception: the light/dark theme preference may be kept
// under the single key 'mrs-theme'. Every other storage use — any
// other key, any other storage API — still fails the lint.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const banned = [
  'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write',
  'eval(', 'new Function', 'sessionStorage',
  'indexedDB', 'unsafe-eval',
];
// The only permitted storage access, exactly as written.
const allowedThemeAccess =
  /localStorage\.(getItem|setItem|removeItem)\(\s*'mrs-theme'\s*[,)]/g;
let failures = 0;
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path);
    else if (path.endsWith('.js') || path.endsWith('.html')) {
      const code = readFileSync(path, 'utf8');
      for (const token of banned) {
        if (code.includes(token)) {
          // Comments explaining the ban are allowed.
          const lines = code.split('\n').filter(
            (line) => line.includes(token)
              && !line.trim().startsWith('//')
              && !line.trim().startsWith('*'));
          if (lines.length) {
            failures++;
            console.error(`FAIL: ${token} in ${path}`);
          }
        }
      }
      // Storage: strip the allowed theme access and comments, then
      // any remaining localStorage reference is a failure.
      const withoutAllowed = code
        .replace(allowedThemeAccess, 'THEME_ACCESS')
        .split('\n')
        .filter((line) => !line.trim().startsWith('//')
          && !line.trim().startsWith('*'))
        .join('\n');
      if (withoutAllowed.includes('localStorage')) {
        failures++;
        console.error(
          `FAIL: localStorage (only 'mrs-theme' is allowed) in ${path}`);
      }
      if (path.endsWith('.html')
        && (/<script(?![^>]*src=)/.test(code) || / style=/.test(code)
          || / on\w+=/.test(code))) {
        failures++;
        console.error(`FAIL: inline script/style/handler in ${path}`);
      }
    }
  }
}
walk(new URL('../src', import.meta.url).pathname);
console.log(`ui lint: ${failures === 0 ? 'all pass' : failures + ' failures'}`);
process.exit(failures === 0 ? 0 : 1);
