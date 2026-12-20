// Frontend build (SPEC 4, 12): vendor pinned deps locally, compile
// Tailwind CSS, copy app modules, emit shell.html with SRI hashes.
// No CDN, no external fonts/scripts. Output: ../public/assets/
import {
  cpSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync,
  statSync, writeFileSync, existsSync,
} from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { basename, dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, '..', 'public', 'assets');
const vendor = join(out, 'js', 'vendor');

rmSync(out, { recursive: true, force: true });
mkdirSync(vendor, { recursive: true });
mkdirSync(join(out, 'fonts'), { recursive: true });

// App modules
cpSync(join(here, 'src'), join(out, 'js'), { recursive: true });
rmSync(join(out, 'js', 'styles'), { recursive: true, force: true });
rmSync(join(out, 'js', 'components'), { recursive: true, force: true });
rmSync(join(out, 'js', 'pages'), { recursive: true, force: true });

// Vendor: Alpine CSP build, Chart.js, PDF.js (+ worker).
// PDF.js ships as .mjs but MUST be emitted as .js: shared hosts
// (Hostinger/LiteSpeed) serve .mjs as text/plain, and browsers
// refuse to execute a module with a non-JavaScript MIME type
// (live failure 2026-12-20: document viewer could not load).
cpSync(join(here, 'node_modules/@alpinejs/csp/dist/module.esm.min.js'),
  join(vendor, 'alpine-csp.esm.js'));
cpSync(join(here, 'node_modules/chart.js/dist/chart.umd.min.js'),
  join(vendor, 'chart.umd.min.js'));
cpSync(join(here, 'node_modules/pdfjs-dist/build/pdf.min.mjs'),
  join(vendor, 'pdf.js'));
cpSync(join(here, 'node_modules/pdfjs-dist/build/pdf.worker.min.mjs'),
  join(vendor, 'pdf.worker.js'));

// Inter font (latin, 400/600/700) self-hosted
const fontCss = [];
for (const weight of [400, 600, 700]) {
  const file = `inter-latin-${weight}-normal.woff2`;
  const source = join(here, 'node_modules/@fontsource/inter/files', file);
  if (existsSync(source)) {
    cpSync(source, join(out, 'fonts', file));
    fontCss.push(
      `@font-face{font-family:Inter;font-style:normal;font-weight:${weight};`
      + `font-display:swap;src:url(fonts/${file}) format("woff2")}`);
  }
}

// Tailwind compile (our tokens/components are in app.css)
execFileSync(join(here, 'node_modules/.bin/tailwindcss'), [
  '-i', join(here, 'src/styles/app.css'),
  '-o', join(out, 'app.css'),
  '--minify',
], { stdio: 'inherit' });
writeFileSync(join(out, 'app.css'),
  fontCss.join('\n') + '\n' + readFileSync(join(out, 'app.css'), 'utf8'));

function sri(path) {
  const hash = createHash('sha384')
    .update(readFileSync(path)).digest('base64');
  return `sha384-${hash}`;
}

// Version every asset filename with a hash of its own content
// (after reference rewriting). Shared hosts and CDNs cache
// /assets/* for days (Hostinger: max-age=604800) while the shell is
// no-store, so unversioned names mix releases in the browser: a
// stale cached app.css then fails the new shell's SRI check and the
// browser blocks the stylesheet entirely (plain unstyled page, seen
// live 2026-12-17). Per-file hashes make each changed file a fresh
// URL while unchanged vendor files keep their names, so patch
// updates stay small. Files are processed in dependency order so a
// changed dependency also renames its importers.
function listFiles(dir) {
  const found = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) found.push(...listFiles(path));
    else found.push(path);
  }
  return found;
}
const assetFiles = listFiles(out);
// Font files keep stable, unhashed names: the cache-mixing problem
// was CSS/JS, and stable font names keep the GitHub snapshot push
// (UTF-8 text only) from churning binary filenames every build.
// The hashed CSS that references them still changes per release.
const isFont = (path) => relative(out, path).startsWith('fonts/');
const order = [
  'js/vendor/alpine-csp.esm.js', 'js/vendor/chart.umd.min.js',
  'js/vendor/pdf.js', 'js/vendor/pdf.worker.js',
  'js/crypto/session.js', 'js/config.js', 'js/net/api.js',
  'js/main.js', 'app.css',
];
const byRel = new Map(assetFiles.map((path) => [relative(out, path), path]));
const ordered = [
  ...order.filter((rel) => byRel.has(rel)).map((rel) => byRel.get(rel)),
  ...assetFiles.filter((path) => !order.includes(relative(out, path))),
];
const renamed = new Map(); // old basename -> new basename
for (const path of ordered) {
  if (isFont(path)) continue;
  if (/\.(js|mjs|css)$/.test(path)) {
    let text = readFileSync(path, 'utf8');
    for (const [oldName, newName] of renamed) {
      text = text.split(oldName).join(newName);
    }
    writeFileSync(path, text);
  }
  const hash = createHash('sha256')
    .update(readFileSync(path)).digest('hex').slice(0, 12);
  const name = basename(path);
  const dot = name.lastIndexOf('.');
  const versioned = `${name.slice(0, dot)}.${hash}${name.slice(dot)}`;
  renamed.set(name, versioned);
  renameSync(path, join(dirname(path), versioned));
}
const version = renamed.get('main.js').split('.')[1];
const fontNames = assetFiles.filter(isFont)
  .map((path) => 'fonts/' + basename(path)).sort();
const cssName = renamed.get('app.css');
const mainName = renamed.get('main.js');
const chartName = renamed.get('chart.umd.min.js');
const themeName = renamed.get('theme-init.js');
// Installer + front controller read this to find the versioned CSS
// and the config module the installer pins the server key into.
writeFileSync(join(out, 'asset-manifest.json'), JSON.stringify({
  version,
  css: cssName,
  main: `js/${mainName}`,
  chart: `js/vendor/${chartName}`,
  config: `js/${renamed.get('config.js')}`,
  fonts: fontNames,
}, null, 2) + '\n');

const shell = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Manpower Records System</title>
<script src="assets/js/${themeName}" integrity="${sri(join(out, 'js', themeName))}"></script>
<link rel="stylesheet" href="assets/${cssName}" integrity="${sri(join(out, cssName))}">
</head>
<body>
<div id="app" x-data="mrsShell"></div>
<div id="toasts" class="toast-region" aria-live="polite"></div>
<script src="assets/js/vendor/${chartName}" integrity="${sri(join(vendor, chartName))}"></script>
<script type="module" src="assets/js/${mainName}" integrity="${sri(join(out, 'js', mainName))}"></script>
</body>
</html>
`;
writeFileSync(join(out, 'shell.html'), shell);
console.log(`frontend build complete -> public/assets/ (version ${version})`);
