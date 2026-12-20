// MRS SPA (SPEC 12). User data is rendered only with textContent.
// No innerHTML, no eval. The only persisted browser value is the
// light/dark theme preference; nothing sensitive is stored.
import Alpine from './vendor/alpine-csp.esm.35d45e9a249d.js';
import * as api from './net/api.e22bbc699864.js';

const app = document.getElementById('app');
let route = 'dashboard';
let routeParam = null;
let pendingDetailFocus = null; // 'documents' after Documents / new labour
let idleTimer = null;
let blobUrls = [];
// Shared company filter: '' means all companies. One variable backs
// the filter select on dashboard, labour, finance and search, so a
// choice made in one place is still selected in the others.
let companyFilter = '';
let companiesCache = null;

// ---------------- Theme ----------------
function currentTheme() {
  return document.documentElement.dataset.theme === 'dark'
    ? 'dark' : 'light';
}
function applyTheme(theme, persist = false) {
  document.documentElement.dataset.theme = theme;
  if (persist) {
    try { localStorage.setItem('mrs-theme', theme); } catch { /* private mode */ }
  }
}
function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem('mrs-theme'); } catch { /* private mode */ }
  if (saved === 'dark' || saved === 'light') {
    applyTheme(saved);
  } else {
    applyTheme(window.matchMedia
      && window.matchMedia('(prefers-color-scheme: dark)').matches
      ? 'dark' : 'light');
  }
}
function toggleTheme() {
  applyTheme(currentTheme() === 'dark' ? 'light' : 'dark', true);
  refreshCharts();
}
initTheme();

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}
function toast(message) {
  const region = document.getElementById('toasts');
  if (!region) return;
  // De-dupe: the same message twice in a row (double action,
  // retry) shows once; cap the stack so toasts never cover the UI.
  for (const existing of region.children) {
    if (existing.textContent === message) return;
  }
  while (region.children.length >= 3) {
    region.removeChild(region.firstChild);
  }
  const item = el('div', 'toast', message);
  item.setAttribute('role', 'status');
  region.appendChild(item);
  setTimeout(() => item.remove(), 5000);
}

// ---------------- Button loading / anti-multi-click ----------------
// Every clickable control is wired through guardClick: the first
// click disables the button, shows a spinner on the button itself
// (after a short delay, so instant actions do not flicker), blocks
// repeat clicks and Enter-key resubmits, and restores the button
// when the handler settles. Width is pinned while busy so the
// layout does not jump.
function setButtonProgress(btn, fraction) {
  if (!btn || !btn._busy) return;
  const label = btn.querySelector('.btn-progress-label');
  if (label) {
    label.textContent = ' ' + Math.round(fraction * 100) + '%';
  }
}
function guardClick(btn, handler) {
  if (!btn || !handler) return btn;
  btn.addEventListener('click', async (event) => {
    if (btn._busy || btn.disabled) return;
    btn._busy = true;
    const wasDisabled = btn.disabled;
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    btn.classList.add('is-loading');
    if (btn.offsetWidth) btn.style.minWidth = btn.offsetWidth + 'px';
    // Disable sibling primary/danger actions in the same modal or
    // form so e.g. Save + Delete cannot race each other. Close /
    // Cancel stay usable unless the handler disables them itself.
    const scope = btn.closest('.modal, form');
    const siblings = scope
      ? [...scope.querySelectorAll(
        'button.btn-primary, button.btn-danger')]
        .filter((node) => node !== btn && !node.disabled)
      : [];
    for (const node of siblings) node.disabled = true;
    const spinner = el('span', 'btn-spinner');
    spinner.setAttribute('aria-hidden', 'true');
    const progressLabel = el('span', 'btn-progress-label');
    const showTimer = setTimeout(() => {
      if (!btn._busy) return;
      btn.prepend(spinner);
      btn.appendChild(progressLabel);
    }, 120);
    try {
      await handler(event);
    } catch (error) {
      // Handlers normally toast their own errors; never let an
      // unhandled rejection leave the button stuck or silent.
      toast(errorText(error));
    } finally {
      clearTimeout(showTimer);
      spinner.remove();
      progressLabel.remove();
      btn._busy = false;
      btn.disabled = wasDisabled;
      btn.removeAttribute('aria-busy');
      btn.classList.remove('is-loading');
      btn.style.minWidth = '';
      for (const node of siblings) {
        if (node.isConnected) node.disabled = false;
      }
    }
  });
  return btn;
}
function errorText(error) {
  const map = {
    E_AUTH: 'Session expired or re-authentication needed.',
    E_FORBIDDEN: 'You do not have permission for this.',
    E_VALIDATION: 'Please check the form and try again.',
    E_UPLOAD_TOO_LARGE: 'File is too large. Documents can be up '
      + 'to 25 MB, pictures and payment proofs up to 10 MB.',
    E_UPLOAD_TYPE: 'That file type is not allowed here. Use a '
      + 'PDF, JPG, PNG or WebP file (pictures: image only).',
    E_UPLOAD_FILENAME: 'That file name cannot be used. Rename '
      + 'the file simply, for example passport.pdf, and try again.',
    E_UPLOAD_TITLE: 'Give the document a name first.',
    E_UPLOAD_PDF_ACTIVE: 'This PDF contains active content '
      + '(scripts, embedded files or actions), so it was '
      + 'rejected. Print or export it again as a plain PDF, '
      + 'or upload a scan/photo instead.',
    E_UPLOAD_PDF_ENCRYPTED: 'This PDF is password-protected. '
      + 'Remove the password, or upload an unprotected copy.',
    E_UPLOAD_PDF_INVALID: 'This PDF looks damaged or '
      + 'incomplete. Export or scan it again and re-upload.',
    E_UPLOAD_IMAGE: 'That image could not be read, or it is '
      + 'too large. Try a JPG or PNG under 10 MB.',
    E_UPLOAD_MALWARE: 'The file was rejected by the safety '
      + 'scan. Upload a clean copy.',
    E_UPLOAD_SCANNER: 'The safety scan is unavailable right '
      + 'now. Try again in a few minutes.',
    E_UPLOAD_CAP: 'Upload limit for this hour reached. '
      + 'Wait a while and try again.',
    E_UPLOAD_BUSY: 'Another upload is already in progress. '
      + 'Wait for it to finish, then try again.',
    E_UPLOAD_LIMIT: 'This person already has 20 documents of '
      + 'this type. Delete an old one first.',
    E_UPLOAD_INCOMPLETE: 'The upload did not finish. Check '
      + 'your connection and try again.',
    E_UPLOAD_INVALID: 'The file was rejected. Try a plain PDF, '
      + 'JPG, PNG or WebP copy.',
    E_NOT_FOUND: 'Not found.',
    E_FILE_MISSING: 'Missing file. The record is saved, but the '
      + 'stored document file is missing. Use Re-upload.',
    E_ADMIN_PASSWORD: 'Admin password is incorrect.',
    E_EXPORT_PASSWORD: 'Export password is incorrect.',
    E_EXPORT_NOT_SET: 'Set an export password first, below.',
    E_IMPORT: 'Import failed. The file was not a valid MRS '
      + 'export, or it conflicts with existing data. Nothing '
      + 'was changed.',
    E_CONFLICT: 'This cannot be done yet. The company may still '
      + 'have labour or documents attached.',
    E_DUPLICATE: 'A record like this already exists.',
    E_RATE: 'Too many requests. Wait a moment.',
    E_SERVER: 'Something went wrong. Try again.',
  };
  return map[error.message] || error.message || 'Something went wrong.';
}
function field(labelText, input) {
  const label = el('label', 'field', labelText);
  label.appendChild(input);
  return label;
}
function textInput(value = '', type = 'text') {
  const input = el('input', 'input');
  input.type = type;
  input.value = value ?? '';
  return input;
}
function selectInput(options, value) {
  const select = el('select', 'input');
  for (const [val, label] of options) {
    const option = el('option', null, label);
    option.value = val;
    if (val === value) option.selected = true;
    select.appendChild(option);
  }
  return select;
}
function button(label, className, onClick) {
  const btn = el('button', className || 'btn', label);
  btn.type = 'button';
  return guardClick(btn, onClick);
}
function initials(name) {
  return String(name || '?').trim().split(/\s+/).slice(0, 2)
    .map((w) => w.charAt(0).toUpperCase()).join('') || '?';
}
function avatar(name) {
  let hash = 0;
  for (const ch of String(name || '')) hash = (hash * 31 + ch.charCodeAt(0)) % 997;
  return el('span', 'avatar avatar-' + (hash % 5), initials(name));
}
const ICON_PATHS = {
  grid: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  users: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM22 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8',
  wallet: 'M21 12V7H5a2 2 0 0 1 0-4h14v4M3 5v14a2 2 0 0 0 2 2h16v-5M21 12h-5a2 2 0 0 0 0 4h5z',
  search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3',
  building: 'M4 21V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v16M2 21h20M16 9h2a2 2 0 0 1 2 2v10M8 7h2M8 11h2M8 15h2',
  shield: 'M12 22s8-3.6 8-10V5l-8-3-8 3v7c0 6.4 8 10 8 10z',
  scroll: 'M8 21h12a2 2 0 0 0 2-2v-2H10v2a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v2h4M8 7h10M8 11h10',
  logout: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9',
  bell: 'M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0',
  plus: 'M12 5v14M5 12h14',
  trendUp: 'M22 7l-8.5 8.5-5-5L2 17M16 7h6v6',
  trendDown: 'M22 17l-8.5-8.5-5 5L2 7M16 17h6v-6',
  file: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M9 13h6M9 17h6',
  folder: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
  chart: 'M3 3v18h18M8 17V9M13 17V5M18 17v-7',
  clock: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 6v6l4 2',
  alert: 'M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z',
  calendar: 'M5 4h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM16 2v4M8 2v4M3 10h18',
  inbox: 'M22 12h-6l-2 3h-4l-2-3H2M5.5 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.5-6.9A2 2 0 0 0 16.7 4H7.3a2 2 0 0 0-1.8 1.1z',
  sun: 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4',
  moon: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z',
  x: 'M18 6 6 18M6 6l12 12',
  eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  trash: 'M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6M10 11v6M14 11v6',
  pencil: 'M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z',
  archive: 'M3 3h18v5H3zM5 8v11a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8M10 12h4',
  mail: 'M22 7l-10 6L2 7M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z',
  phone: 'M5 4h4l2 5-2.5 1.5a12 12 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2z',
  pin: 'M12 21s-7-5.5-7-11a7 7 0 0 1 14 0c0 5.5-7 11-7 11zM12 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  image: 'M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM8.5 10a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3zM21 15l-5-5L5 21',
  idCard: 'M3 5h18v14H3zM8 11a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM5.5 17a3.5 3.5 0 0 1 5 0M14 9h4M14 13h4',
  upload: 'M12 16V4M6 10l6-6 6 6M4 20h16',
  printer: 'M6 9V3h12v6M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2M6 14h12v7H6z',
  minus: 'M5 12h14',
  chevLeft: 'M15 18l-6-6 6-6',
  chevRight: 'M9 18l6-6-6-6',
  download: 'M12 4v12M6 10l6 6 6-6M4 20h16',
};
function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.9');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', ICON_PATHS[name] || ICON_PATHS.grid);
  svg.appendChild(path);
  return svg;
}
function person(name, sub) {
  const wrap = el('span', 'person');
  wrap.appendChild(avatar(name));
  const text = el('span', 'person-text');
  text.appendChild(el('span', 'person-name', name));
  if (sub) text.appendChild(el('span', 'person-sub', sub));
  wrap.appendChild(text);
  return wrap;
}
function pill(text, kind) {
  const node = el('span', 'badge' + (kind ? ' badge-' + kind : ''));
  node.appendChild(el('span', 'dot'));
  node.appendChild(document.createTextNode(String(text)));
  return node;
}
function statusPill(status) {
  const kind = status === 'posted' || status === 'active' ? 'ok'
    : status === 'voided' || status === 'disabled' ? 'danger' : 'warn';
  return pill(status, kind);
}
function iconButton(label, iconName, className, onClick) {
  const btn = el('button', className || 'btn btn-sm');
  btn.type = 'button';
  btn.appendChild(icon(iconName));
  btn.appendChild(el('span', null, label));
  return guardClick(btn, onClick);
}
function companyPill(name) {
  const node = el('span', 'badge badge-company');
  node.appendChild(icon('building'));
  node.appendChild(document.createTextNode(name || 'No company'));
  return node;
}
function pageHead(title, subtitle, actions = []) {
  const head = el('div', 'page-head');
  const text = el('div', 'head-text');
  text.appendChild(el('h1', null, title));
  if (subtitle) text.appendChild(el('p', 'muted', subtitle));
  head.appendChild(text);
  if (actions.length) {
    const wrap = el('div', 'head-actions');
    for (const action of actions) wrap.appendChild(action);
    head.appendChild(wrap);
  }
  return head;
}
function cardHead(title, tools = []) {
  const head = el('div', 'card-head');
  head.appendChild(el('h2', null, title));
  if (tools.length) {
    const wrap = el('div', 'card-tools');
    for (const tool of tools) wrap.appendChild(tool);
    head.appendChild(wrap);
  }
  return head;
}
function table(headers, rows) {
  const tbl = el('table', 'data');
  const head = el('tr');
  for (const h of headers) head.appendChild(el('th', null, h));
  const thead = el('thead');
  thead.appendChild(head);
  tbl.appendChild(thead);
  const tbody = el('tbody');
  for (const row of rows) {
    const tr = el('tr');
    row.forEach((cell, index) => {
      const td = el('td');
      // Small screens render each row as a stacked card; the
      // header becomes the field label via CSS attr(data-label).
      if (headers[index]) td.dataset.label = headers[index];
      if (cell instanceof Node) td.appendChild(cell);
      else td.textContent = cell === null || cell === undefined ? '—' : String(cell);
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }
  tbl.appendChild(tbody);
  const wrap = el('div', 'table-wrap');
  wrap.appendChild(tbl);
  return wrap;
}
// Reusable popup modal: Escape and backdrop click close it, Tab is
// trapped inside, focus starts on the first field and returns to
// the control that opened it. Options: { wide, hideFooter, onClose }
// (a bare `true` still means wide, as older call sites pass).
function modal(title, bodyNode, options = {}) {
  const opts = options === true ? { wide: true } : options;
  const previouslyFocused = document.activeElement;
  const backdrop = el('div', 'modal-backdrop');
  backdrop.setAttribute('role', 'dialog');
  backdrop.setAttribute('aria-modal', 'true');
  backdrop.setAttribute('aria-label', title);
  const box = el('div', 'modal' + (opts.wide ? ' modal-wide' : ''));
  const head = el('div', 'modal-head');
  head.appendChild(el('h2', null, title));
  const closeX = el('button', 'modal-close');
  closeX.type = 'button';
  closeX.setAttribute('aria-label', 'Close');
  closeX.appendChild(icon('x'));
  closeX.addEventListener('click', () => closeModal(backdrop));
  head.appendChild(closeX);
  box.appendChild(head);
  box.appendChild(bodyNode);
  if (!opts.hideFooter) {
    const foot = el('div', 'modal-foot');
    foot.appendChild(button('Close', 'btn', () => closeModal(backdrop)));
    box.appendChild(foot);
  }
  backdrop.appendChild(box);
  backdrop._onClose = opts.onClose || null;
  backdrop._previouslyFocused = previouslyFocused;
  backdrop.addEventListener('click', (event) => {
    // Do not dismiss mid-action (upload/save in flight).
    if (event.target === backdrop
      && !backdrop.querySelector('button.is-loading')) {
      closeModal(backdrop);
    }
  });
  backdrop._keydown = (event) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      if (!backdrop.querySelector('button.is-loading')) {
        closeModal(backdrop);
      }
    } else if (event.key === 'Tab') {
      const focusable = [...box.querySelectorAll(
        'button, input, select, textarea, a[href], [tabindex]')]
        .filter((node) => !node.disabled && node.offsetParent !== null);
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  };
  document.addEventListener('keydown', backdrop._keydown);
  document.body.classList.add('modal-open');
  document.body.appendChild(backdrop);
  const firstField = bodyNode.querySelector(
    'input, select, textarea, button:not([disabled])');
  (firstField || closeX).focus();
  return backdrop;
}
function closeModal(backdrop) {
  if (!backdrop || !backdrop.isConnected) return;
  document.removeEventListener('keydown', backdrop._keydown);
  backdrop.remove();
  if (!document.querySelector('.modal-backdrop')) {
    document.body.classList.remove('modal-open');
  }
  if (backdrop._previouslyFocused
    && backdrop._previouslyFocused.isConnected) {
    backdrop._previouslyFocused.focus();
  }
  if (backdrop._onClose) backdrop._onClose();
}
function confirmModal(title, message, confirmLabel, onConfirm) {
  const body = el('div');
  body.appendChild(el('p', null, message));
  const confirm = button(confirmLabel, 'btn btn-danger', async () => {
    await onConfirm();
    closeModal(backdrop);
  });
  body.appendChild(confirm);
  const backdrop = modal(title, body);
}
async function withReauth(action) {
  try {
    return await action();
  } catch (error) {
    if (error.message !== 'E_AUTH') throw error;
    await reauthModal();
    return action();
  }
}
function reauthModal() {
  return new Promise((resolve, reject) => {
    const body = el('div');
    body.appendChild(el('p', 'muted',
      'This action needs your password again.'));
    const password = textInput('', 'password');
    password.autocomplete = 'current-password';
    body.appendChild(field('Password', password));
    let settled = false;
    const submit = button('Confirm', 'btn btn-primary', async () => {
      try {
        await api.request('auth.reauth', { password: password.value });
        settled = true;
        closeModal(backdrop);
        resolve();
      } catch (error) {
        toast(errorText(error));
      }
    });
    password.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') submit.click();
    });
    body.appendChild(submit);
    const backdrop = modal('Confirm it is you', body, {
      onClose: () => { if (!settled) reject(new Error('E_AUTH')); },
    });
  });
}

let renderSeq = 0;
function navigate(next, param = null) {
  const paramStr = param === null ? null : String(param);
  if (next === route && paramStr === routeParam && shellState) {
    return Promise.resolve(); // already here: no re-render flicker
  }
  route = next;
  routeParam = paramStr;
  location.hash = '#/' + next + (param ? '/' + param : '');
  return render();
}

// ---------------- Companies (shared) ----------------
async function loadCompanies(force = false) {
  if (companiesCache && !force) return companiesCache;
  try {
    const data = await api.request('company.list');
    companiesCache = data.companies || data.items || [];
  } catch {
    // Roles without company access still get working pages; the
    // filter then offers only "All companies".
    companiesCache = companiesCache || [];
  }
  return companiesCache;
}
function companyById(id) {
  return (companiesCache || [])
    .find((c) => String(c.id) === String(id)) || null;
}
// Keep the id in the type the backend issued (number or string).
function companyIdValue(id) {
  const found = companyById(id);
  return found ? found.id : id;
}
function addCompanyFilter(params) {
  if (companyFilter) params.company_id = companyIdValue(companyFilter);
  return params;
}
function companyNameFor(item) {
  if (item.company_name) return item.company_name;
  const found = item.company_id ? companyById(item.company_id) : null;
  return found ? found.name : '';
}
// The one company filter control, reused on every page and bound
// to the shared companyFilter variable.
function companyFilterSelect(onChange) {
  const select = el('select', 'input filter-select');
  select.setAttribute('aria-label', 'Filter by company');
  const all = el('option', null, 'All companies');
  all.value = '';
  select.appendChild(all);
  for (const company of companiesCache || []) {
    const option = el('option', null, company.name);
    option.value = String(company.id);
    select.appendChild(option);
  }
  select.value = companyFilter;
  select.addEventListener('change', () => {
    companyFilter = select.value;
    if (onChange) onChange();
  });
  return select;
}
function companyFilterField(onChange) {
  return field('Company', companyFilterSelect(onChange));
}
function canManageCompanies() {
  // Backend: company create/update/archive + company documents are
  // admin-only; managers can view companies and their documents.
  return api.user().role === 'admin';
}

const NAV_GROUPS = [
  ['Main menu', [
    ['dashboard', 'Dashboard', 'grid', ['admin', 'manager', 'accountant', 'viewer']],
    ['labour', 'Labour', 'users', ['admin', 'manager', 'accountant', 'viewer']],
    ['finance', 'Finance', 'wallet', ['admin', 'manager', 'accountant']],
    ['search', 'Search', 'search', ['admin', 'manager', 'accountant', 'viewer']],
  ]],
  ['General', [
    ['companies', 'Companies', 'building', ['admin', 'manager']],
    ['users', 'Users', 'shield', ['admin']],
    ['audit', 'Audit log', 'scroll', ['admin']],
    ['settings', 'Settings', 'shield', ['admin']],
  ]],
];
const ROUTE_TITLES = {
  dashboard: 'Dashboard', labour: 'Labour', 'labour-detail': 'Labour profile',
  'labour-form': 'Labour', finance: 'Finance',
  'finance-detail': 'Finance', search: 'Search', companies: 'Companies',
  'company-detail': 'Company',
  users: 'Users', audit: 'Audit log', settings: 'Settings',
};

// The shell (sidebar + topbar) is built once per sign-in and kept
// across navigations; only the page node swaps. Rebuilding it on
// every route change caused visible flicker, lost the topbar
// search text and reset scroll/focus.
let shellState = null;
function shell(pageNode) {
  const me = api.user();
  if (shellState && shellState.username === me.username
    && shellState.layout.isConnected) {
    shellState.pageNode.replaceWith(pageNode);
    shellState.pageNode = pageNode;
    for (const [name, btn] of shellState.navBtns) {
      const active = route === name
        || (name === 'finance' && route === 'finance-detail')
        || (name === 'companies' && route === 'company-detail')
        || (name === 'labour' && route.startsWith('labour-'));
      if (active) btn.setAttribute('aria-current', 'page');
      else btn.removeAttribute('aria-current');
    }
    window.scrollTo(0, 0);
    return;
  }
  clear(app);
  const layout = el('div', 'layout');
  const sidebar = el('nav', 'sidebar');
  sidebar.setAttribute('aria-label', 'Main');
  const brand = el('div', 'brand');
  brand.appendChild(el('span', 'brand-mark', 'MRS'));
  const brandText = el('span', 'brand-text');
  const brandName = el('span', 'brand-name');
  brandName.appendChild(document.createTextNode('Manpower'));
  brandName.appendChild(el('em', null, 'Records'));
  brandText.appendChild(brandName);
  brandText.appendChild(el('span', 'brand-sub', 'Labour · Finance · Documents'));
  brand.appendChild(brandText);
  sidebar.appendChild(brand);

  const profile = el('div', 'profile-card');
  profile.appendChild(avatar(me.username));
  const profileWho = el('span', 'who');
  profileWho.appendChild(el('strong', null, me.username));
  profileWho.appendChild(el('span', null, me.role));
  profile.appendChild(profileWho);
  sidebar.appendChild(profile);

  const navRow = el('div', 'nav-row');
  const navBtns = new Map();
  for (const [groupLabel, items] of NAV_GROUPS) {
    const visible = items.filter(([, , , roles]) => roles.includes(me.role));
    if (!visible.length) continue;
    navRow.appendChild(el('p', 'nav-label', groupLabel));
    for (const [name, label, iconName] of visible) {
      const btn = el('button', 'nav-btn');
      btn.type = 'button';
      btn.appendChild(icon(iconName));
      btn.appendChild(el('span', null, label));
      guardClick(btn, () => navigate(name));
      navBtns.set(name, btn);
      if (route === name
        || (name === 'finance' && route === 'finance-detail')
        || (name === 'companies' && route === 'company-detail')
        || (name === 'labour' && route.startsWith('labour-'))) {
        btn.setAttribute('aria-current', 'page');
      }
      navRow.appendChild(btn);
    }
  }
  sidebar.appendChild(navRow);

  const foot = el('div', 'sidebar-foot');
  const help = el('div', 'help-card');
  help.appendChild(el('strong', null, 'Keep records complete'));
  help.appendChild(el('p', null,
    'Passport, ID and picture for every labour, payment proof for every amount.'));
  foot.appendChild(help);
  const logout = el('button', 'logout-btn');
  logout.type = 'button';
  logout.appendChild(icon('logout'));
  logout.appendChild(el('span', null, 'Log out'));
  guardClick(logout, async () => {
    await api.logout();
    shellState = null;
    renderLogin();
  });
  foot.appendChild(logout);
  sidebar.appendChild(foot);

  const main = el('main', 'main');
  const topbar = el('div', 'topbar');
  // Compact brand for the phone top header (the sidebar brand is
  // hidden there because the sidebar becomes the bottom nav).
  const topBrand = el('div', 'topbar-brand');
  topBrand.appendChild(el('span', 'brand-mark', 'MRS'));
  const topBrandText = el('span', 'brand-text');
  const topBrandName = el('span', 'brand-name');
  topBrandName.appendChild(document.createTextNode('Manpower'));
  topBrandName.appendChild(el('em', null, 'Records'));
  topBrandText.appendChild(topBrandName);
  topBrand.appendChild(topBrandText);
  topbar.appendChild(topBrand);
  const topTitle = el('div', 'topbar-title');
  const today = new Date().toLocaleDateString(undefined, {
    weekday: 'long', day: 'numeric', month: 'long', year: 'numeric',
  });
  topTitle.appendChild(el('p', null, today));
  topbar.appendChild(topTitle);
  const actions = el('div', 'topbar-actions');
  const searchPill = el('label', 'search-pill');
  searchPill.appendChild(icon('search'));
  const globalSearch = el('input');
  globalSearch.type = 'search';
  globalSearch.placeholder = 'Search labour…';
  globalSearch.setAttribute('aria-label', 'Search labour');
  globalSearch.autocomplete = 'off';
  const searchDrop = el('div', 'search-dropdown');
  searchDrop.hidden = true;
  let dropSeq = 0;
  const closeDrop = () => { searchDrop.hidden = true; };
  const runDrop = async () => {
    const value = globalSearch.value.trim();
    const seq = ++dropSeq;
    if (value.length < 2) { closeDrop(); return; }
    try {
      const data = await api.request('labour.search',
        { mode: 'smart', term: value });
      if (seq !== dropSeq) return;
      clear(searchDrop);
      if (!data.items.length) {
        searchDrop.appendChild(el('p', 'muted search-drop-empty',
          'No match for "' + value + '"'));
      }
      for (const item of data.items.slice(0, 8)) {
        const row = el('button', 'search-drop-item');
        row.type = 'button';
        row.appendChild(avatar(item.full_name));
        const text = el('span', 'search-drop-text');
        const name = el('strong');
        name.appendChild(highlighted(item.full_name, value));
        text.appendChild(name);
        text.appendChild(el('span', 'muted',
          [companyNameFor(item), item.passport, item.site]
            .filter(Boolean).join(' · ')));
        row.appendChild(text);
        row.addEventListener('click', () => {
          closeDrop();
          globalSearch.value = '';
          navigate('labour-detail', item.id);
        });
        searchDrop.appendChild(row);
      }
      searchDrop.hidden = false;
    } catch {
      if (seq === dropSeq) closeDrop();
    }
  };
  globalSearch.addEventListener('input', debounce(runDrop, 250));
  globalSearch.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && globalSearch.value.trim()) {
      closeDrop();
      navigate('search', encodeURIComponent(globalSearch.value.trim()));
    }
    if (event.key === 'Escape') closeDrop();
  });
  globalSearch.addEventListener('blur', () => {
    setTimeout(closeDrop, 200);
  });
  searchPill.appendChild(globalSearch);
  searchPill.appendChild(searchDrop);
  actions.appendChild(searchPill);
  const themeBtn = el('button', 'icon-btn theme-toggle');
  themeBtn.type = 'button';
  const paintThemeBtn = () => {
    clear(themeBtn);
    const dark = currentTheme() === 'dark';
    themeBtn.appendChild(icon(dark ? 'sun' : 'moon'));
    themeBtn.setAttribute('aria-label',
      dark ? 'Switch to light theme' : 'Switch to dark theme');
    themeBtn.setAttribute('aria-pressed', dark ? 'true' : 'false');
    themeBtn.title = dark ? 'Light theme' : 'Dark theme';
  };
  paintThemeBtn();
  themeBtn.addEventListener('click', () => {
    toggleTheme();
    paintThemeBtn();
  });
  actions.appendChild(themeBtn);
  const bell = el('button', 'icon-btn');
  bell.type = 'button';
  bell.setAttribute('aria-label', 'Expiring and missing documents are on the dashboard');
  bell.appendChild(icon('bell'));
  bell.appendChild(el('span', 'dot'));
  guardClick(bell, () => navigate('dashboard'));
  actions.appendChild(bell);
  const topUser = el('div', 'topbar-user');
  const topWho = el('span', 'who');
  topWho.appendChild(el('strong', null, me.username));
  topWho.appendChild(el('span', null, me.role));
  topUser.appendChild(topWho);
  topUser.appendChild(avatar(me.username));
  actions.appendChild(topUser);
  topbar.appendChild(actions);
  main.appendChild(topbar);
  main.appendChild(pageNode);
  layout.appendChild(sidebar);
  layout.appendChild(main);
  app.appendChild(layout);
  shellState = {
    layout, main, pageNode, navBtns, username: me.username,
  };
}

function loading(page) {
  clear(page);
  page.appendChild(el('div', 'skeleton', 'Loading…'));
}
function emptyState(page, message) {
  clear(page);
  const card = el('div', 'card empty-state');
  const emptyIcon = el('div', 'empty-icon');
  emptyIcon.appendChild(icon('inbox'));
  card.appendChild(emptyIcon);
  card.appendChild(el('p', 'empty-title', 'Nothing here yet'));
  card.appendChild(el('p', 'muted', message));
  page.appendChild(card);
}

// ---------------- Login ----------------
function renderLogin() {
  shellState = null;
  clear(app);
  const wrap = el('div', 'login-wrap');
  const split = el('div', 'login-split');
  const side = el('section', 'login-side');
  const loginBrand = el('div', 'brand');
  loginBrand.appendChild(el('span', 'brand-mark', 'MRS'));
  const loginBrandText = el('span');
  const loginBrandName = el('span', 'brand-name');
  loginBrandName.appendChild(document.createTextNode('Manpower'));
  loginBrandName.appendChild(el('em', null, 'Records'));
  loginBrandText.appendChild(loginBrandName);
  loginBrandText.appendChild(el('span', 'brand-sub',
    'Labour · Finance · Documents'));
  loginBrand.appendChild(loginBrandText);
  side.appendChild(loginBrand);
  side.appendChild(el('h1', null, 'Every labour, document and payment in one place.'));
  side.appendChild(el('p', null,
    'Search by passport, name or contact. See exactly how much was '
    + 'paid to each person, with proof.'));
  const preview = el('div', 'login-preview');
  const previewStat = el('div', 'preview-card');
  previewStat.appendChild(el('div', 'preview-label', 'Total labour'));
  previewStat.appendChild(el('div', 'preview-value', '628'));
  previewStat.appendChild(el('div', 'preview-label', 'Documents complete'));
  preview.appendChild(previewStat);
  const previewChart = el('div', 'preview-card');
  previewChart.appendChild(el('div', 'preview-label', 'Payments by month'));
  const bars = el('div', 'preview-bars');
  for (const height of [38, 62, 45, 80, 55, 92, 70]) {
    const bar = el('span');
    bar.style.height = height + '%';
    bars.appendChild(bar);
  }
  previewChart.appendChild(bars);
  preview.appendChild(previewChart);
  side.appendChild(preview);
  const panel = el('section', 'login-panel');
  panel.appendChild(el('h1', null, 'Welcome back'));
  panel.appendChild(el('p', 'muted', 'Sign in with your username and password.'));
  const username = textInput();
  username.autocomplete = 'username';
  const password = textInput('', 'password');
  password.autocomplete = 'current-password';
  panel.appendChild(field('Username', username));
  panel.appendChild(field('Password', password));
  const error = el('p', 'error-text');
  panel.appendChild(error);
  const submit = button('Sign in', 'btn btn-primary', async () => {
    error.textContent = '';
    try {
      await api.login(username.value, password.value);
      startIdleLock();
      await navigate('dashboard');
    } catch (err) {
      error.textContent = err.message === 'E_AUTH'
        ? 'Invalid username or password.' : errorText(err);
    }
  });
  for (const input of [username, password]) {
    input.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') submit.click();
    });
  }
  panel.appendChild(submit);
  split.appendChild(side);
  split.appendChild(panel);
  wrap.appendChild(split);
  app.appendChild(wrap);
  username.focus();
}

let idleLockStarted = false;
function startIdleLock() {
  if (idleLockStarted) return;
  idleLockStarted = true;
  const reset = () => {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(async () => {
      if (!api.user()) return;
      await api.logout();
      toast('Locked after 10 minutes idle. Sign in again.');
      renderLogin();
    }, 10 * 60 * 1000);
  };
  for (const event of ['pointerdown', 'keydown']) {
    document.addEventListener(event, reset);
  }
  reset();
}

// ---------------- Dashboard ----------------
const CHART_COLOURS_LIGHT = ['#3e5c3a', '#c96f4a', '#7d8f69', '#8a5a6b',
  '#d99a68', '#a83a2a'];
const CHART_COLOURS_DARK = ['#a9c79b', '#eda27c', '#b3c49c', '#d3a3b4',
  '#e8b48c', '#e08a72'];
function chartColours() {
  return currentTheme() === 'dark'
    ? CHART_COLOURS_DARK : CHART_COLOURS_LIGHT;
}
function cssVar(name) {
  return getComputedStyle(document.documentElement)
    .getPropertyValue(name).trim();
}
let liveCharts = [];
function chartCard(title, canvasLabel) {
  const card = el('div', 'card');
  card.appendChild(el('h2', null, title));
  const canvas = el('canvas');
  canvas.setAttribute('role', 'img');
  canvas.setAttribute('aria-label', canvasLabel);
  card.appendChild(canvas);
  return { card, canvas };
}
function makeChart(canvas, config) {
  if (!window.Chart) return;
  for (const entry of liveCharts) {
    if (!entry.canvas.isConnected) entry.chart.destroy();
  }
  liveCharts = liveCharts.filter((entry) => entry.canvas.isConnected);
  liveCharts.push({
    canvas, config, chart: new window.Chart(canvas, config),
  });
}
// Recolour every live chart for the new theme without reloading
// the page (form input and scroll position survive the toggle).
function refreshCharts() {
  chartDefaults();
  const colours = chartColours();
  const remap = (value) => {
    if (Array.isArray(value)) return colours;
    for (const palette of [CHART_COLOURS_LIGHT, CHART_COLOURS_DARK]) {
      const index = palette.indexOf(value);
      if (index >= 0) return colours[index % colours.length];
    }
    return value;
  };
  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    for (const key of Object.keys(node)) {
      if (key === 'backgroundColor' || key === 'hoverBackgroundColor'
        || key === 'borderColor') {
        node[key] = key === 'borderColor'
          && (node[key] === '#ffffff' || node[key] === '#383627')
          ? cssVar('--chart-border') : remap(node[key]);
      } else if (key === 'color' && typeof node[key] === 'string'
        && node[key].startsWith('rgba(')) {
        node[key] = cssVar('--chart-grid');
      } else {
        walk(node[key]);
      }
    }
  };
  liveCharts = liveCharts.filter((entry) => entry.canvas.isConnected);
  for (const entry of liveCharts) {
    entry.chart.destroy();
    walk(entry.config);
    entry.chart = new window.Chart(entry.canvas, entry.config);
  }
}

function statCard({ label, value, note, chip, iconName, delta, highlight }) {
  const card = el('div', 'card stat-card' + (highlight ? ' highlight-card' : ''));
  const top = el('div', 'stat-top');
  const chipNode = el('span', 'stat-chip chip-' + chip);
  chipNode.appendChild(icon(iconName));
  top.appendChild(chipNode);
  top.appendChild(el('span', 'stat-label', label));
  card.appendChild(top);
  const row = el('div', 'stat-row');
  row.appendChild(el('p', 'stat-value', value));
  if (delta) {
    const pillNode = el('span', 'delta ' + (delta.up ? 'delta-up' : 'delta-down'));
    pillNode.appendChild(icon(delta.up ? 'trendUp' : 'trendDown'));
    pillNode.appendChild(document.createTextNode(delta.text));
    row.appendChild(pillNode);
  }
  card.appendChild(row);
  if (note) card.appendChild(el('p', 'stat-note', note));
  return card;
}
function legendKey(colour, label) {
  const key = el('span', 'key');
  const swatch = el('span', 'swatch');
  swatch.style.background = colour;
  key.appendChild(swatch);
  key.appendChild(document.createTextNode(label));
  return key;
}
function chartDefaults() {
  if (!window.Chart) return;
  window.Chart.defaults.font.family = 'Inter, system-ui, sans-serif';
  window.Chart.defaults.font.size = 12;
  window.Chart.defaults.color = cssVar('--faint') || '#a39b84';
  window.Chart.defaults.borderColor = cssVar('--chart-grid');
}

async function pageDashboard(page) {
  loading(page);
  await loadCompanies();
  const stats = await api.request('dashboard.stats',
    addCompanyFilter({}));
  clear(page);
  chartDefaults();
  const colours = chartColours();
  const hour = new Date().getHours();
  const greeting = hour < 12 ? 'Good morning'
    : hour < 18 ? 'Good afternoon' : 'Good evening';
  const selectedCompany = companyFilter
    ? companyById(companyFilter) : null;
  const headActions = [companyFilterSelect(() => render())];
  if (['admin', 'manager'].includes(api.user().role)) {
    const addBtn = primaryIconButton('Add labour', 'plus',
      () => navigate('labour-form'));
    headActions.push(addBtn);
  }
  page.appendChild(pageHead(
    greeting + ', ' + api.user().username,
    selectedCompany
      ? 'Showing ' + selectedCompany.name + ' only. '
        + 'Pick "All companies" to see everything.'
      : 'Here is your manpower and finance overview.', headActions));
  const hasFinance = stats.grand_total_aed !== undefined;

  const grid = el('div', 'dash-grid');
  grid.appendChild(statCard({
    label: 'Total labour', value: stats.total_labour, chip: 'sage',
    iconName: 'users',
    note: stats.labour_missing_docs_count + ' missing documents',
  }));
  const delta = hasFinance && stats.month_delta_percent !== null
    ? {
      up: stats.month_delta_fils >= 0,
      text: (stats.month_delta_percent >= 0 ? '+' : '')
        + stats.month_delta_percent + '%',
    } : null;
  grid.appendChild(statCard({
    label: 'Payments this month (AED)', value: stats.month_payments_aed,
    chip: 'peach', iconName: 'wallet', delta,
    note: hasFinance ? 'Last month: ' + stats.last_month_aed + ' AED' : '',
  }));
  if (hasFinance) {
    grid.appendChild(statCard({
      label: 'Total paid to all labour (AED)',
      value: stats.grand_total_aed, chip: 'sage', iconName: 'chart',
      highlight: true, note: 'All posted payments, all time',
    }));
  } else {
    grid.appendChild(statCard({
      label: 'Company docs expiring', value: stats.expiring_company_docs.length,
      chip: 'plum', iconName: 'folder', note: 'Within the next 60 days',
    }));
  }

  // Donut rail: payments by site, or document completeness.
  const rail = el('div', 'card dash-rail');
  const donutRows = hasFinance && stats.payments_by_site.length
    ? stats.payments_by_site : null;
  rail.appendChild(cardHead(donutRows ? 'Payments by site' : 'Documents'));
  const donutWrap = el('div', 'donut-wrap');
  const donutCanvas = el('canvas');
  donutCanvas.setAttribute('role', 'img');
  donutCanvas.setAttribute('aria-label',
    donutRows ? 'Doughnut chart of payments by site'
      : 'Doughnut chart of labour with complete documents');
  donutWrap.appendChild(donutCanvas);
  const centre = el('div', 'donut-centre');
  centre.appendChild(el('span', 'centre-label', 'Total'));
  centre.appendChild(el('span', 'centre-value',
    donutRows ? stats.grand_total_aed + ' AED'
      : stats.total_labour + ' labour'));
  donutWrap.appendChild(centre);
  rail.appendChild(donutWrap);
  const legendList = el('div', 'legend-list');
  const complete = Math.max(0,
    stats.total_labour - stats.labour_missing_docs_count);
  const legendRows = donutRows
    ? donutRows.map((r) => [r.label, r.total_aed + ' AED'])
    : [['Complete documents', complete],
      ['Missing documents', stats.labour_missing_docs_count]];
  legendRows.forEach(([label, value], i) => {
    const row = el('div', 'legend-row');
    const swatch = el('span', 'swatch');
    swatch.style.background = colours[i % colours.length];
    row.appendChild(swatch);
    row.appendChild(el('span', 'legend-name', label));
    row.appendChild(el('span', 'legend-value', value));
    legendList.appendChild(row);
  });
  rail.appendChild(legendList);
  grid.appendChild(rail);
  makeChart(donutCanvas, {
    type: 'doughnut',
    data: {
      labels: legendRows.map((r) => r[0]),
      datasets: [{
        data: donutRows
          ? donutRows.map((r) => r.total_fils / 100)
          : [complete, stats.labour_missing_docs_count],
        backgroundColor: colours,
        borderWidth: 3, borderColor: cssVar('--chart-border'), hoverOffset: 6,
      }],
    },
    options: {
      responsive: true, cutout: '72%',
      plugins: { legend: { display: false } },
    },
  });

  // Main chart card under the stat cards.
  const monthCard = el('div', 'card dash-chart');
  const monthLegend = el('div', 'legend');
  monthLegend.appendChild(legendKey(colours[0], 'Paid'));
  monthLegend.appendChild(legendKey(colours[1], 'Trend'));
  const period = el('span', 'period-pill');
  period.appendChild(icon('calendar'));
  period.appendChild(document.createTextNode('Last 12 months'));
  monthCard.appendChild(cardHead('Payments by month (AED)',
    [monthLegend, period]));
  const chartBox = el('div', 'chart-box');
  const monthCanvas = el('canvas');
  monthCanvas.setAttribute('role', 'img');
  monthCanvas.setAttribute('aria-label',
    'Bar and line chart of payments per month for the last 12 months');
  chartBox.appendChild(monthCanvas);
  monthCard.appendChild(chartBox);
  const details = el('details', 'values-details');
  details.appendChild(el('summary', null, 'Values by month'));
  details.appendChild(table(['Month', 'Paid (AED)'],
    stats.payments_by_month.map((m) => [
      m.month, (m.total_fils / 100).toFixed(2)])));
  monthCard.appendChild(details);
  grid.appendChild(monthCard);
  page.appendChild(grid);
  makeChart(monthCanvas, {
    data: {
      labels: stats.payments_by_month.map((m) => m.month),
      datasets: [
        {
          type: 'bar', label: 'Paid (AED)',
          data: stats.payments_by_month.map((m) => m.total_fils / 100),
          backgroundColor: colours[0],
          hoverBackgroundColor: colours[1],
          borderRadius: 7, barPercentage: 0.55, categoryPercentage: 0.7,
        },
        {
          type: 'line', label: 'Trend',
          data: stats.payments_by_month.map((m) => m.total_fils / 100),
          borderColor: colours[1], backgroundColor: colours[1],
          tension: 0.4, fill: false, pointRadius: 0, pointHoverRadius: 5,
          borderWidth: 2.5,
        },
      ],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, border: { display: false } },
        y: {
          beginAtZero: true, border: { display: false },
          grid: { color: cssVar('--chart-grid') },
        },
      },
    },
  });

  // Per-company breakdown: click a company to filter the whole
  // dashboard (and labour / finance / search) to it; click again
  // to go back to all companies.
  if (stats.companies && stats.companies.length) {
    const breakdown = el('div', 'card');
    breakdown.appendChild(cardHead('Companies',
      [pill(stats.companies.length + ' companies', 'peach')]));
    const breakdownGrid = el('div', 'breakdown-grid');
    for (const company of stats.companies) {
      const card = el('button', 'breakdown-card');
      card.type = 'button';
      const isActive = String(company.id) === companyFilter;
      card.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      card.setAttribute('aria-label',
        (isActive ? 'Show all companies' : 'Filter to ' + company.name));
      card.appendChild(avatar(company.name));
      const text = el('span');
      text.appendChild(el('span', 'breakdown-name', company.name));
      text.appendChild(el('span', 'breakdown-sub',
        company.labour_count + ' labour'));
      card.appendChild(text);
      const total = el('span', 'breakdown-total');
      total.appendChild(el('strong', null,
        (company.total_paid_aed ?? '0.00') + ' AED'));
      total.appendChild(el('span', null, 'total paid'));
      card.appendChild(total);
      guardClick(card, () => {
        companyFilter = isActive ? '' : String(company.id);
        return render();
      });
      breakdownGrid.appendChild(card);
    }
    breakdown.appendChild(breakdownGrid);
    page.appendChild(breakdown);
  }

  // Bottom row: recent payments table + attention list.
  const bottom = el('div', 'dash-bottom');
  const recentCard = el('div', 'card');
  recentCard.appendChild(cardHead(
    hasFinance && stats.recent_payments.length
      ? 'Recent payments' : 'Top labour by total paid'));
  if (hasFinance && stats.recent_payments.length) {
    recentCard.appendChild(table(
      ['Labour', 'Amount (AED)', 'Status', ''],
      stats.recent_payments.map((p) => [
        person(p.labour_name, [p.company_name, p.paid_on, p.description]
          .filter(Boolean).join(' · ')),
        p.amount_aed, statusPill(p.status),
        button('Finance', 'btn btn-sm btn-ghost',
          () => navigate('finance-detail', p.labour_id)),
      ])));
  } else if (hasFinance && stats.top_labour.length) {
    recentCard.appendChild(table(
      ['Labour', 'Total paid (AED)', 'Payments', ''],
      stats.top_labour.map((i) => [
        person(i.full_name), i.total_paid_aed, i.payment_count,
        button('Finance', 'btn btn-sm btn-ghost',
          () => navigate('finance-detail', i.labour_id)),
      ])));
  } else {
    recentCard.appendChild(el('p', 'muted', 'No payments recorded yet.'));
  }
  bottom.appendChild(recentCard);

  const attention = el('div', 'card');
  attention.appendChild(cardHead('Needs attention'));
  const requestRow = (iconName, name, sub, value, onClick) => {
    const row = el('div', 'request-row');
    const iconWrap = el('span', 'req-icon');
    iconWrap.appendChild(icon(iconName));
    row.appendChild(iconWrap);
    const text = el('span');
    text.appendChild(el('span', 'req-name', name));
    if (sub) text.appendChild(el('div', 'req-sub', sub));
    row.appendChild(text);
    if (value !== null) row.appendChild(el('span', 'req-value', value));
    if (onClick) {
      row.style.cursor = 'pointer';
      row.setAttribute('role', 'button');
      row.tabIndex = 0;
      guardClick(row, onClick);
      row.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          row.click();
        }
      });
    }
    return row;
  };
  attention.appendChild(requestRow('alert', 'Labour missing documents',
    'Passport, ID or picture not uploaded',
    stats.labour_missing_docs_count, () => navigate('labour')));
  attention.appendChild(requestRow('clock', 'Company docs expiring',
    'Within 60 days or already expired',
    stats.expiring_company_docs.length,
    ['admin', 'manager'].includes(api.user().role)
      ? () => navigate('companies') : null));
  for (const d of stats.expiring_company_docs.slice(0, 4)) {
    const days = Math.ceil((new Date(d.expires_on) - new Date()) / 86400000);
    attention.appendChild(requestRow('file', d.title,
      (d.company_name ? d.company_name + ' · ' : '')
        + (days < 0 ? 'Expired ' + d.expires_on
          : 'Expires in ' + days + ' day(s) · ' + d.expires_on),
      null, null));
  }
  if (stats.recent_audit && stats.recent_audit.length) {
    const last = stats.recent_audit[0];
    attention.appendChild(requestRow('scroll', 'Latest activity',
      last.username + ' · ' + last.action, null,
      () => navigate('audit')));
  }
  bottom.appendChild(attention);
  page.appendChild(bottom);

  if (hasFinance && stats.top_labour.length) {
    const extra = el('div', 'grid-2');
    const topCard = el('div', 'card');
    topCard.appendChild(cardHead('Top labour by total paid (AED)'));
    const topBox = el('div', 'chart-box-sm');
    const topCanvas = el('canvas');
    topCanvas.setAttribute('role', 'img');
    topCanvas.setAttribute('aria-label',
      'Horizontal bar chart of the five labour paid the most');
    topBox.appendChild(topCanvas);
    topCard.appendChild(topBox);
    topCard.appendChild(table(
      ['Labour', 'Total paid (AED)', 'Payments', ''],
      stats.top_labour.map((i) => [
        person(i.full_name), i.total_paid_aed, i.payment_count,
        button('Finance', 'btn btn-sm btn-ghost',
          () => navigate('finance-detail', i.labour_id)),
      ])));
    extra.appendChild(topCard);
    makeChart(topCanvas, {
      type: 'bar',
      data: {
        labels: stats.top_labour.map((i) => i.full_name),
        datasets: [{
          label: 'Total paid (AED)',
          data: stats.top_labour.map((i) => i.total_paid_fils / 100),
          backgroundColor: colours, borderRadius: 7,
          barPercentage: 0.55,
        }],
      },
      options: {
        indexAxis: 'y', responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { beginAtZero: true, border: { display: false },
            grid: { color: cssVar('--chart-grid') } },
          y: { grid: { display: false }, border: { display: false } },
        },
      },
    });
    if (stats.payments_by_country.length) {
      const countryCard = el('div', 'card');
      countryCard.appendChild(cardHead('Payments by country (AED)'));
      const countryWrap = el('div', 'donut-wrap');
      const countryCanvas = el('canvas');
      countryCanvas.setAttribute('role', 'img');
      countryCanvas.setAttribute('aria-label',
        'Doughnut chart of payments by country');
      countryWrap.appendChild(countryCanvas);
      countryCard.appendChild(countryWrap);
      const countryLegend = el('div', 'legend-list');
      stats.payments_by_country.forEach((r, i) => {
        const row = el('div', 'legend-row');
        const swatch = el('span', 'swatch');
        swatch.style.background = colours[i % colours.length];
        row.appendChild(swatch);
        row.appendChild(el('span', 'legend-name', r.label));
        row.appendChild(el('span', 'legend-value', r.total_aed + ' AED'));
        countryLegend.appendChild(row);
      });
      countryCard.appendChild(countryLegend);
      extra.appendChild(countryCard);
      makeChart(countryCanvas, {
        type: 'doughnut',
        data: {
          labels: stats.payments_by_country.map((r) => r.label),
          datasets: [{
            data: stats.payments_by_country.map((r) => r.total_fils / 100),
            backgroundColor: colours,
            borderWidth: 3, borderColor: cssVar('--chart-border'), hoverOffset: 6,
          }],
        },
        options: {
          responsive: true, cutout: '72%',
          plugins: { legend: { display: false } },
        },
      });
    }
    page.appendChild(extra);
  }

  if (stats.labour_missing_docs_count > 0) {
    const card = el('div', 'card');
    card.appendChild(cardHead('Labour missing documents'));
    card.appendChild(table(['Labour record', 'Missing', ''],
      stats.labour_missing_docs.slice(0, 10).map((m) => [
        person('Labour record', 'Documents incomplete'),
        m.missing.map((x) => DOC_LABELS[x] || x).join(', '),
        button('Open labour', 'btn btn-sm',
          () => navigate('labour-detail', m.labour_id)),
      ])));
    page.appendChild(card);
  }
  if (stats.recent_audit) {
    const card = el('div', 'card');
    card.appendChild(cardHead('Recent activity'));
    card.appendChild(table(['Time', 'User', 'Action', 'Outcome'],
      stats.recent_audit.map((a) => [
        a.ts, person(a.username), pill(a.action, 'sage'),
        statusPill(a.outcome === 'ok' ? 'active' : 'disabled')])));
    page.appendChild(card);
  }
}

// ---------------- Labour ----------------

function canRecordPayment() {
  return ['admin', 'manager', 'accountant'].includes(api.user().role);
}
function canEditLabourDocs() {
  return ['admin', 'manager'].includes(api.user().role);
}
// Mirrors FileService::canView('labour'): accountant may record
// payments but cannot view labour documents, so the detail page
// must not call file.list for that role (it 403s and would take
// the whole page, including Finance/Add payment, down with it).
function canViewLabourDocs() {
  return ['admin', 'manager', 'viewer'].includes(api.user().role);
}
function primaryIconButton(label, iconName, onClick) {
  const btn = el('button', 'btn btn-primary');
  btn.type = 'button';
  btn.appendChild(icon(iconName));
  btn.appendChild(el('span', null, label));
  return guardClick(btn, onClick);
}
// Add-payment popup usable from Finance head, finance rows, labour
// rows and labour detail. Labour picker is searchable (payment.finance
// search matches name/contact/passport/site) and respects the shared
// company filter. Preselect with { labourId, labourName }.
function addPaymentModal({ labourId = null, labourName = '', onDone } = {}) {
  const body = el('div');
  const search = textInput();
  search.placeholder = 'Type name, contact, passport or site';
  search.autocomplete = 'off';
  const labourSelect = el('select', 'input');
  labourSelect.required = true;
  const defaultHint = companyFilter
    ? 'Showing labour of the selected company. Search to narrow down.'
    : 'Search to narrow down, then pick the labour.';
  const hint = el('p', 'muted picker-hint', defaultHint);
  // Typing a search means looking for someone else: drop any
  // preselected/current pick so a payment cannot silently go to
  // the previously selected person. Picking from the list re-arms.
  let keepSelection = true;
  labourSelect.addEventListener('change', () => { keepSelection = true; });
  const setOptions = (items) => {
    const keep = keepSelection
      ? (labourSelect.value || (labourId ? String(labourId) : '')) : '';
    clear(labourSelect);
    const placeholder = el('option', null, items.length
      ? 'Select labour' : 'No labour found');
    placeholder.value = '';
    labourSelect.appendChild(placeholder);
    let preselected = false;
    for (const item of items) {
      const label = item.full_name
        + (item.company_name ? ' · ' + item.company_name : '')
        + (item.contact1 ? ' · ' + item.contact1 : '');
      const option = el('option', null, label);
      option.value = String(item.labour_id);
      labourSelect.appendChild(option);
      if (String(item.labour_id) === keep) preselected = true;
    }
    if (labourId && keepSelection && !preselected) {
      const option = el('option', null,
        labourName || 'Selected labour');
      option.value = String(labourId);
      labourSelect.appendChild(option);
    }
    labourSelect.value = keep;
  };
  let searchTimer = null;
  let loadSeq = 0;
  const loadLabour = async () => {
    const seq = ++loadSeq;
    try {
      const params = addCompanyFilter({ page: 1 });
      const term = search.value.trim();
      // Backend search needs at least 2 characters; a 1-character
      // term would fail validation, so treat it as no search yet.
      if (term.length >= 2) params.search = term;
      const data = await api.request('payment.finance', params);
      if (seq !== loadSeq) return; // a newer search superseded this
      setOptions(data.items || []);
      if (term.length === 1) {
        hint.textContent = 'Type at least 2 characters to search.';
      } else if (data.total > (data.items || []).length) {
        hint.textContent = 'Showing first '
          + data.items.length + ' of ' + data.total
          + ' labour. Type to search for the person.';
      } else {
        hint.textContent = defaultHint;
      }
    } catch (error) {
      if (seq === loadSeq) hint.textContent = errorText(error);
    }
  };
  search.addEventListener('input', () => {
    keepSelection = false;
    labourSelect.value = '';
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadLabour, 300);
  });
  const pickerGrid = el('div', 'form-grid');
  pickerGrid.appendChild(field('Search labour', search));
  pickerGrid.appendChild(field('Labour', labourSelect));
  body.appendChild(pickerGrid);
  body.appendChild(hint);
  const { wrap, fields } = paymentFormFields();
  body.appendChild(wrap);
  const proofTitle = textInput('Payment proof');
  proofTitle.maxLength = 120;
  body.appendChild(field('Proof document name', proofTitle));
  const proof = el('input', 'input');
  proof.type = 'file';
  proof.accept = '.jpg,.jpeg,.png,.webp';
  body.appendChild(field('Proof image (optional)', proof));
  const error = el('p', 'error-text');
  body.appendChild(error);
  for (const input of [search, labourSelect, fields.amount,
    fields.paid_on, fields.description, proofTitle]) {
    input.addEventListener('input', () => { error.textContent = ''; });
    input.addEventListener('change', () => { error.textContent = ''; });
  }
  const actions = el('div', 'form-actions');
  const cancel = button('Cancel', 'btn', () => closeModal(backdrop));
  // Reuse an already-uploaded proof on retry (e.g. payment.create
  // failed after the upload) instead of orphaning a staged file
  // per attempt; a different file or name uploads again.
  let uploadedProof = null;
  const submit = primaryIconButton('Record payment', 'wallet', async () => {
    error.textContent = '';
    if (!labourSelect.value) {
      error.textContent = 'Select the labour first.';
      search.focus();
      return;
    }
    if (!/^\d{1,7}(\.\d{1,2})?$/.test(fields.amount.value.trim())
      || Number(fields.amount.value) <= 0) {
      error.textContent = 'Enter the amount paid (AED, up to 2 decimals).';
      fields.amount.focus();
      return;
    }
    if (!fields.paid_on.value) {
      error.textContent = 'Pick the payment date.';
      fields.paid_on.focus();
      return;
    }
    if (!fields.description.value.trim()) {
      error.textContent = 'Write a short description, e.g. Salary.';
      fields.description.focus();
      return;
    }
    if (proof.files.length && !proofTitle.value.trim()) {
      error.textContent = 'Give the proof document a name first.';
      proofTitle.focus();
      return;
    }
    submit.disabled = true;
    cancel.disabled = true;
    try {
      let proofFileId = null;
      if (proof.files.length) {
        const file = proof.files[0];
        const title = proofTitle.value.trim();
        if (!uploadedProof || uploadedProof.file !== file
          || uploadedProof.title !== title) {
          const uploaded = await api.uploadFile(
            'staged', null, 'payment_proof', file, title, null,
            (fraction) => setButtonProgress(submit, fraction));
          uploadedProof = { file, title, id: uploaded.id };
        }
        proofFileId = uploadedProof.id;
      }
      await api.request('payment.create', {
        labour_id: labourSelect.value,
        amount: fields.amount.value,
        paid_on: fields.paid_on.value,
        description: fields.description.value.trim(),
        proof_file_id: proofFileId,
      });
      toast('Payment recorded.');
      closeModal(backdrop);
      if (onDone) await onDone(labourSelect.value);
    } catch (err) {
      error.textContent = errorText(err);
      submit.disabled = false;
      cancel.disabled = false;
    }
  });
  actions.appendChild(cancel);
  actions.appendChild(submit);
  body.appendChild(actions);
  const backdrop = modal('Add payment', body,
    { hideFooter: true, wide: true });
  setOptions(labourId
    ? [{ labour_id: labourId, full_name: labourName || 'Selected labour' }]
    : []);
  loadLabour();
  return backdrop;
}


function isAdmin() {
  return api.user().role === 'admin';
}
// Permanent labour delete (admin only): fetch counts first so the
// confirm popup can say exactly what will be destroyed.
async function deleteLabour(item, onDone) {
  let record = item;
  try {
    record = await api.request('labour.get', { id: item.id });
  } catch (error) {
    toast(errorText(error));
    return;
  }
  confirmModal('Delete labour permanently',
    'Delete ' + record.full_name + ' forever? This permanently '
    + 'deletes his record, ' + (record.payment_count ?? 0)
    + ' payment(s) and ' + (record.document_count ?? 0)
    + ' document(s), including proof files. This cannot be undone. '
    + 'Use Archive instead if you only want to hide him.',
    'Delete forever', async () => {
      await withReauth(() =>
        api.request('labour.delete', { id: item.id }));
      toast('Labour deleted permanently.');
      if (onDone) onDone();
    });
}
// Permanent company delete (admin only): blocked while labour
// belongs to it; documents are deleted with the company.
function deleteCompany(company, onDone) {
  const labourTotal = company.total_labour_count
    ?? company.labour_count ?? 0;
  if (labourTotal > 0) {
    confirmModal('Cannot delete this company yet',
      company.name + ' still has ' + labourTotal + ' labour record(s). '
      + 'Delete those labour, or move them to another company first, '
      + 'then delete the company.',
      'OK', async () => {});
    return;
  }
  confirmModal('Delete company permanently',
    'Delete ' + company.name + ' forever? This permanently deletes '
    + 'the company and its ' + (company.document_count ?? 0)
    + ' document(s). This cannot be undone.',
    'Delete forever', async () => {
      try {
        await withReauth(() =>
          api.request('company.delete', { id: company.id }));
      } catch (error) {
        if (error.message === 'E_VALIDATION') {
          throw new Error('This company still has labour. Delete '
            + 'or move that labour first, then delete the company.');
        }
        throw error;
      }
      companiesCache = null;
      if (companyFilter === String(company.id)) companyFilter = '';
      toast('Company deleted permanently.');
      if (onDone) onDone();
    });
}

function labourRowActions(item) {
  const actions = el('span', 'row-actions');
  actions.appendChild(iconButton('Documents', 'folder',
    'btn btn-sm', () => {
      pendingDetailFocus = 'documents';
      navigate('labour-detail', item.id);
    }));
  if (canRecordPayment()) {
    actions.appendChild(iconButton('Add payment', 'wallet',
      'btn btn-sm btn-primary', () => addPaymentModal({
        labourId: item.id, labourName: item.full_name,
        onDone: () => toast('See Finance for the updated total.'),
      })));
  }
  actions.appendChild(button('Open', 'btn btn-sm btn-ghost',
    () => navigate('labour-detail', item.id)));
  if (isAdmin()) {
    actions.appendChild(iconButton('Delete', 'trash',
      'btn btn-sm btn-danger',
      () => deleteLabour(item, () => render())));
  }
  return actions;
}

async function pageLabour(page) {
  clear(page);
  await loadCompanies();
  const labourActions = [];
  if (['admin', 'manager'].includes(api.user().role)) {
    const addBtn = primaryIconButton('Add labour', 'plus',
      () => navigate('labour-form'));
    labourActions.push(addBtn);
  }
  labourActions.push(printButton('Print labour list', () =>
    reportOptionsModal({
      kind: 'labour_list',
      companyId: companyFilter || null,
      title: 'Print labour list',
      subtitle: companyFilter
        ? 'Labour of the selected company, with all information'
          + (canRecordPayment() ? ' and total paid per person.' : '.')
        : 'All labour, grouped by company, with all information'
          + (canRecordPayment() ? ' and total paid per person.' : '.'),
    })));
  page.appendChild(pageHead('Labour',
    'Every worker on record, with contact and site.', labourActions));
  const toolbar = el('div', 'toolbar');
  const country = textInput();
  country.placeholder = 'Country code, e.g. PK';
  country.maxLength = 2;
  const site = textInput();
  site.placeholder = 'Site (exact)';
  const countryWrap = el('div', 'grow');
  countryWrap.appendChild(field('Country', country));
  const siteWrap = el('div', 'grow');
  siteWrap.appendChild(field('Site', site));
  const companyWrap = el('div', 'grow');
  companyWrap.appendChild(companyFilterField(() => load(1)));
  toolbar.appendChild(companyWrap);
  toolbar.appendChild(countryWrap);
  toolbar.appendChild(siteWrap);
  const results = el('div');
  let loadSeq = 0;
  const load = async (pageNo = 1) => {
    const seq = ++loadSeq;
    loading(results);
    const params = addCompanyFilter({ page: pageNo });
    if (country.value.trim()) params.country = country.value.trim().toUpperCase();
    if (site.value.trim()) params.site = site.value.trim();
    const data = await api.request('labour.list', params);
    if (seq !== loadSeq) return; // a newer filter/search won
    clear(results);
    if (!data.items.length) {
      results.appendChild(el('p', 'muted', 'No labour records found.'));
      return;
    }
    const listCard = el('div', 'card');
    listCard.appendChild(cardHead('All labour',
      [pill(data.total + ' record(s)', 'sage')]));
    listCard.appendChild(table(
      ['Name', 'Company', 'Country', 'Passport', 'Contact', 'Site', ''],
      data.items.map((item) => [
        person(item.full_name, item.contact1),
        companyPill(companyNameFor(item)), pill(item.country, 'sage'),
        item.passport, item.contact1, item.site,
        labourRowActions(item),
      ])));
    results.appendChild(listCard);
    const pager = el('div', 'toolbar');
    if (pageNo > 1) pager.appendChild(button('Previous', 'btn', () => load(pageNo - 1)));
    if (pageNo * 25 < data.total) {
      pager.appendChild(button('Next', 'btn', () => load(pageNo + 1)));
    }
    results.appendChild(pager);
  };
  toolbar.appendChild(button('Filter', 'btn btn-primary', () => load(1)));
  const liveFilter = debounce(() => load(1), 300);
  country.addEventListener('input', liveFilter);
  site.addEventListener('input', liveFilter);
  const filterCard = el('div', 'card filter-card');
  toolbar.style.marginBottom = '0';
  filterCard.appendChild(toolbar);
  page.appendChild(filterCard);
  page.appendChild(results);
  await load(1);
}

function labourFormFields(record = {}, companies = []) {
  const companySelect = el('select', 'input');
  companySelect.required = true;
  const placeholder = el('option', null, 'Select company');
  placeholder.value = '';
  companySelect.appendChild(placeholder);
  for (const company of companies) {
    const option = el('option', null, company.name);
    option.value = String(company.id);
    companySelect.appendChild(option);
  }
  companySelect.value = record.company_id !== undefined
    && record.company_id !== null
    ? String(record.company_id) : companyFilter;
  const fields = {
    company_id: companySelect,
    full_name: textInput(record.full_name),
    country: textInput(record.country),
    passport: textInput(record.passport),
    eid: textInput(record.eid),
    site: textInput(record.site),
    contact1: textInput(record.contact1),
    contact2: textInput(record.contact2),
  };
  fields.contact1.type = 'tel';
  fields.contact1.autocomplete = 'tel';
  fields.contact2.type = 'tel';
  fields.country.maxLength = 2;
  fields.passport.autocomplete = 'off';
  fields.passport.spellcheck = false;
  fields.eid.autocomplete = 'off';
  fields.eid.spellcheck = false;
  const wrap = el('div', 'form-grid');
  wrap.appendChild(field('Company', fields.company_id));
  wrap.appendChild(field('Full name', fields.full_name));
  wrap.appendChild(field('Country code (2 letters)', fields.country));
  wrap.appendChild(field('Passport number', fields.passport));
  wrap.appendChild(field('EID number (optional)', fields.eid));
  wrap.appendChild(field('Site', fields.site));
  wrap.appendChild(field('Contact number', fields.contact1));
  wrap.appendChild(field('Second contact number (optional)',
    fields.contact2));
  return { wrap, fields };
}

// Optional document file input used on save forms, so documents
// can be attached while saving the record itself instead of
// only afterwards from the detail page.
function docFileInput(accept) {
  const input = el('input', 'input');
  input.type = 'file';
  input.accept = accept;
  return input;
}
async function uploadFormDocuments(ownerType, ownerId, docs,
  onStatus) {
  const failures = [];
  for (const doc of docs) {
    if (!doc.input.files.length) continue;
    try {
      if (onStatus) onStatus('Uploading ' + doc.title + '…');
      await api.uploadFile(ownerType, ownerId, doc.docType,
        doc.input.files[0], doc.title, null,
        (fraction) => {
          if (onStatus) {
            onStatus('Uploading ' + doc.title + '… '
              + Math.round(fraction * 100) + '%');
          }
        });
    } catch (error) {
      failures.push(doc.title + ': ' + errorText(error));
    }
  }
  return failures;
}

async function pageLabourForm(page, existingId = null) {
  loading(page);
  const companies = await loadCompanies(true);
  const record = existingId
    ? await api.request('labour.get', { id: existingId }) : {};
  clear(page);
  page.appendChild(pageHead(existingId ? 'Edit labour' : 'Add labour',
    'Every labour belongs to a company. Contact number is required; '
    + 'the second one is optional.'));
  const card = el('div', 'card');
  if (!companies.length) {
    card.appendChild(el('p', 'error-text',
      'Add a company first — every labour must belong to one.'));
    card.appendChild(button('Go to Companies', 'btn btn-primary',
      () => navigate('companies')));
    page.appendChild(card);
    return;
  }
  const { wrap, fields } = labourFormFields(record, companies);
  card.appendChild(wrap);
  const docInputs = [
    { docType: 'passport', title: 'Passport',
      input: docFileInput('.pdf,.jpg,.jpeg,.png,.webp') },
    { docType: 'id', title: 'ID',
      input: docFileInput('.pdf,.jpg,.jpeg,.png,.webp') },
    { docType: 'picture', title: 'Picture',
      input: docFileInput('.jpg,.jpeg,.png,.webp') },
  ];
  const docGrid = el('div', 'form-grid');
  for (const doc of docInputs) {
    docGrid.appendChild(field(
      doc.title + ' document (optional, PDF or image)',
      doc.input));
  }
  card.appendChild(el('h3', null, 'Documents'));
  card.appendChild(el('p', 'muted',
    'Attach documents now; they upload right after the record '
    + 'is saved. You can also add more later from his profile.'));
  card.appendChild(docGrid);
  const saveStatus = el('p', 'upload-status');
  card.appendChild(saveStatus);
  const submit = button(existingId ? 'Save changes' : 'Add labour',
    'btn btn-primary', async () => {
      if (!fields.company_id.value) {
        toast('Select a company first.');
        fields.company_id.focus();
        return;
      }
      submit.disabled = true;
      const params = {
        company_id: companyIdValue(fields.company_id.value),
        full_name: fields.full_name.value.trim(),
        country: fields.country.value.trim().toUpperCase(),
        passport: fields.passport.value.trim(),
        eid: fields.eid.value.trim() || null,
        site: fields.site.value.trim(),
        contact1: fields.contact1.value.trim(),
        contact2: fields.contact2.value.trim() || null,
      };
      try {
        let labourId = existingId;
        if (existingId) {
          await api.request('labour.update', { id: existingId, ...params });
          toast('Labour updated.');
        } else {
          const created = await api.request('labour.create', params);
          labourId = created.id;
          toast('Labour added.');
        }
        const failures = await uploadFormDocuments(
          'labour', labourId, docInputs,
          (text) => { saveStatus.textContent = text; });
        saveStatus.textContent = '';
        if (failures.length) {
          toast('Record saved, but document upload failed — '
            + failures.join(' ')
            + ' Retry from his profile Documents section.');
        } else if (docInputs.some((d) => d.input.files.length)) {
          toast('Documents uploaded.');
        }
        pendingDetailFocus = 'documents-new';
        navigate('labour-detail', labourId);
      } catch (error) {
        saveStatus.textContent = '';
        toast(errorText(error));
        submit.disabled = false;
      }
    });
  card.appendChild(submit);
  page.appendChild(card);
}

// In-site document viewer: the modal opens immediately with a
// loading state, then the PDF (PDF.js, scripting disabled) or
// image renders inside it on the same page - fit-to-width pages,
// zoom in/out, page navigation, watermark and a download copy.
// Works the same on phone and desktop; nothing opens externally.
async function viewFile(file) {
  const body = el('div', 'viewer');
  const toolbar = el('div', 'viewer-toolbar');
  const stage = el('div', 'viewer-stage');
  const status = el('p', 'viewer-status', 'Loading document…');
  stage.appendChild(status);
  body.appendChild(toolbar);
  body.appendChild(stage);
  body.appendChild(el('p', 'watermark',
    api.user().username + ' · ' + new Date().toLocaleString()));
  body.appendChild(el('p', 'muted viewer-note',
    'Downloaded copies are not encrypted. Keep them safe.'));
  let pdfDoc = null;
  let pdfTask = null;
  let objectUrl = null;
  const backdrop = modal(file.title || 'Document', body, {
    wide: true,
    hideFooter: true,
    onClose: () => {
      if (pdfTask) pdfTask.destroy().catch(() => {});
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    },
  });
  backdrop.querySelector('.modal').classList.add('modal-viewer');
  try {
    const { metadata, blob } = await api.downloadFile(file.id);
    if (!backdrop.isConnected) return;
    objectUrl = URL.createObjectURL(blob);
    const download = el('a', 'btn btn-sm viewer-download');
    download.href = objectUrl;
    download.download = metadata.title || 'document';
    download.appendChild(icon('download'));
    download.appendChild(el('span', null, 'Download copy'));
    const openTab = el('a', 'btn btn-sm viewer-download');
    openTab.href = objectUrl;
    openTab.target = '_blank';
    openTab.rel = 'noopener';
    openTab.appendChild(icon('eye'));
    openTab.appendChild(el('span', null, 'Open in new tab'));
    if (metadata.mime.startsWith('image/')) {
      toolbar.appendChild(openTab);
      toolbar.appendChild(download);
      clear(stage);
      const img = el('img', 'viewer-img');
      img.alt = metadata.title;
      img.addEventListener('error', () => {
        clear(stage);
        stage.appendChild(el('p', 'viewer-status error-text',
          'This image could not be displayed in the page. '
          + 'Use Open in new tab or Download copy.'));
      });
      img.src = objectUrl;
      stage.appendChild(img);
      return;
    }
    if (metadata.mime !== 'application/pdf') {
      toolbar.appendChild(openTab);
      toolbar.appendChild(download);
      status.textContent = 'Preview is not available for this '
        + 'file type. Use Download copy.';
      return;
    }
    toolbar.appendChild(openTab);
    toolbar.appendChild(download);
    const pdfjs = await import('./vendor/pdf.3a88402882cf.js');
    pdfjs.GlobalWorkerOptions.workerSrc =
      new URL('./vendor/pdf.worker.1e64c8240e54.js', import.meta.url).href;
    pdfTask = pdfjs.getDocument({
      data: await blob.arrayBuffer(),
      enableScripting: false,
      isEvalSupported: false,
    });
    pdfDoc = await pdfTask.promise;
    if (!backdrop.isConnected) return;
    let zoom = 1;
    let currentPage = 1;
    let renderToken = 0;
    const pageLabel = el('span', 'viewer-page-label',
      'Page 1 of ' + pdfDoc.numPages);
    const zoomLabel = el('span', 'viewer-zoom-label', '100%');
    const pagesWrap = el('div', 'viewer-pages');
    const renderPages = async () => {
      const token = ++renderToken;
      clear(pagesWrap);
      const stageWidth = Math.max(280,
        stage.clientWidth - 24);
      for (let pageNo = 1; pageNo <= pdfDoc.numPages; pageNo++) {
        if (token !== renderToken || !backdrop.isConnected) return;
        const pdfPage = await pdfDoc.getPage(pageNo);
        const base = pdfPage.getViewport({ scale: 1 });
        const fit = stageWidth / base.width;
        const dpr = Math.min(2, window.devicePixelRatio || 1);
        const viewport = pdfPage.getViewport({
          scale: fit * zoom * dpr,
        });
        const wrap = el('div', 'viewer-page');
        wrap.dataset.page = String(pageNo);
        const canvas = el('canvas');
        canvas.width = Math.floor(viewport.width);
        canvas.height = Math.floor(viewport.height);
        canvas.style.width = Math.floor(base.width * fit * zoom)
          + 'px';
        canvas.setAttribute('role', 'img');
        canvas.setAttribute('aria-label',
          'Page ' + pageNo + ' of ' + pdfDoc.numPages);
        wrap.appendChild(canvas);
        pagesWrap.appendChild(wrap);
        await pdfPage.render({
          canvasContext: canvas.getContext('2d'),
          viewport,
        }).promise;
        if (pageNo === 1 && status.isConnected) status.remove();
      }
    };
    const gotoPage = (pageNo) => {
      currentPage = Math.min(pdfDoc.numPages,
        Math.max(1, pageNo));
      pageLabel.textContent = 'Page ' + currentPage
        + ' of ' + pdfDoc.numPages;
      const target = pagesWrap.querySelector(
        '[data-page="' + currentPage + '"]');
      if (target) {
        stage.scrollTo({
          top: target.offsetTop - stage.offsetTop - 8,
          behavior: 'smooth',
        });
      }
    };
    stage.addEventListener('scroll', () => {
      const mid = stage.scrollTop + stage.clientHeight / 3;
      let found = currentPage;
      for (const node of pagesWrap.children) {
        if (node.offsetTop - stage.offsetTop <= mid) {
          found = Number(node.dataset.page);
        }
      }
      if (found !== currentPage) {
        currentPage = found;
        pageLabel.textContent = 'Page ' + currentPage
          + ' of ' + pdfDoc.numPages;
      }
    }, { passive: true });
    toolbar.appendChild(iconButton('Prev', 'chevLeft',
      'btn btn-sm', () => gotoPage(currentPage - 1)));
    toolbar.appendChild(pageLabel);
    toolbar.appendChild(iconButton('Next', 'chevRight',
      'btn btn-sm', () => gotoPage(currentPage + 1)));
    toolbar.appendChild(iconButton('Zoom out', 'minus',
      'btn btn-sm', async () => {
        zoom = Math.max(0.5, Math.round((zoom - 0.25) * 100) / 100);
        zoomLabel.textContent = Math.round(zoom * 100) + '%';
        await renderPages();
      }));
    toolbar.appendChild(zoomLabel);
    toolbar.appendChild(iconButton('Zoom in', 'plus',
      'btn btn-sm', async () => {
        zoom = Math.min(3, Math.round((zoom + 0.25) * 100) / 100);
        zoomLabel.textContent = Math.round(zoom * 100) + '%';
        await renderPages();
      }));
    clear(stage);
    stage.appendChild(pagesWrap);
    await renderPages();
  } catch (error) {
    if (!backdrop.isConnected) return;
    // Never strand the user on a raw module/network error: if
    // the bytes downloaded, Download copy / Open in new tab in
    // the toolbar still work even if in-page rendering failed.
    status.textContent = objectUrl
      ? 'In-page preview could not load. Use Open in new tab '
        + 'or Download copy above.'
      : 'Could not display this document. ' + errorText(error);
    status.classList.add('error-text');
    if (!stage.contains(status)) stage.appendChild(status);
  }
}

const DOC_LABELS = {
  passport: 'Passport', id: 'ID', picture: 'Picture',
  payment_proof: 'Payment proof', ejari: 'Ejari',
  trade_licence: 'Trade licence', other: 'Document',
};
const DOC_ICONS = {
  passport: ['idCard', 'chip-peach'], id: ['idCard', 'chip-plum'],
  picture: ['image', 'chip-sage'], ejari: ['scroll', 'chip-sage'],
  trade_licence: ['building', 'chip-peach'], other: ['file', 'chip-rose'],
  payment_proof: ['wallet', 'chip-sage'],
};
function expiryBadge(file) {
  if (!file.expires_on) return null;
  const days = Math.ceil(
    (new Date(file.expires_on) - new Date()) / 86400000);
  if (days < 0) return pill('Expired ' + file.expires_on, 'danger');
  if (days <= 60) {
    return pill('Expires in ' + days + 'd · ' + file.expires_on, 'warn');
  }
  return pill('Valid to ' + file.expires_on, 'ok');
}
// One document as a box card: icon chip, title, type pill, expiry
// badge, view / delete actions.
function documentCard(file, canDelete, onChanged) {
  const card = el('article', 'doc-card');
  const [iconName, chip] = DOC_ICONS[file.doc_type] || DOC_ICONS.other;
  const top = el('div', 'doc-card-top');
  const chipNode = el('span', 'stat-chip ' + chip);
  chipNode.appendChild(icon(iconName));
  top.appendChild(chipNode);
  top.appendChild(pill(DOC_LABELS[file.doc_type] || file.doc_type, 'sage'));
  card.appendChild(top);
  card.appendChild(el('h3', null, file.title));
  const meta = el('div', 'doc-meta');
  if (file.file_missing) {
    meta.appendChild(pill('Missing file', 'danger'));
  }
  const badge = expiryBadge(file);
  if (badge) meta.appendChild(badge);
  if (file.created_at) {
    meta.appendChild(el('span', null,
      'Added ' + String(file.created_at).slice(0, 10)));
  }
  if (meta.children.length) card.appendChild(meta);
  const actions = el('div', 'doc-actions');
  if (file.file_missing) {
    if (canDelete) {
      actions.appendChild(iconButton('Re-upload', 'upload',
        'btn btn-sm btn-primary', () => reuploadDocumentModal(file, onChanged)));
    }
  } else {
    actions.appendChild(iconButton('View', 'eye', 'btn btn-sm', () =>
      viewFile(file).catch((e) => toast(errorText(e)))));
  }
  if (canDelete) {
    actions.appendChild(iconButton('Delete', 'trash',
      'btn btn-sm btn-danger', () => {
        confirmModal('Delete document',
          'Delete ' + file.title + '?', 'Delete', async () => {
            await withReauth(() =>
              api.request('file.delete', { id: file.id }));
            toast('Deleted.');
            onChanged();
          });
      }));
  }
  card.appendChild(actions);
  return card;
}
function addTile(title, subtitle, onClick) {
  const tile = el('button', 'add-tile');
  tile.type = 'button';
  const iconWrap = el('span', 'add-tile-icon');
  iconWrap.appendChild(icon('plus'));
  tile.appendChild(iconWrap);
  tile.appendChild(el('strong', null, title));
  if (subtitle) tile.appendChild(el('span', null, subtitle));
  return guardClick(tile, onClick);
}
// Grid of document box cards plus a dashed add tile (when editable).
function documentsGrid(files, { canEdit, onAdd, onChanged, emptyText }) {
  const grid = el('div', 'doc-grid');
  for (const file of files) {
    grid.appendChild(documentCard(file, canEdit, onChanged));
  }
  if (canEdit) {
    grid.appendChild(addTile('Add new document',
      'PDF or image, with a name', onAdd));
  }
  if (!files.length && !canEdit) {
    return el('p', 'muted', emptyText || 'No documents yet.');
  }
  return grid;
}
// Re-upload a missing stored file into its existing record. The
// backend preserves owner, type, title and expiry.
function reuploadDocumentModal(file, onDone) {
  const body = el('div');
  body.appendChild(el('p', 'muted',
    'The database record for "' + file.title + '" is still saved, '
    + 'but its stored file is missing. Choose the document again; '
    + 'it will be attached to this same record.'));
  const input = el('input', 'input');
  input.type = 'file';
  input.accept = file.doc_type === 'picture'
    || file.doc_type === 'payment_proof'
    ? '.jpg,.jpeg,.png,.webp' : '.pdf,.jpg,.jpeg,.png,.webp';
  body.appendChild(field('File', input));
  const chosen = el('p', 'file-chosen');
  input.addEventListener('change', () => {
    chosen.textContent = input.files.length
      ? input.files[0].name + ' ('
        + Math.max(1, Math.round(input.files[0].size / 1024)) + ' KB)'
      : '';
  });
  body.appendChild(chosen);
  const error = el('p', 'error-text');
  body.appendChild(error);
  const actions = el('div', 'form-actions');
  const cancel = button('Cancel', 'btn', () => closeModal(backdrop));
  const submit = el('button', 'btn btn-primary');
  submit.type = 'button';
  submit.appendChild(icon('upload'));
  submit.appendChild(el('span', null, 'Re-upload file'));
  guardClick(submit, async () => {
    error.textContent = '';
    if (!input.files.length) {
      error.textContent = 'Choose a file first.';
      input.focus();
      return;
    }
    submit.disabled = true;
    cancel.disabled = true;
    try {
      await api.uploadFile('labour', null, file.doc_type,
        input.files[0], file.title, file.expires_on || null,
        (fraction) => setButtonProgress(submit, fraction), file.id);
      toast('Document re-uploaded.');
      closeModal(backdrop);
      onDone();
    } catch (err) {
      error.textContent = errorText(err);
      submit.disabled = false;
      cancel.disabled = false;
    }
  });
  actions.appendChild(cancel);
  actions.appendChild(submit);
  body.appendChild(actions);
  const backdrop = modal('Re-upload missing file', body,
    { hideFooter: true });
  return backdrop;
}
// Popup upload form shared by company and labour documents.
// types: [[value, label], ...]; showExpiry adds the expiry date.
function uploadDocumentModal({ title, ownerType, ownerId, types,
  showExpiry = false, onDone }) {
  const body = el('div');
  const docType = selectInput(types, types[0][0]);
  const docTitle = textInput(DOC_LABELS[types[0][0]] || 'Document');
  docTitle.maxLength = 120;
  let titleTouched = false;
  docTitle.addEventListener('input', () => { titleTouched = true; });
  const expires = textInput('', 'date');
  const input = el('input', 'input');
  input.type = 'file';
  const setAccept = () => {
    input.accept = docType.value === 'picture'
      ? '.jpg,.jpeg,.png,.webp' : '.pdf,.jpg,.jpeg,.png,.webp';
  };
  setAccept();
  docType.addEventListener('change', () => {
    if (!titleTouched) {
      docTitle.value = DOC_LABELS[docType.value] || 'Document';
    }
    setAccept();
  });
  const chosen = el('p', 'file-chosen');
  input.addEventListener('change', () => {
    chosen.textContent = input.files.length
      ? input.files[0].name + ' ('
        + Math.max(1, Math.round(input.files[0].size / 1024)) + ' KB)'
      : '';
  });
  const grid = el('div', 'form-grid');
  grid.appendChild(field('Document type', docType));
  grid.appendChild(field('Document name', docTitle));
  if (showExpiry) {
    grid.appendChild(field('Expiry date (optional)', expires));
  }
  body.appendChild(grid);
  body.appendChild(field('File', input));
  body.appendChild(chosen);
  const state = el('div', 'upload-state');
  state.hidden = true;
  const status = el('p', 'upload-status', 'Preparing…');
  const progress = el('div', 'progress');
  progress.setAttribute('role', 'progressbar');
  progress.setAttribute('aria-label', 'Upload progress');
  const bar = el('div', 'progress-bar is-indeterminate');
  progress.appendChild(bar);
  state.appendChild(status);
  state.appendChild(progress);
  body.appendChild(state);
  const error = el('p', 'error-text');
  body.appendChild(error);
  const actions = el('div', 'form-actions');
  const cancel = button('Cancel', 'btn', () => closeModal(backdrop));
  const submit = el('button', 'btn btn-primary');
  submit.type = 'button';
  submit.appendChild(icon('upload'));
  submit.appendChild(el('span', null, 'Upload document'));
  guardClick(submit, async () => {
    error.textContent = '';
    if (!docTitle.value.trim()) {
      error.textContent = 'Give the document a name first.';
      docTitle.focus();
      return;
    }
    if (!input.files.length) {
      error.textContent = 'Choose a file first.';
      input.focus();
      return;
    }
    submit.disabled = true;
    cancel.disabled = true;
    state.hidden = false;
    status.textContent = 'Preparing…';
    bar.className = 'progress-bar is-indeterminate';
    try {
      await api.uploadFile(ownerType, ownerId, docType.value,
        input.files[0], docTitle.value.trim(),
        showExpiry ? (expires.value || null) : null,
        (fraction) => {
          setButtonProgress(submit, fraction);
          bar.className = 'progress-bar';
          bar.style.width = Math.round(fraction * 100) + '%';
          status.textContent = fraction >= 1
            ? 'Finishing…' : 'Uploading… ' + Math.round(fraction * 100) + '%';
        });
      toast('Document uploaded.');
      closeModal(backdrop);
      onDone();
    } catch (err) {
      error.textContent = errorText(err);
      status.textContent = 'Upload failed. You can try again.';
      bar.className = 'progress-bar';
      bar.style.width = '0';
      submit.disabled = false;
      cancel.disabled = false;
    }
  });
  actions.appendChild(cancel);
  actions.appendChild(submit);
  body.appendChild(actions);
  const backdrop = modal(title, body, { hideFooter: true });
  return backdrop;
}

async function pageLabourDetail(page, id) {
  // Capture and clear immediately: if this load fails or the user
  // navigates away, a stale flag must not scroll/highlight (or show
  // the new-labour banner on) some later labour's detail page.
  const detailFocus = pendingDetailFocus;
  pendingDetailFocus = null;
  loading(page);
  await loadCompanies();
  const record = await api.request('labour.get', { id });
  clear(page);
  const info = el('div', 'card');
  const profileHead = el('div', 'profile-head');
  profileHead.appendChild(avatar(record.full_name));
  const profileText = el('div');
  profileText.appendChild(el('h1', null, record.full_name));
  const meta = el('div', 'profile-meta');
  meta.appendChild(companyPill(companyNameFor(record)));
  meta.appendChild(pill(record.country, 'sage'));
  if (record.site) meta.appendChild(pill(record.site, 'peach'));
  meta.appendChild(pill(record.contact1, 'plum'));
  profileText.appendChild(meta);
  profileHead.appendChild(profileText);
  info.appendChild(profileHead);
  const infoGrid = el('div', 'info-grid');
  for (const [label, value] of [
    ['Company', companyNameFor(record)],
    ['Country', record.country], ['Passport', record.passport],
    ['EID', record.eid], ['Site', record.site],
    ['Contact number', record.contact1],
    ['Second contact', record.contact2],
  ]) {
    const item = el('div', 'info-item');
    item.appendChild(el('div', 'info-label', label));
    item.appendChild(el('div', 'info-value', value || '—'));
    infoGrid.appendChild(item);
  }
  info.appendChild(infoGrid);
  if (canRecordPayment()) {
    info.appendChild(printButton('Print statement', () =>
      reportOptionsModal({
        kind: 'statement', labourId: id,
        title: 'Print payment statement',
        subtitle: record.full_name
          + ' — profile, documents and every payment in detail.',
      })));
  }
  if (['admin', 'manager'].includes(api.user().role)) {
    info.appendChild(button('Edit', 'btn',
      () => navigate('labour-form', id)));
    info.appendChild(button('Archive', 'btn btn-danger', () => {
      confirmModal('Archive labour',
        'Archive ' + record.full_name + '? The record is hidden, not deleted.',
        'Archive', async () => {
          await api.request('labour.archive', { id });
          toast('Archived.');
          navigate('labour');
        });
    }));
    if (isAdmin()) {
      info.appendChild(iconButton('Delete permanently', 'trash',
        'btn btn-danger',
        () => deleteLabour(record, () => navigate('labour'))));
    }
  }
  page.appendChild(info);

  const docsCard = el('div', 'card');
  docsCard.id = 'labour-documents';
  const canEditDocsEarly = canEditLabourDocs();
  const openUpload = () => uploadDocumentModal({
    title: 'Upload labour document',
    ownerType: 'labour',
    ownerId: id,
    types: [['passport', 'Passport'], ['id', 'ID'],
      ['picture', 'Picture'], ['other', 'Other']],
    onDone: loadDocs,
  });
  docsCard.appendChild(cardHead('Documents',
    canEditDocsEarly
      ? [primaryIconButton('Upload document', 'upload', openUpload)]
      : []));
  if (detailFocus === 'documents-new' && canEditDocsEarly) {
    const banner = el('div', 'doc-prompt');
    banner.appendChild(el('strong', null,
      'Labour added. Upload his passport, ID and picture now.'));
    banner.appendChild(primaryIconButton('Upload document', 'upload',
      openUpload));
    docsCard.appendChild(banner);
  }
  const docSearch = textInput();
  docSearch.placeholder = 'Search document names';
  const docToolbar = el('div', 'toolbar');
  const docSearchWrap = el('div', 'grow');
  docSearchWrap.appendChild(field('Search documents', docSearch));
  docToolbar.appendChild(docSearchWrap);
  docsCard.appendChild(docToolbar);
  const docsBody = el('div');
  docsCard.appendChild(docsBody);
  page.appendChild(docsCard);
  const canEditDocs = canEditLabourDocs();
  let docsSeq = 0;
  const loadDocs = async () => {
    const seq = ++docsSeq;
    if (!canViewLabourDocs()) {
      clear(docsBody);
      docsBody.appendChild(el('p', 'muted',
        'Labour documents are visible to admin, manager and '
        + 'viewer roles.'));
      return;
    }
    loading(docsBody);
    const params = { owner_type: 'labour', owner_id: id };
    if (docSearch.value.trim()) params.search = docSearch.value.trim();
    const data = await api.request('file.list', params);
    if (seq !== docsSeq) return;
    clear(docsBody);
    if (!docSearch.value.trim()) {
      const statusRow = el('div', 'doc-status-row');
      for (const docType of ['passport', 'id', 'picture']) {
        const have = data.items.some(
          (f) => f.doc_type === docType && !f.file_missing);
        const missingFile = data.items.some(
          (f) => f.doc_type === docType && f.file_missing);
        statusRow.appendChild(pill(
          DOC_LABELS[docType] + (have ? ' uploaded'
            : missingFile ? ' missing file' : ' missing'),
          have ? 'ok' : 'warn'));
      }
      docsBody.appendChild(statusRow);
    }
    docsBody.appendChild(documentsGrid(data.items, {
      canEdit: canEditDocs,
      emptyText: docSearch.value.trim()
        ? 'No documents match that search.' : 'No documents yet.',
      onChanged: loadDocs,
      onAdd: openUpload,
    }));
  };
  docToolbar.appendChild(button('Search', 'btn', loadDocs));
  await loadDocs();
  if (detailFocus) {
    docsCard.classList.add('card-highlight');
    docsCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  if (['admin', 'manager', 'accountant'].includes(api.user().role)) {
    const payCard = el('div', 'card');
    payCard.appendChild(cardHead('Finance'));
    const finance = await api.request('payment.finance',
      { search: record.passport, page: 1 });
    const mine = finance.items.find((i) => i.labour_id === id);
    const totalCard = el('div', 'card stat-card highlight-card');
    totalCard.appendChild(el('p', 'stat-label', 'Total paid to '
      + record.full_name + ' (AED)'));
    totalCard.appendChild(el('p', 'stat-value',
      mine ? mine.total_paid_aed : '0.00'));
    totalCard.appendChild(el('p', 'stat-note',
      (mine ? mine.payment_count : 0) + ' payment(s)'
      + (mine && mine.last_payment_date
        ? ' · last on ' + mine.last_payment_date : '')));
    payCard.appendChild(totalCard);
    const data = await api.request('payment.list', { labour_id: id });
    payCard.appendChild(data.items.length
      ? table(['Date', 'Amount (AED)', 'Description', 'Status'],
        data.items.map((p) => [p.paid_on, p.amount_aed, p.description, statusPill(p.status)]))
      : el('p', 'muted', 'No payments yet.'));
    const payActions = el('div', 'form-actions pay-actions');
    if (canRecordPayment()) {
      payActions.appendChild(primaryIconButton('Add payment', 'wallet',
        () => addPaymentModal({
          labourId: id, labourName: record.full_name,
          onDone: () => render(),
        })));
    }
    payActions.appendChild(button('Open finance page', 'btn',
      () => navigate('finance-detail', id)));
    payCard.appendChild(payActions);
    page.appendChild(payCard);
  }
}

// ---------------- Finance ----------------

function financeRowActions(item, onDone) {
  const actions = el('span', 'row-actions');
  if (canRecordPayment()) {
    actions.appendChild(iconButton('Add payment', 'wallet',
      'btn btn-sm btn-primary', () => addPaymentModal({
        labourId: item.labour_id, labourName: item.full_name,
        onDone,
      })));
  }
  actions.appendChild(button('Open', 'btn btn-sm btn-ghost',
    () => navigate('finance-detail', item.labour_id)));
  return actions;
}

async function pageFinance(page) {
  clear(page);
  await loadCompanies();
  const financeActions = canRecordPayment()
    ? [printButton('Print combined report', () =>
        reportOptionsModal({
          kind: 'combined',
          companyId: companyFilter || null,
          title: 'Print combined report',
          subtitle: companyFilter
            ? 'Selected company: every labour with full payment '
              + 'details, subtotal and grand total.'
            : 'All companies: every labour with full payment '
              + 'details, company subtotals and grand total.',
        })),
      primaryIconButton('Add payment', 'plus', () =>
        addPaymentModal({ onDone: () => load(1) }))]
    : [];
  page.appendChild(pageHead('Finance',
    'Every labour with the total paid to him. Use Add payment to '
    + 'record a payment, or open a person for his full history.',
    financeActions));
  const search = textInput();
  search.placeholder = 'Name, contact, passport or site';
  const toolbar = el('div', 'toolbar');
  const searchWrap = el('div', 'grow');
  searchWrap.appendChild(field('Search labour', search));
  const companyWrap = el('div', 'grow');
  companyWrap.appendChild(companyFilterField(() => load(1)));
  toolbar.appendChild(companyWrap);
  toolbar.appendChild(searchWrap);
  const results = el('div');
  let loadSeq = 0;
  const load = async (pageNo = 1) => {
    const seq = ++loadSeq;
    loading(results);
    const params = addCompanyFilter({ page: pageNo });
    if (search.value.trim()) params.search = search.value.trim();
    const data = await api.request('payment.finance', params);
    if (seq !== loadSeq) return;
    clear(results);
    const grand = statCard({
      label: 'Total paid to all labour (AED)', value: data.grand_total_aed,
      chip: 'sage', iconName: 'wallet', highlight: true,
      note: data.total + ' labour in this list',
    });
    results.appendChild(grand);
    if (!data.items.length) {
      results.appendChild(el('p', 'muted', 'No labour found.'));
      return;
    }
    const listCard = el('div', 'card');
    listCard.appendChild(cardHead('Finance by labour',
      [pill(data.total + ' labour', 'peach')]));
    listCard.appendChild(table(
      ['Name', 'Company', 'Contact', 'Site', 'Total paid (AED)',
        'Payments', 'Last payment', ''],
      data.items.map((item) => [
        person(item.full_name, item.site),
        companyPill(companyNameFor(item)), item.contact1, item.site,
        item.total_paid_aed, item.payment_count,
        item.last_payment_date,
        financeRowActions(item, () => load(pageNo)),
      ])));
    results.appendChild(listCard);
    const pager = el('div', 'toolbar');
    if (pageNo > 1) {
      pager.appendChild(button('Previous', 'btn', () => load(pageNo - 1)));
    }
    if (pageNo * 25 < data.total) {
      pager.appendChild(button('Next', 'btn', () => load(pageNo + 1)));
    }
    results.appendChild(pager);
  };
  toolbar.appendChild(button('Search', 'btn btn-primary', () => load(1)));
  search.addEventListener('input', debounce(() => load(1), 300));
  const filterCard = el('div', 'card filter-card');
  toolbar.style.marginBottom = '0';
  filterCard.appendChild(toolbar);
  page.appendChild(filterCard);
  page.appendChild(results);
  await load(1);
}

function localToday() {
  // Local calendar date, not UTC: in Dubai (UTC+4) the UTC date is
  // still yesterday for the first hours after midnight.
  const now = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return now.getFullYear() + '-' + pad(now.getMonth() + 1)
    + '-' + pad(now.getDate());
}
function paymentFormFields(payment = {}) {
  const fields = {
    amount: textInput(
      payment.amount_fils !== undefined
        ? (payment.amount_fils / 100).toFixed(2) : '', 'number'),
    paid_on: textInput(payment.paid_on || localToday(), 'date'),
    description: textInput(payment.description || ''),
  };
  fields.amount.step = '0.01';
  fields.amount.min = '0.01';
  fields.paid_on.max = localToday();
  const wrap = el('div', 'form-grid');
  wrap.appendChild(field('Amount (AED)', fields.amount));
  wrap.appendChild(field('Date', fields.paid_on));
  wrap.appendChild(field('Description', fields.description));
  return { wrap, fields };
}

async function pageFinanceDetail(page, labourId) {
  loading(page);
  await loadCompanies();
  const record = await api.request('labour.get', { id: labourId });
  clear(page);
  const detailTop = el('div', 'detail-top-actions');
  detailTop.appendChild(button('← All finance', 'btn btn-ghost',
    () => navigate('finance')));
  if (canRecordPayment()) {
    detailTop.appendChild(printButton('Print statement', () =>
      reportOptionsModal({
        kind: 'statement', labourId,
        title: 'Print payment statement',
        subtitle: record.full_name
          + ' — profile, documents and every payment in detail.',
      })));
    detailTop.appendChild(primaryIconButton('Add payment', 'plus',
      () => addPaymentModal({
        labourId, labourName: record.full_name,
        onDone: () => loadAll(1),
      })));
  }
  page.appendChild(detailTop);
  const profileCard = el('div', 'card');
  const profileHead = el('div', 'profile-head');
  profileHead.appendChild(avatar(record.full_name));
  const profileText = el('div');
  profileText.appendChild(el('h1', null, record.full_name));
  const meta = el('div', 'profile-meta');
  meta.appendChild(companyPill(companyNameFor(record)));
  meta.appendChild(pill(record.contact1, 'plum'));
  if (record.site) meta.appendChild(pill(record.site, 'peach'));
  meta.appendChild(pill(record.passport, 'sage'));
  profileText.appendChild(meta);
  profileHead.appendChild(profileText);
  profileCard.appendChild(profileHead);
  page.appendChild(profileCard);

  const totalCard = el('div', 'card stat-card stat-peach');
  const historyCard = el('div', 'card');
  historyCard.appendChild(cardHead('Payment history'));
  const historyBody = el('div');
  historyCard.appendChild(historyBody);

  const loadAll = async (pageNo = 1) => {
    const finance = await api.request('payment.finance',
      { search: record.passport, page: 1 });
    const mine = finance.items.find((i) => i.labour_id === labourId);
    clear(totalCard);
    const totalTop = el('div', 'stat-top');
    const totalChip = el('span', 'stat-chip chip-sage');
    totalChip.appendChild(icon('wallet'));
    totalTop.appendChild(totalChip);
    totalTop.appendChild(el('span', 'stat-label',
      'Total paid to ' + record.full_name + ' (AED)'));
    totalCard.appendChild(totalTop);
    totalCard.appendChild(el('p', 'stat-value',
      mine ? mine.total_paid_aed : '0.00'));
    totalCard.appendChild(el('p', 'muted',
      (mine ? mine.payment_count : 0) + ' payment(s)'
      + (mine && mine.last_payment_date
        ? ' · last payment ' + mine.last_payment_date : '')));

    loading(historyBody);
    const data = await api.request('payment.list',
      { labour_id: labourId, page: pageNo });
    clear(historyBody);
    if (!data.items.length) {
      historyBody.appendChild(el('p', 'muted', 'No payments yet.'));
      return;
    }
    historyBody.appendChild(table(
      ['Date', 'Amount (AED)', 'Description', 'Status', ''],
      data.items.map((p) => {
        const actions = el('span', 'row-actions');
        actions.appendChild(button('View', 'btn', async () => {
          try {
            const detail = await api.request('payment.get', { id: p.id });
            const body = el('div');
            body.appendChild(table(['Field', 'Value'], [
              ['Labour', record.full_name],
              ['Amount (AED)', detail.amount_aed],
              ['Date', detail.paid_on],
              ['Description', detail.description],
              ['Status', detail.status],
              ['Void reason', detail.void_reason],
              ['Recorded', detail.created_at],
              ['Last edited', detail.updated_at],
            ]));
            if (detail.proof_file_id && detail.proof_file_missing) {
              body.appendChild(pill('Missing file', 'danger'));
              if (canRecordPayment()) {
                body.appendChild(button('Re-upload proof',
                  'btn btn-primary', () => reuploadDocumentModal({
                    id: detail.proof_file_id,
                    doc_type: 'payment_proof',
                    title: 'Payment proof',
                    expires_on: null,
                    file_missing: true,
                  }, () => loadAll(pageNo))));
              }
            } else if (detail.proof_file_id) {
              body.appendChild(button('View proof', 'btn', () =>
                viewFile({ id: detail.proof_file_id })
                  .catch((e) => toast(errorText(e)))));
            }
            modal('Payment detail', body);
          } catch (error) {
            toast(errorText(error));
          }
        }));
        if (p.status === 'posted') {
          actions.appendChild(button('Edit', 'btn', () => {
            const { wrap, fields } = paymentFormFields(p);
            const body = el('div');
            body.appendChild(wrap);
            const save = button('Save changes', 'btn btn-primary',
              async () => {
                save.disabled = true;
                try {
                  await api.request('payment.update', {
                    id: p.id,
                    amount: fields.amount.value,
                    paid_on: fields.paid_on.value,
                    description: fields.description.value.trim(),
                  });
                  toast('Payment updated.');
                  closeModal(backdrop);
                  loadAll(pageNo);
                } catch (error) {
                  toast(errorText(error));
                  save.disabled = false;
                }
              });
            body.appendChild(save);
            const backdrop = modal('Edit payment', body);
          }));
          if (api.user().role === 'admin') {
            actions.appendChild(button('Void', 'btn', () => {
              const body = el('div');
              const reason = textInput();
              body.appendChild(el('p', 'muted',
                'Void keeps the payment visible as voided with a '
                + 'reason. Delete removes it from lists and totals.'));
              body.appendChild(field('Reason', reason));
              body.appendChild(button('Void payment', 'btn btn-danger',
                async () => {
                  try {
                    await withReauth(() => api.request('payment.void',
                      { id: p.id, reason: reason.value.trim() }));
                    toast('Payment voided.');
                    closeModal(backdrop);
                    loadAll(pageNo);
                  } catch (error) {
                    toast(errorText(error));
                  }
                }));
              const backdrop = modal('Void payment', body);
            }));
            actions.appendChild(button('Delete', 'btn btn-danger', () => {
              confirmModal('Delete payment',
                'Delete this AED ' + p.amount_aed + ' payment from '
                + p.paid_on + '? It leaves lists and totals; the '
                + 'audit log keeps the record.',
                'Delete', async () => {
                  await withReauth(() =>
                    api.request('payment.delete', { id: p.id }));
                  toast('Payment deleted.');
                  loadAll(pageNo);
                });
            }));
          }
        }
        return [p.paid_on, p.amount_aed, p.description,
          statusPill(p.status), actions];
      })));
    const pager = el('div', 'toolbar');
    if (pageNo > 1) {
      pager.appendChild(button('Previous', 'btn',
        () => loadAll(pageNo - 1)));
    }
    if (pageNo * 25 < data.total) {
      pager.appendChild(button('Next', 'btn',
        () => loadAll(pageNo + 1)));
    }
    historyBody.appendChild(pager);
  };

  const formCard = el('div', 'card');
  formCard.appendChild(cardHead('Add payment'));
  const { wrap, fields } = paymentFormFields();
  formCard.appendChild(wrap);
  const proofTitle = textInput('Payment proof');
  proofTitle.maxLength = 120;
  formCard.appendChild(field('Proof document name', proofTitle));
  const proof = el('input', 'input');
  proof.type = 'file';
  proof.accept = '.jpg,.jpeg,.png,.webp';
  formCard.appendChild(field('Proof image (optional)', proof));
  const submit = button('Record payment', 'btn btn-primary', async () => {
    if (!/^\d{1,7}(\.\d{1,2})?$/.test(fields.amount.value.trim())
      || Number(fields.amount.value) <= 0) {
      toast('Enter the amount paid (AED, up to 2 decimals).');
      fields.amount.focus();
      return;
    }
    if (!fields.description.value.trim()) {
      toast('Write a short description, e.g. Salary.');
      fields.description.focus();
      return;
    }
    submit.disabled = true;
    try {
      let proofFileId = null;
      if (proof.files.length) {
        if (!proofTitle.value.trim()) {
          toast('Give the proof document a name first.');
          return;
        }
        const uploaded = await api.uploadFile(
          'staged', null, 'payment_proof', proof.files[0],
          proofTitle.value.trim());
        proofFileId = uploaded.id;
      }
      await api.request('payment.create', {
        labour_id: labourId,
        amount: fields.amount.value,
        paid_on: fields.paid_on.value,
        description: fields.description.value.trim(),
        proof_file_id: proofFileId,
      });
      toast('Payment recorded.');
      fields.amount.value = '';
      fields.description.value = '';
      proof.value = '';
      await loadAll(1);
    } catch (error) {
      toast(errorText(error));
    } finally {
      submit.disabled = false;
    }
  });
  formCard.appendChild(submit);

  page.appendChild(totalCard);
  page.appendChild(formCard);
  page.appendChild(historyCard);
  await loadAll(1);
}

// ---------------- Print reports ----------------
// Print buttons open a small options popup (optional payment date
// range), fetch one report.generate payload, then show a screen
// preview in the dashboard design language. Print / Save PDF uses
// window.print with print CSS that shows only the report sheet,
// always on a light background, even in dark mode.

function printButton(label, onClick, primary = false) {
  return iconButton(label, 'printer',
    primary ? 'btn btn-primary' : 'btn', onClick);
}
function reportOptionsModal({ kind, companyId = null, labourId = null,
  title, subtitle }) {
  const body = el('div');
  if (subtitle) body.appendChild(el('p', 'muted', subtitle));
  const from = textInput('', 'date');
  const to = textInput('', 'date');
  from.max = localToday();
  to.max = localToday();
  const grid = el('div', 'form-grid');
  grid.appendChild(field('Payments from (optional)', from));
  grid.appendChild(field('Payments to (optional)', to));
  body.appendChild(grid);
  body.appendChild(el('p', 'muted',
    'Leave the dates empty for all payments. You will see a preview '
    + 'first, then print or save as PDF.'));
  const generate = primaryIconButton('Preview report', 'printer',
    async () => {
      if (from.value && to.value && from.value > to.value) {
        toast('The from date is after the to date.');
        return;
      }
      generate.disabled = true;
      try {
        const params = { kind };
        if (companyId) params.company_id = companyIdValue(companyId);
        if (labourId) params.labour_id = labourId;
        if (from.value) params.date_from = from.value;
        if (to.value) params.date_to = to.value;
        const report = await api.request('report.generate', params);
        closeModal(backdrop);
        showReportPreview(report);
      } catch (error) {
        toast(errorText(error));
        generate.disabled = false;
      }
    });
  body.appendChild(generate);
  const backdrop = modal(title, body);
}

const REPORT_TITLES = {
  labour_list: 'Labour list',
  statement: 'Payment statement',
  combined: 'Combined labour and payments report',
  company: 'Company report',
};
function reportDateText(report) {
  const parts = [];
  if (report.filters.company_name) {
    parts.push(report.filters.company_name);
  } else if (report.kind !== 'statement') {
    parts.push('All companies');
  }
  if (report.filters.date_from || report.filters.date_to) {
    parts.push('Payments '
      + (report.filters.date_from || 'from the start')
      + ' to ' + (report.filters.date_to || 'today'));
  } else if (report.include_payments) {
    parts.push('All payments');
  }
  parts.push('Generated ' + String(report.generated_at).slice(0, 16)
    + (report.generated_by ? ' by ' + report.generated_by : ''));
  return parts.join(' · ');
}
function reportTable(headers, rows, numericCols = []) {
  const tbl = el('table', 'data report-table');
  const head = el('tr');
  headers.forEach((h, i) => {
    const th = el('th', numericCols.includes(i) ? 'num' : null, h);
    head.appendChild(th);
  });
  const thead = el('thead');
  thead.appendChild(head);
  tbl.appendChild(thead);
  const tbody = el('tbody');
  for (const row of rows) {
    const tr = el('tr', row._class || null);
    row.cells.forEach((cell, i) => {
      const td = el('td', numericCols.includes(i) ? 'num' : null);
      if (cell instanceof Node) td.appendChild(cell);
      else {
        td.textContent = cell === null || cell === undefined
          || cell === '' ? '—' : String(cell);
      }
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }
  tbl.appendChild(tbody);
  const wrap = el('div', 'table-wrap report-table-wrap');
  wrap.appendChild(tbl);
  return wrap;
}
function docStatusText(person) {
  if (!person.document_status) return '—';
  const missing = ['passport', 'id', 'picture']
    .filter((t) => !person.document_status[t])
    .map((t) => DOC_LABELS[t]);
  return missing.length ? 'Missing: ' + missing.join(', ') : 'Complete';
}
function reportInfoGrid(pairs) {
  const grid = el('div', 'info-grid report-info-grid');
  for (const [label, value] of pairs) {
    const item = el('div', 'info-item');
    item.appendChild(el('div', 'info-label', label));
    item.appendChild(el('div', 'info-value', value || '—'));
    grid.appendChild(item);
  }
  return grid;
}
function reportPaymentsTable(person) {
  if (!person.payments.length) {
    return el('p', 'muted', 'No payments in this period.');
  }
  const rows = person.payments.map((p) => ({
    _class: p.status === 'voided' ? 'report-voided' : null,
    cells: [
      p.paid_on,
      p.description
        + (p.status === 'voided'
          ? ' (voided' + (p.void_reason ? ': ' + p.void_reason : '')
            + ', not counted)' : '')
        + (p.has_proof
          ? (p.proof_file_available === false
            ? ' · proof missing file' : ' · proof attached') : ''),
      statusPill(p.status),
      p.amount_aed,
    ],
  }));
  rows.push({
    _class: 'report-total-row',
    cells: ['', 'Total paid to ' + person.full_name
      + ' (' + person.payment_count + ' payment(s)'
      + (person.voided_count
        ? ', ' + person.voided_count + ' voided excluded' : '') + ')',
      '', person.total_paid_aed],
  });
  return reportTable(
    ['Date', 'Description', 'Status', 'Amount (AED)'], rows, [3]);
}
function reportLabourSection(person, report) {
  const section = el('section', 'card report-person');
  const head = el('div', 'profile-head report-person-head');
  head.appendChild(avatar(person.full_name));
  const text = el('div');
  text.appendChild(el('h2', null, person.full_name));
  const meta = el('div', 'profile-meta');
  meta.appendChild(companyPill(person.company_name));
  meta.appendChild(pill(person.country, 'sage'));
  if (person.site) meta.appendChild(pill(person.site, 'peach'));
  if (report.include_payments) {
    meta.appendChild(pill('Total paid AED ' + person.total_paid_aed,
      'plum'));
  }
  text.appendChild(meta);
  head.appendChild(text);
  section.appendChild(head);
  section.appendChild(reportInfoGrid([
    ['Company', person.company_name], ['Country', person.country],
    ['Passport', person.passport], ['EID', person.eid],
    ['Site', person.site], ['Contact number', person.contact1],
    ['Second contact', person.contact2],
    ['Documents', docStatusText(person)],
  ]));
  if (report.include_documents && person.documents.length) {
    section.appendChild(el('h3', 'report-subhead', 'Documents'));
    section.appendChild(reportTable(
      ['Document', 'Type', 'Added', 'Expires'],
      person.documents.map((d) => ({ cells: [
        d.title + (d.file_missing ? ' (Missing file)' : ''),
        DOC_LABELS[d.doc_type] || d.doc_type,
        String(d.created_at).slice(0, 10), d.expires_on,
      ] }))));
  }
  if (report.include_payments) {
    section.appendChild(el('h3', 'report-subhead',
      'Payment details'));
    section.appendChild(reportPaymentsTable(person));
  }
  return section;
}
function renderReport(report) {
  const sheet = el('article', 'report-sheet');
  const header = el('header', 'report-header');
  const brand = el('div', 'brand report-brand');
  brand.appendChild(el('span', 'brand-mark', 'MRS'));
  const brandText = el('span');
  const brandName = el('span', 'brand-name');
  brandName.appendChild(document.createTextNode('Manpower'));
  brandName.appendChild(el('em', null, 'Records'));
  brandText.appendChild(brandName);
  brandText.appendChild(el('span', 'brand-sub',
    'Labour · Finance · Documents'));
  brand.appendChild(brandText);
  header.appendChild(brand);
  const titleWrap = el('div', 'report-title');
  const onlyPerson = report.kind === 'statement'
    ? report.companies[0]?.labour[0] : null;
  titleWrap.appendChild(el('h1', null,
    (REPORT_TITLES[report.kind] || 'Report')
    + (onlyPerson ? ' — ' + onlyPerson.full_name : '')));
  titleWrap.appendChild(el('p', 'muted', reportDateText(report)));
  header.appendChild(titleWrap);
  sheet.appendChild(header);

  const stats = el('div', 'grid report-stats');
  stats.appendChild(statCard({
    label: 'Labour in report', value: report.summary.labour_count,
    chip: 'sage', iconName: 'users',
    note: report.summary.company_count + ' company(ies)',
  }));
  if (report.include_payments) {
    stats.appendChild(statCard({
      label: 'Payments (posted)', value: report.summary.payment_count,
      chip: 'peach', iconName: 'wallet',
      note: report.summary.voided_count
        ? report.summary.voided_count + ' voided, not counted'
        : 'No voided payments',
    }));
    stats.appendChild(statCard({
      label: 'Grand total paid (AED)',
      value: report.summary.grand_total_aed,
      chip: 'plum', iconName: 'chart', highlight: true,
      note: 'Posted payments only',
    }));
  }
  sheet.appendChild(stats);
  if (report.truncated) {
    sheet.appendChild(el('p', 'error-text',
      'This report hit the safety limit and may be incomplete. '
      + 'Print one company or a shorter date range instead.'));
  }
  if (!report.companies.length) {
    sheet.appendChild(el('p', 'muted',
      'No labour records match this report.'));
  }

  for (const group of report.companies) {
    const companyName = group.company?.name || 'No company';
    if (report.kind === 'labour_list') {
      const card = el('section', 'card report-group');
      card.appendChild(cardHead(companyName, [
        pill(group.labour_count + ' labour', 'sage'),
        ...(report.include_payments
          ? [pill('Total paid AED ' + group.subtotal_aed, 'plum')]
          : []),
      ]));
      const headers = ['Name', 'Country', 'Passport', 'EID', 'Site',
        'Contact', '2nd contact', 'Docs'];
      if (report.include_payments) {
        headers.push('Payments', 'Paid (AED)');
      }
      card.appendChild(reportTable(headers, group.labour.map((p) => ({
        cells: [
          person(p.full_name), p.country, p.passport,
          p.eid, p.site, p.contact1, p.contact2, docStatusText(p),
          ...(report.include_payments
            ? [p.payment_count, p.total_paid_aed] : []),
        ],
      })), report.include_payments ? [8, 9] : []));
      sheet.appendChild(card);
      continue;
    }
    if (report.kind !== 'statement' || group.company) {
      const card = el('section', 'card report-group');
      const head = el('div', 'profile-head report-person-head');
      head.appendChild(avatar(companyName));
      const text = el('div');
      text.appendChild(el('h2', null, companyName));
      const meta = el('div', 'profile-meta');
      meta.appendChild(pill(group.labour_count + ' labour', 'sage'));
      if (report.include_payments) {
        meta.appendChild(pill(
          'Company total AED ' + group.subtotal_aed, 'plum'));
      }
      text.appendChild(meta);
      head.appendChild(text);
      card.appendChild(head);
      if (group.company) {
        card.appendChild(reportInfoGrid([
          ['Owner name', group.company.owner_name],
          ['Phone', group.company.phone],
          ['Email', group.company.email],
          ['Address', group.company.address],
          ['Trade licence no.', group.company.licence_no],
        ]));
      }
      if (report.include_company_documents
        && group.documents.length) {
        card.appendChild(el('h3', 'report-subhead',
          'Company documents'));
        card.appendChild(reportTable(
          ['Document', 'Type', 'Added', 'Expires'],
          group.documents.map((d) => ({ cells: [
            d.title, DOC_LABELS[d.doc_type] || d.doc_type,
            String(d.created_at).slice(0, 10), d.expires_on,
          ] }))));
      }
      sheet.appendChild(card);
    }
    for (const personRecord of group.labour) {
      sheet.appendChild(reportLabourSection(personRecord, report));
    }
    if (report.include_payments && report.kind !== 'statement') {
      const subtotal = el('div', 'card report-subtotal');
      subtotal.appendChild(el('span', null,
        companyName + ' subtotal (' + group.payment_count
        + ' posted payment(s))'));
      subtotal.appendChild(el('strong', null,
        'AED ' + group.subtotal_aed));
      sheet.appendChild(subtotal);
    }
  }

  if (report.include_payments && report.kind !== 'statement') {
    const grand = el('div', 'card report-grand-total');
    grand.appendChild(el('span', null,
      'Grand total — all companies in this report ('
      + report.summary.payment_count + ' posted payment(s))'));
    grand.appendChild(el('strong', null,
      'AED ' + report.summary.grand_total_aed));
    sheet.appendChild(grand);
  }
  const footer = el('footer', 'report-footer');
  footer.appendChild(el('span', null,
    'Manpower Records System · '
    + (REPORT_TITLES[report.kind] || 'Report')));
  footer.appendChild(el('span', null, reportDateText(report)));
  sheet.appendChild(footer);
  return sheet;
}
function showReportPreview(report) {
  const overlay = el('div', 'report-overlay');
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  overlay.setAttribute('aria-label',
    (REPORT_TITLES[report.kind] || 'Report') + ' preview');
  const toolbar = el('div', 'report-toolbar no-print');
  toolbar.appendChild(button('← Back', 'btn', closePreview));
  toolbar.appendChild(el('strong', null,
    (REPORT_TITLES[report.kind] || 'Report') + ' preview'));
  toolbar.appendChild(el('span', 'muted report-toolbar-note',
    'Check it, then print or save as PDF.'));
  toolbar.appendChild(primaryIconButton('Print / Save PDF', 'printer',
    () => window.print()));
  overlay.appendChild(toolbar);
  const scroll = el('div', 'report-scroll');
  scroll.appendChild(renderReport(report));
  overlay.appendChild(scroll);
  function closePreview() {
    document.removeEventListener('keydown', onKey);
    document.body.classList.remove('printing-report');
    overlay.remove();
  }
  function onKey(event) {
    if (event.key === 'Escape') closePreview();
  }
  document.addEventListener('keydown', onKey);
  // While the preview is open, printing (button or Ctrl+P) prints
  // only the report sheet; print CSS keys off this class.
  document.body.classList.add('printing-report');
  document.body.appendChild(overlay);
  overlay.querySelector('.btn-primary')?.focus();
}

// ---------------- Search ----------------
async function pageSearch(page) {
  clear(page);
  await loadCompanies();
  page.appendChild(pageHead('Search'));
  page.appendChild(el('p', 'muted',
    'Start typing and results update word by word. Smart search '
    + 'matches name, passport, EID, contact, site and company; '
    + 'every word you type must match.'));
  let modeValue = 'smart';
  const segmented = el('div', 'segmented');
  segmented.setAttribute('role', 'group');
  segmented.setAttribute('aria-label', 'Search mode');
  const term = textInput(routeParam ? decodeURIComponent(routeParam) : '');
  term.autocomplete = 'off';
  term.spellcheck = false;
  term.placeholder = 'Type name, passport, contact, site or company…';
  const results = el('div', 'search-results');
  const status = el('p', 'muted search-status',
    'Type at least 2 characters to search.');
  let searchSeq = 0;
  const runSearch = async () => {
    const value = term.value.trim();
    const seq = ++searchSeq;
    if (value.length < 2) {
      clear(results);
      status.textContent = value
        ? 'Keep typing — at least 2 characters.'
        : 'Type at least 2 characters to search.';
      return;
    }
    status.textContent = 'Searching…';
    try {
      const data = await api.request('labour.search',
        addCompanyFilter({ mode: modeValue, term: value }));
      if (seq !== searchSeq) return; // newer typing won
      clear(results);
      status.textContent = data.items.length
        ? data.items.length + ' result(s) for "' + value + '"'
        : 'No match for "' + value + '". Try fewer or '
          + 'different words.';
      for (const item of data.items) {
        const card = el('div', 'card search-result-card');
        const head = el('div', 'search-result-head');
        head.appendChild(avatar(item.full_name));
        const titleWrap = el('div');
        const title = el('div', 'search-result-name');
        title.appendChild(highlighted(item.full_name, value));
        titleWrap.appendChild(title);
        const sub = el('div', 'muted');
        sub.appendChild(highlighted(
          [item.country, item.site, item.contact1]
            .filter(Boolean).join(' · '), value));
        titleWrap.appendChild(sub);
        head.appendChild(titleWrap);
        card.appendChild(head);
        const meta = el('div', 'search-result-meta');
        meta.appendChild(companyPill(companyNameFor(item)));
        const passport = el('span', 'muted');
        passport.appendChild(document.createTextNode('Passport '));
        passport.appendChild(highlighted(item.passport, value));
        meta.appendChild(passport);
        if (item.eid) {
          const eid = el('span', 'muted');
          eid.appendChild(document.createTextNode('EID '));
          eid.appendChild(highlighted(item.eid, value));
          meta.appendChild(eid);
        }
        card.appendChild(meta);
        card.appendChild(button('Open', 'btn btn-primary',
          () => navigate('labour-detail', item.id)));
        results.appendChild(card);
      }
    } catch (error) {
      if (seq !== searchSeq) return;
      clear(results);
      status.textContent = '';
      results.appendChild(el('p', 'error-text', errorText(error)));
    }
  };
  const liveSearch = debounce(runSearch, 250);
  for (const [value, label] of [
    ['smart', 'Smart word search'], ['id', 'ID (passport / EID)'],
    ['name', 'Exact name'], ['words', 'Name word(s)'],
    ['contact', 'Contact number'],
  ]) {
    const segBtn = el('button', null, label);
    segBtn.type = 'button';
    segBtn.setAttribute('aria-pressed',
      value === modeValue ? 'true' : 'false');
    segBtn.addEventListener('click', () => {
      modeValue = value;
      for (const child of segmented.children) {
        child.setAttribute('aria-pressed',
          child === segBtn ? 'true' : 'false');
      }
      runSearch();
    });
    segmented.appendChild(segBtn);
  }
  const searchCard = el('div', 'card filter-card');
  searchCard.appendChild(segmented);
  const toolbar = el('div', 'toolbar');
  toolbar.style.margin = '16px 0 0';
  const termWrap = el('div', 'grow');
  termWrap.appendChild(field('Search', term));
  const companyWrap = el('div', 'grow');
  companyWrap.appendChild(companyFilterField(() => runSearch()));
  toolbar.appendChild(companyWrap);
  toolbar.appendChild(termWrap);
  searchCard.appendChild(toolbar);
  searchCard.appendChild(status);
  page.appendChild(searchCard);
  page.appendChild(results);
  term.addEventListener('input', liveSearch);
  term.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') runSearch();
  });
  term.focus();
  if (term.value.trim()) runSearch();
}

// Live search helpers: debounce typing, highlight matched words
// with <mark> built from text nodes only (no innerHTML).
function debounce(fn, ms = 250) {
  let timer = null;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}
function highlighted(text, term) {
  const wrap = el('span');
  const value = String(text ?? '');
  const words = term.trim().split(/\s+/).filter((w) => w.length >= 2)
    .map((w) => w.toLowerCase());
  if (!words.length || !value) {
    wrap.textContent = value;
    return wrap;
  }
  let rest = value;
  while (rest) {
    const lower = rest.toLowerCase();
    let best = null;
    for (const word of words) {
      const at = lower.indexOf(word);
      if (at >= 0 && (best === null || at < best.at)) {
        best = { at, word };
      }
    }
    if (!best) {
      wrap.appendChild(document.createTextNode(rest));
      break;
    }
    if (best.at > 0) {
      wrap.appendChild(
        document.createTextNode(rest.slice(0, best.at)));
    }
    wrap.appendChild(el('mark', 'search-mark',
      rest.slice(best.at, best.at + best.word.length)));
    rest = rest.slice(best.at + best.word.length);
  }
  return wrap;
}

// ---------------- Companies ----------------
function companyFormModal(company, onDone) {
  const editing = Boolean(company);
  const body = el('div');
  const fields = {
    name: textInput(company ? company.name : ''),
    owner_name: textInput(company ? company.owner_name : ''),
    phone: textInput(company ? company.phone : '', 'tel'),
    address: textInput(company ? company.address : ''),
    licence_no: textInput(company ? company.licence_no : ''),
    email: textInput(company ? company.email : '', 'email'),
  };
  fields.phone.autocomplete = 'tel';
  fields.email.autocomplete = 'email';
  const grid = el('div', 'form-grid');
  grid.appendChild(field('Company name', fields.name));
  grid.appendChild(field('Owner name', fields.owner_name));
  grid.appendChild(field('Phone', fields.phone));
  grid.appendChild(field('Email', fields.email));
  grid.appendChild(field('Trade licence no.', fields.licence_no));
  grid.appendChild(field('Address', fields.address));
  body.appendChild(grid);
  const docInputs = [
    { docType: 'ejari', title: 'Ejari',
      input: docFileInput('.pdf,.jpg,.jpeg,.png,.webp') },
    { docType: 'trade_licence', title: 'Trade licence',
      input: docFileInput('.pdf,.jpg,.jpeg,.png,.webp') },
  ];
  const docGrid = el('div', 'form-grid');
  for (const doc of docInputs) {
    docGrid.appendChild(field(
      doc.title + ' document (optional, PDF or image)',
      doc.input));
  }
  body.appendChild(el('h3', null, 'Documents'));
  body.appendChild(docGrid);
  const saveStatus = el('p', 'upload-status');
  body.appendChild(saveStatus);
  const error = el('p', 'error-text');
  body.appendChild(error);
  const actions = el('div', 'form-actions');
  actions.appendChild(button('Cancel', 'btn', () => closeModal(backdrop)));
  const submit = button(editing ? 'Save changes' : 'Add company',
    'btn btn-primary', async () => {
      error.textContent = '';
      if (!fields.name.value.trim()) {
        error.textContent = 'Company name is required.';
        fields.name.focus();
        return;
      }
      submit.disabled = true;
      const params = {
        name: fields.name.value.trim(),
        owner_name: fields.owner_name.value.trim() || null,
        phone: fields.phone.value.trim() || null,
        address: fields.address.value.trim() || null,
        licence_no: fields.licence_no.value.trim() || null,
        email: fields.email.value.trim() || null,
      };
      try {
        let id = company ? company.id : null;
        if (editing) {
          await withReauth(() => api.request('company.update',
            { id, ...params }));
          toast('Company updated.');
        } else {
          const created = await withReauth(() =>
            api.request('company.create', params));
          id = created.id;
          toast('Company added.');
        }
        const failures = await uploadFormDocuments(
          'company', id, docInputs,
          (text) => { saveStatus.textContent = text; });
        saveStatus.textContent = '';
        if (failures.length) {
          toast('Company saved, but document upload failed — '
            + failures.join(' ')
            + ' Retry from the company page Documents section.');
        } else if (docInputs.some((d) => d.input.files.length)) {
          toast('Documents uploaded.');
        }
        companiesCache = null;
        closeModal(backdrop);
        onDone(id);
      } catch (err) {
        saveStatus.textContent = '';
        error.textContent = errorText(err);
        submit.disabled = false;
      }
    });
  actions.appendChild(submit);
  body.appendChild(actions);
  const backdrop = modal(editing ? 'Edit company' : 'Add new company',
    body, { hideFooter: true, wide: true });
  return backdrop;
}
function archiveCompany(company, onDone) {
  confirmModal('Archive company',
    'Archive ' + company.name + '? It is hidden, not deleted. '
    + 'A company that still has labour cannot be archived.',
    'Archive', async () => {
      await withReauth(() =>
        api.request('company.archive', { id: company.id }));
      companiesCache = null;
      if (companyFilter === String(company.id)) companyFilter = '';
      toast('Company archived.');
      onDone();
    });
}
function miniStat(label, value) {
  const node = el('div', 'mini-stat');
  node.appendChild(el('span', 'mini-label', label));
  node.appendChild(el('span', 'mini-value', value));
  return node;
}
function companyCard(company, reload) {
  const card = el('article', 'card company-card');
  const top = el('div', 'company-card-top');
  top.appendChild(avatar(company.name));
  const title = el('div');
  title.appendChild(el('h2', null, company.name));
  if (company.owner_name) {
    title.appendChild(el('div', 'company-owner',
      'Owner: ' + company.owner_name));
  }
  top.appendChild(title);
  card.appendChild(top);
  const stats = el('div', 'company-stats');
  stats.appendChild(miniStat('Labour', company.labour_count ?? 0));
  stats.appendChild(miniStat('Total paid (AED)',
    company.total_paid_aed ?? '0.00'));
  stats.appendChild(miniStat('Documents', company.document_count ?? 0));
  card.appendChild(stats);
  const contact = el('div', 'company-contact');
  for (const [iconName, value] of [
    ['phone', company.phone], ['mail', company.email],
    ['scroll', company.licence_no
      ? 'Licence ' + company.licence_no : null],
    ['pin', company.address],
  ]) {
    if (!value) continue;
    const row = el('span');
    row.appendChild(icon(iconName));
    row.appendChild(document.createTextNode(value));
    contact.appendChild(row);
  }
  if (contact.children.length) card.appendChild(contact);
  const actions = el('div', 'company-actions');
  actions.appendChild(button('Open', 'btn btn-primary',
    () => navigate('company-detail', company.id)));
  if (canManageCompanies()) {
    actions.appendChild(iconButton('Edit', 'pencil', 'btn', () =>
      companyFormModal(company, reload)));
    actions.appendChild(iconButton('Archive', 'archive',
      'btn btn-danger', () => archiveCompany(company, reload)));
    actions.appendChild(iconButton('Delete', 'trash',
      'btn btn-danger', () => deleteCompany(company, reload)));
  }
  card.appendChild(actions);
  return card;
}
async function pageCompanies(page) {
  loading(page);
  const companies = await loadCompanies(true);
  clear(page);
  const headActions = [];
  if (canManageCompanies()) {
    const addBtn = primaryIconButton('Add company', 'plus', () =>
      companyFormModal(null, (id) => navigate('company-detail', id)));
    headActions.push(addBtn);
  }
  page.appendChild(pageHead('Companies',
    'Every company, its labour, payments and documents.', headActions));
  const grid = el('div', 'company-grid');
  for (const company of companies) {
    grid.appendChild(companyCard(company, () => render()));
  }
  if (canManageCompanies()) {
    grid.appendChild(addTile('Add new company',
      'Name, owner, licence and contact',
      () => companyFormModal(null,
        (id) => navigate('company-detail', id))));
  }
  if (!companies.length && !canManageCompanies()) {
    emptyState(page, 'No companies yet.');
    return;
  }
  page.appendChild(grid);
}

async function pageCompanyDetail(page, id) {
  loading(page);
  const companies = await loadCompanies(true);
  const listed = companies.find((c) => String(c.id) === String(id));
  let company = listed || {};
  try {
    const data = await api.request('company.get', { id });
    company = { ...company, ...(data.company || data) };
  } catch (error) {
    if (!listed) throw error;
  }
  clear(page);
  page.appendChild(button('← All companies', 'btn btn-ghost',
    () => navigate('companies')));
  const info = el('div', 'card');
  const profileHead = el('div', 'profile-head');
  profileHead.appendChild(avatar(company.name));
  const profileText = el('div');
  profileText.appendChild(el('h1', null, company.name));
  const meta = el('div', 'profile-meta');
  if (company.owner_name) {
    meta.appendChild(pill('Owner: ' + company.owner_name, 'sage'));
  }
  if (company.licence_no) {
    meta.appendChild(pill('Licence ' + company.licence_no, 'peach'));
  }
  meta.appendChild(pill((company.labour_count ?? 0) + ' labour', 'plum'));
  profileText.appendChild(meta);
  profileHead.appendChild(profileText);
  info.appendChild(profileHead);
  const infoGrid = el('div', 'info-grid');
  for (const [label, value] of [
    ['Owner name', company.owner_name], ['Phone', company.phone],
    ['Email', company.email], ['Address', company.address],
    ['Trade licence no.', company.licence_no],
  ]) {
    const item = el('div', 'info-item');
    item.appendChild(el('div', 'info-label', label));
    item.appendChild(el('div', 'info-value', value || '—'));
    infoGrid.appendChild(item);
  }
  info.appendChild(infoGrid);
  const infoActions = el('div', 'company-actions info-actions');
  infoActions.appendChild(button('View labour', 'btn btn-primary', () => {
    companyFilter = String(company.id);
    navigate('labour');
  }));
  infoActions.appendChild(button('View finance', 'btn', () => {
    companyFilter = String(company.id);
    navigate('finance');
  }));
  infoActions.appendChild(printButton('Print company report', () =>
    reportOptionsModal({
      kind: 'company', companyId: company.id,
      title: 'Print company report',
      subtitle: company.name
        + ' — company information, documents, every labour and '
        + 'their full payment details with totals.',
    })));
  if (canManageCompanies()) {
    infoActions.appendChild(iconButton('Edit', 'pencil', 'btn', () =>
      companyFormModal(company, () => render())));
    infoActions.appendChild(iconButton('Archive', 'archive',
      'btn btn-danger', () => archiveCompany(company,
        () => navigate('companies'))));
    infoActions.appendChild(iconButton('Delete permanently', 'trash',
      'btn btn-danger', () => deleteCompany(company,
        () => navigate('companies'))));
  }
  info.appendChild(infoActions);
  page.appendChild(info);

  const statsRow = el('div', 'grid');
  statsRow.appendChild(statCard({
    label: 'Labour in this company', value: company.labour_count ?? 0,
    chip: 'sage', iconName: 'users', note: 'Active labour records',
  }));
  statsRow.appendChild(statCard({
    label: 'Total paid (AED)', value: company.total_paid_aed ?? '0.00',
    chip: 'peach', iconName: 'wallet', highlight: true,
    note: 'All posted payments, all time',
  }));
  const docStat = statCard({
    label: 'Company documents', value: company.document_count ?? 0,
    chip: 'plum', iconName: 'folder', note: 'Ejari, licence and more',
  });
  statsRow.appendChild(docStat);
  page.appendChild(statsRow);

  const docsCard = el('div', 'card');
  docsCard.appendChild(cardHead('Company documents'));
  const search = textInput();
  search.placeholder = 'Search document names';
  const toolbar = el('div', 'toolbar');
  const searchWrap = el('div', 'grow');
  searchWrap.appendChild(field('Search documents', search));
  toolbar.appendChild(searchWrap);
  docsCard.appendChild(toolbar);
  const docsBody = el('div');
  docsCard.appendChild(docsBody);
  page.appendChild(docsCard);
  let docsSeq = 0;
  const loadDocs = async () => {
    const seq = ++docsSeq;
    loading(docsBody);
    const params = { owner_type: 'company', owner_id: company.id };
    if (search.value.trim()) params.search = search.value.trim();
    const data = await api.request('file.list', params);
    if (seq !== docsSeq) return;
    clear(docsBody);
    if (!search.value.trim()) {
      const valueNode = docStat.querySelector('.stat-value');
      if (valueNode) valueNode.textContent = String(data.items.length);
    }
    docsBody.appendChild(documentsGrid(data.items, {
      canEdit: canManageCompanies(),
      emptyText: search.value.trim()
        ? 'No documents match that search.'
        : 'No company documents yet.',
      onChanged: loadDocs,
      onAdd: () => uploadDocumentModal({
        title: 'Add company document',
        ownerType: 'company',
        ownerId: company.id,
        types: [['ejari', 'Ejari'], ['trade_licence', 'Trade licence'],
          ['other', 'Other']],
        showExpiry: true,
        onDone: loadDocs,
      }),
    }));
  };
  toolbar.appendChild(button('Search', 'btn', loadDocs));
  await loadDocs();
}

// ---------------- Users ----------------
async function pageUsers(page) {
  loading(page);
  const data = await api.request('user.list');
  clear(page);
  page.appendChild(pageHead('Users',
    'Staff accounts. Sign-in is username and password only.'));
  const card = el('div', 'card');
  card.appendChild(cardHead('Staff accounts',
    [pill(data.items.length + ' user(s)', 'plum')]));
  card.appendChild(table(['Username', 'Role', 'Status', 'Created', ''],
    data.items.map((u) => {
      const actions = el('span', 'row-actions');
      if (u.status !== 'disabled') {
        actions.appendChild(button('Set new password', 'btn btn-sm', () => {
          const body = el('div');
          body.appendChild(el('p', 'muted',
            'Set a new password for ' + u.username
            + '. Their current sessions are signed out.'));
          const password = textInput('', 'password');
          password.autocomplete = 'new-password';
          const confirm = textInput('', 'password');
          confirm.autocomplete = 'new-password';
          body.appendChild(field('New password (min 12 characters)', password));
          body.appendChild(field('Confirm new password', confirm));
          const save = button('Save password', 'btn btn-primary', async () => {
            if (password.value !== confirm.value) {
              toast('Passwords do not match.');
              return;
            }
            save.disabled = true;
            try {
              await withReauth(() => api.request('user.reset',
                { id: u.id, password: password.value }));
              toast('Password updated for ' + u.username + '.');
              closeModal(backdrop);
              render();
            } catch (error) {
              toast(errorText(error));
              save.disabled = false;
            }
          });
          body.appendChild(save);
          const backdrop = modal('Set new password', body);
        }));
        actions.appendChild(button('Disable', 'btn btn-sm btn-danger', () => {
          confirmModal('Disable user', 'Disable ' + u.username + '?',
            'Disable', async () => {
              await withReauth(() =>
                api.request('user.disable', { id: u.id }));
              toast('User disabled.');
              render();
            });
        }));
      }
      return [person(u.username), pill(u.role, 'plum'),
        statusPill(u.status), u.created_at, actions];
    })));
  page.appendChild(card);

  const createCard = el('div', 'card');
  createCard.appendChild(cardHead('Create staff account'));
  const username = textInput();
  username.autocomplete = 'off';
  const password = textInput('', 'password');
  password.autocomplete = 'new-password';
  const role = selectInput([
    ['admin', 'Admin'], ['manager', 'Manager'],
    ['accountant', 'Accountant'], ['viewer', 'Viewer'],
  ], 'viewer');
  const grid = el('div', 'form-grid');
  grid.appendChild(field('Username', username));
  grid.appendChild(field('Password (min 12 characters)', password));
  grid.appendChild(field('Role', role));
  createCard.appendChild(grid);
  createCard.appendChild(button('Create account', 'btn btn-primary',
    async () => {
      try {
        await withReauth(() => api.request('user.create', {
          username: username.value.trim(),
          password: password.value,
          role: role.value,
        }));
        toast('Account created for ' + username.value.trim() + '.');
        render();
      } catch (error) {
        toast(errorText(error));
      }
    }));
  page.appendChild(createCard);
}


// ---------------- Settings (admin) ----------------
async function pageSettings(page) {
  loading(page);
  const status = await api.request('settings.export.status');
  const backupStatus = await api.request('settings.backup.status')
    .catch(() => null);
  clear(page);
  page.appendChild(pageHead('Settings',
    'Admin-only system settings. Database export and import '
    + 'need both your admin password and the export password.'));

  // ---- Export ----
  const card = el('div', 'card');
  card.appendChild(cardHead('Database export',
    [pill(status.export_password_set
      ? 'Export password set' : 'Export password not set',
      status.export_password_set ? 'sage' : 'warn')]));
  card.appendChild(el('p', 'muted',
    'Decrypted SQL: full plain readable database (companies, '
    + 'labour, payments with amounts, document metadata, users '
    + 'without password hashes, audit log). Keep it private. '
    + 'Encrypted backup SQL: raw database as stored, restorable '
    + 'only with the same master.key. Document files stay in '
    + 'storage in both cases.'));
  const adminPw = textInput('', 'password');
  adminPw.autocomplete = 'current-password';
  const exportPw = textInput('', 'password');
  exportPw.autocomplete = 'current-password';
  const grid = el('div', 'form-grid');
  grid.appendChild(field('Your admin password', adminPw));
  grid.appendChild(field('Export / decrypt password', exportPw));
  card.appendChild(grid);
  const download = async (kind, btn) => {
    btn.disabled = true;
    try {
      const data = await api.request('settings.export.sql', {
        admin_password: adminPw.value,
        export_password: exportPw.value,
        kind,
      });
      const blob = new Blob([data.sql],
        { type: 'application/sql' });
      const url = URL.createObjectURL(blob);
      const a = el('a');
      a.href = url;
      a.download = data.filename || ('mrs-' + kind + '-export.sql');
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      adminPw.value = '';
      exportPw.value = '';
      toast(kind === 'decrypted'
        ? 'Decrypted SQL downloaded. Keep it private.'
        : 'Encrypted backup downloaded. It needs the same '
          + 'master.key to restore.');
    } catch (error) {
      toast(errorText(error));
    } finally {
      btn.disabled = false;
    }
  };
  const row = el('div', 'toolbar');
  const decBtn = button('Download decrypted SQL',
    'btn btn-primary', () => download('decrypted', decBtn));
  const encBtn = button('Download encrypted backup SQL', 'btn',
    () => download('encrypted', encBtn));
  row.appendChild(decBtn);
  row.appendChild(encBtn);
  card.appendChild(row);
  page.appendChild(card);

  // ---- Import ----
  const imp = el('div', 'card');
  imp.appendChild(cardHead('Import database'));
  imp.appendChild(el('p', 'muted',
    'Import a decrypted or encrypted MRS SQL export. Replace '
    + 'all data wipes current companies, labour, payments and '
    + 'documents first. Merge keeps current data and skips '
    + 'duplicates. Decrypted data is re-encrypted with the '
    + 'current master.key; encrypted backups only decrypt with '
    + 'their original master.key. Imported users from a '
    + 'decrypted file start disabled until you reset their '
    + 'password. Document files are not in the SQL: missing '
    + 'ones show as Missing file with Re-upload.'));
  const impAdmin = textInput('', 'password');
  impAdmin.autocomplete = 'current-password';
  const impExport = textInput('', 'password');
  impExport.autocomplete = 'current-password';
  const mode = selectInput([
    ['merge', 'Merge (keep current, skip duplicates)'],
    ['replace', 'Replace all data'],
  ], 'merge');
  const file = el('input', 'input');
  file.type = 'file';
  file.accept = '.sql,text/plain';
  const grid2 = el('div', 'form-grid');
  grid2.appendChild(field('Your admin password', impAdmin));
  grid2.appendChild(field('Export / decrypt password', impExport));
  grid2.appendChild(field('Import mode', mode));
  grid2.appendChild(field('SQL file (max 25 MB)', file));
  imp.appendChild(grid2);
  const confirmWrap = el('label', 'field');
  const confirmBox = el('input');
  confirmBox.type = 'checkbox';
  confirmWrap.appendChild(confirmBox);
  confirmWrap.appendChild(el('span', null,
    ' I understand this changes the database'
    + ' (Replace deletes current data first).'));
  imp.appendChild(confirmWrap);
  const report = el('div');
  const impBtn = button('Import SQL', 'btn btn-primary', async () => {
    if (!file.files.length) {
      toast('Choose the SQL file first.');
      return;
    }
    if (!confirmBox.checked) {
      toast('Tick the confirmation first.');
      return;
    }
    impBtn.disabled = true;
    try {
      const sql = await file.files[0].text();
      const data = await api.request('settings.import.sql', {
        admin_password: impAdmin.value,
        export_password: impExport.value,
        sql,
        mode: mode.value,
        confirm: true,
      });
      impAdmin.value = '';
      impExport.value = '';
      clear(report);
      report.appendChild(el('p', 'muted',
        'Import complete (' + data.format + ', ' + data.mode
        + '): ' + (data.companies || 0) + ' companies, '
        + (data.labour || 0) + ' labour, '
        + (data.payments || 0) + ' payments, '
        + (data.files || 0) + ' documents, '
        + (data.skipped_duplicates || 0)
        + ' duplicates skipped, '
        + (data.missing_files || 0) + ' missing document files.'));
      toast('Database import complete.');
    } catch (error) {
      toast(errorText(error));
    } finally {
      impBtn.disabled = false;
    }
  });
  imp.appendChild(impBtn);
  imp.appendChild(report);
  page.appendChild(imp);

  // ---- Weekly server backups (unencrypted, on server) ----
  const bk = el('div', 'card');
  bk.appendChild(cardHead('Weekly backups on server',
    [pill(backupStatus && backupStatus.last_backup_at
      ? 'Last: ' + backupStatus.last_backup_at : 'No backup yet',
      backupStatus && backupStatus.last_backup_at
        ? 'sage' : 'warn')]));
  bk.appendChild(el('p', 'muted',
    'Every week the system automatically saves a plain '
    + '(unencrypted) SQL backup of the whole database in the '
    + 'protected backups folder on the server, when you open '
    + 'the dashboard. Last 8 backups are kept; older ones are '
    + 'deleted automatically. The folder is blocked from '
    + 'public download, but the files contain sensitive plain '
    + 'data, so treat server access as sensitive. Any backup '
    + 'restores through Import database above. Password '
    + 'hashes, tokens and the master key are never included.'));
  const bkAdmin = textInput('', 'password');
  bkAdmin.autocomplete = 'current-password';
  const bkExport = textInput('', 'password');
  bkExport.autocomplete = 'current-password';
  const bkGrid = el('div', 'form-grid');
  bkGrid.appendChild(field(
    'Your admin password (for download/delete)', bkAdmin));
  bkGrid.appendChild(field(
    'Export password (for download/delete)', bkExport));
  bk.appendChild(bkGrid);
  const bkList = el('div');
  bk.appendChild(bkList);
  const renderBackups = (st) => {
    clear(bkList);
    if (!st || !st.backups || !st.backups.length) {
      bkList.appendChild(el('p', 'muted',
        'No backups yet. Use Backup now, or open the '
        + 'dashboard and one is created automatically.'));
      return;
    }
    bkList.appendChild(table(
      ['Backup file', 'Created', 'Size', ''],
      st.backups.map((b) => {
        const actions = el('span', 'row-actions');
        actions.appendChild(button('Download', 'btn btn-sm',
          async () => {
            const data = await api.request(
              'settings.backup.download', {
                name: b.name,
                admin_password: bkAdmin.value,
                export_password: bkExport.value,
              });
            const blob = new Blob([data.sql],
              { type: 'application/sql' });
            const url = URL.createObjectURL(blob);
            const a = el('a');
            a.href = url;
            a.download = data.filename || b.name;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 5000);
            toast('Backup downloaded. Keep it private.');
          }));
        actions.appendChild(button('Delete',
          'btn btn-sm btn-danger', async () => {
            const data = await api.request(
              'settings.backup.delete', {
                name: b.name,
                admin_password: bkAdmin.value,
                export_password: bkExport.value,
              });
            toast('Backup deleted.');
            renderBackups(data.status);
          }));
        return [b.name, b.created_at,
          Math.max(1, Math.round(b.size_bytes / 1024)) + ' KB',
          actions];
      })));
  };
  renderBackups(backupStatus);
  const bkRow = el('div', 'toolbar');
  bkRow.appendChild(button('Backup now', 'btn btn-primary',
    async () => {
      const data = await api.request('settings.backup.create');
      toast('Backup saved on server: ' + data.created.name);
      renderBackups(data.status);
    }));
  const cronOut = el('p', 'muted');
  bkRow.appendChild(button(
    backupStatus && backupStatus.cron_token_set
      ? 'Regenerate cron token' : 'Generate cron token',
    'btn', async () => {
      const data = await api.request(
        'settings.backup.cron_token');
      cronOut.textContent = 'hPanel cron (weekly): php '
        + 'app/tools/weekly-backup.php --token=' + data.token
        + '  (shown once; generating again replaces it)';
      toast('Cron token generated. Copy it now.');
    }));
  bk.appendChild(bkRow);
  bk.appendChild(cronOut);
  bk.appendChild(el('p', 'muted',
    'Cron is optional: the dashboard trigger already covers '
    + 'weeks you sign in. Add the cron command in hPanel for '
    + 'weeks nobody signs in.'));
  page.appendChild(bk);

  // ---- Export password ----
  const change = el('div', 'card');
  change.appendChild(cardHead(status.export_password_set
    ? 'Change export password' : 'Set export password'));
  change.appendChild(el('p', 'muted',
    'Set this to your own word. It is stored only as a secure '
    + 'verifier, never in the code.'));
  const adminPw2 = textInput('', 'password');
  adminPw2.autocomplete = 'current-password';
  const currentPw = textInput('', 'password');
  currentPw.autocomplete = 'current-password';
  const newPw = textInput('', 'password');
  newPw.autocomplete = 'new-password';
  const grid3 = el('div', 'form-grid');
  grid3.appendChild(field('Your admin password', adminPw2));
  if (status.export_password_set) {
    grid3.appendChild(field('Current export password', currentPw));
  }
  grid3.appendChild(field(
    'New export password (min 8 characters)', newPw));
  change.appendChild(grid3);
  change.appendChild(button('Save export password',
    'btn btn-primary', async () => {
      try {
        await api.request('settings.export.password', {
          admin_password: adminPw2.value,
          current_export_password: status.export_password_set
            ? currentPw.value : null,
          new_export_password: newPw.value,
        });
        toast('Export password saved.');
        render();
      } catch (error) {
        toast(errorText(error));
      }
    }));
  page.appendChild(change);
}

// ---------------- Audit ----------------
async function pageAudit(page) {
  clear(page);
  page.appendChild(pageHead('Audit log', 'Read-only record of activity.'));
  const from = textInput('', 'date');
  const to = textInput('', 'date');
  const action = textInput();
  action.placeholder = 'e.g. payment.void';
  const toolbar = el('div', 'toolbar');
  for (const [label, input] of [['From', from], ['To', to], ['Action', action]]) {
    const wrap = el('div', 'grow');
    wrap.appendChild(field(label, input));
    toolbar.appendChild(wrap);
  }
  const results = el('div');
  let loadSeq = 0;
  const load = async (pageNo = 1) => {
    const seq = ++loadSeq;
    loading(results);
    const params = { page: pageNo };
    if (from.value) params.from = from.value;
    if (to.value) params.to = to.value;
    if (action.value.trim()) params.action = action.value.trim();
    const data = await api.request('audit.list', params);
    if (seq !== loadSeq) return;
    clear(results);
    const listCard = el('div', 'card');
    listCard.appendChild(cardHead('Activity',
      [pill(data.total + ' entr(ies)', 'sage')]));
    listCard.appendChild(table(
      ['Time', 'User', 'Action', 'Entity', 'Outcome'],
      data.items.map((a) => [a.ts, a.actor, pill(a.action, 'sage'),
        a.entity_type || '—', statusPill(a.outcome === 'ok' ? 'active' : 'disabled')])));
    results.appendChild(listCard);
    const pager = el('div', 'toolbar');
    if (pageNo > 1) pager.appendChild(button('Previous', 'btn', () => load(pageNo - 1)));
    if (pageNo * 25 < data.total) {
      pager.appendChild(button('Next', 'btn', () => load(pageNo + 1)));
    }
    results.appendChild(pager);
  };
  toolbar.appendChild(button('Filter', 'btn', () => load(1)));
  page.appendChild(toolbar);
  page.appendChild(results);
  await load(1);
}

// ---------------- Router ----------------
async function render() {
  const seq = ++renderSeq;
  for (const url of blobUrls) URL.revokeObjectURL(url);
  blobUrls = [];
  if (!api.user()) {
    renderLogin();
    return;
  }
  const page = el('div', 'page');
  shell(page);
  try {
    if (route === 'dashboard') await pageDashboard(page);
    else if (route === 'labour') await pageLabour(page);
    else if (route === 'labour-detail') await pageLabourDetail(page, routeParam);
    else if (route === 'labour-form') {
      await pageLabourForm(page, routeParam);
    } else if (route === 'finance' || route === 'payments') {
      await pageFinance(page);
    } else if (route === 'finance-detail') {
      await pageFinanceDetail(page, routeParam);
    }
    else if (route === 'search') await pageSearch(page);
    else if (route === 'companies' || route === 'company') {
      await pageCompanies(page);
    } else if (route === 'company-detail') {
      await pageCompanyDetail(page, routeParam);
    }
    else if (route === 'users') await pageUsers(page);
    else if (route === 'audit') await pageAudit(page);
    else if (route === 'settings') await pageSettings(page);
    else await pageDashboard(page);
  } catch (error) {
    if (seq !== renderSeq) return; // superseded navigation
    clear(page);
    const card = el('div', 'card');
    card.appendChild(el('p', 'error-text', errorText(error)));
    card.appendChild(button('Try again', 'btn btn-primary',
      () => render()));
    page.appendChild(card);
  }
}

window.addEventListener('hashchange', () => {
  const parts = location.hash.replace('#/', '').split('/');
  const param = parts[1] || null;
  if (parts[0] && (parts[0] !== route || param !== routeParam)) {
    route = parts[0];
    routeParam = param;
    render();
  }
});

// Alpine CSP build is loaded for shell interactivity; components are
// registered here so no inline expressions are needed (strict CSP).
Alpine.data('mrsShell', () => ({}));
Alpine.start();
renderLogin();
