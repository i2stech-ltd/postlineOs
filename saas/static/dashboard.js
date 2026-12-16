'use strict';

const $ = (id) => document.getElementById(id);
const submitValue = (form, name) => form.elements.namedItem(name).value;
const isText = (value) => typeof value === 'string';
const isId = (value) => (isText(value) && value.length > 0) || Number.isFinite(value);
const number = new Intl.NumberFormat();
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
function formatTime(value) {
  if (value === null || value === undefined || value === '') return '';
  const ms = typeof value === 'number' ? (value > 1e12 ? value : value * 1000) : Date.parse(String(value));
  if (!Number.isFinite(ms)) return String(value);
  return dateTime.format(new Date(ms));
}
const navLinks = [...document.querySelectorAll('.sidebar nav a')];
const navTargets = navLinks.map((link) => $(link.hash.slice(1)));
const views = ['wait', 'auth', 'console'];
const busy = new Set();
const revisions = new Map();
const loaded = new Set();
let session = new AbortController();
let accountId = null;
let authMode = 'login';
let retryWait;
let secretVersion = 0;
let secretKeyId = null;
let webhookSecretVersion = 0;
let domainRecords = [];
let navigationFrame = 0;
let anchorScrollPosition;
let inspectorReturnFocus = null;
let commandReturnFocus = null;
let commandItems = [];
let commandMatches = [];
let commandSelection = 0;
const aiTaskLabels = {
  draft: 'Template draft',
  preflight: 'Content preflight',
  dns: 'DNS diagnosis',
  analytics: 'Analytics interpretation',
  inbox: 'Reply draft',
};

class ApiError extends Error {
  constructor(status) {
    super('Request failed');
    this.status = status;
  }
}

async function request(path, signal, { method = 'GET', body, headers = {}, parse = true } = {}) {
  const requestHeaders = { Accept: 'application/json', ...headers };
  if (method !== 'GET') requestHeaders['X-SaaS-Request'] = '1';
  if (body !== undefined) requestHeaders['Content-Type'] = 'application/json';
  const response = await fetch(path, {
    method, signal, headers: requestHeaders, credentials: 'same-origin', mode: 'same-origin',
    cache: 'no-store', redirect: 'error', body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) throw new ApiError(response.status);
  if (parse) return response.json();
}

function notice(id, message = '', tone = '') {
  const element = $(id);
  element.dataset.tone = tone;
  element.textContent = message;
}

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function action(text, label, callback) {
  const button = node('button', text, 'button secondary');
  button.type = 'button';
  button.setAttribute('aria-label', label);
  button.addEventListener('click', callback);
  return button;
}

function show(view) {
  for (const name of views) $(`${name}-view`).hidden = name !== view;
}

function syncControls() {
  for (const [scope, ids] of Object.entries({
    auth: ['auth-fields', 'auth-switch'], keys: ['key-fields'], domains: ['domain-fields', 'dns-method'],
    sandbox: ['sandbox-fields'], suppressions: ['suppression-fields'], webhooks: ['webhook-fields'],
    ai: ['ai-draft-fields', 'ai-preflight-fields', 'ai-dns-fields', 'ai-analytics-fields', 'ai-inbox-fields'],
    billing: ['checkout', 'portal'], refresh: ['refresh'],
  })) {
    for (const id of ids) $(id).disabled = busy.has(scope);
  }
  const useCloudflare = $('dns-method').value === 'cloudflare';
  $('dns-manual-help').hidden = useCloudflare;
  $('cloudflare-fields').hidden = !useCloudflare;
  $('cloudflare-fields').disabled = !useCloudflare || busy.has('domains');
  for (const [scope, id] of [
    ['keys', 'key-list'], ['domains', 'domain-list'],
    ['suppressions', 'suppression-list'], ['webhooks', 'webhook-list'],
  ]) {
    for (const button of $(id).querySelectorAll('button')) button.disabled = busy.has(scope);
  }
  for (const button of document.querySelectorAll('[data-ai-task]')) button.disabled = busy.has('ai');
}

function clearSecret() {
  secretVersion += 1;
  secretKeyId = null;
  $('key-secret').textContent = '';
  $('secret-panel').hidden = true;
  $('copy-secret').disabled = false;
  notice('copy-status');
}

function clearWebhookSecret() {
  webhookSecretVersion += 1;
  $('webhook-secret').textContent = '';
  $('webhook-secret-panel').hidden = true;
  $('copy-webhook-secret').disabled = false;
  notice('webhook-copy-status');
}

function setAuthMode(mode) {
  authMode = mode;
  const signup = mode === 'register';
  const label = signup ? 'Create account' : 'Sign in';
  $('auth-name-row').hidden = !signup;
  $('auth-name').required = signup;
  const password = $('auth-password');
  password.value = '';
  password.minLength = signup ? 12 : 1;
  $('auth-password-hint').hidden = !signup;
  if (signup) password.setAttribute('aria-describedby', 'auth-password-hint');
  else password.removeAttribute('aria-describedby');
  $('auth-title').textContent = label;
  $('auth-submit').textContent = label;
  $('auth-description').textContent = signup ? 'Create a workspace to run POSTLINE OS.' : 'Open your POSTLINE OS workspace.';
  $('auth-prompt').textContent = signup ? 'Already have an account?' : 'New to POSTLINE OS?';
  $('auth-switch').textContent = signup ? 'Sign in' : 'Create account';
}

function resetSession() {
  session.abort();
  session = new AbortController();
  busy.clear();
  revisions.clear();
  loaded.clear();
  accountId = null;
  retryWait = undefined;
  $('wait-retry').hidden = true;
  domainRecords = [];
  clearSecret();
  clearWebhookSecret();
  for (const id of [
    'auth-form', 'key-form', 'domain-form', 'dns-form', 'sandbox-form',
    'suppression-form', 'webhook-form',
  ]) $(id).reset();
  drawCloudflareDomains([]);
  $('sandbox-key').value = '';
  setAuthMode('login');
  for (const id of [
    'account-name', 'account-email', 'sandbox-used', 'sandbox-limit',
    'live-used', 'live-limit', 'live-enabled', 'subscription-status',
    'stat-total', 'stat-sent', 'stat-domains', 'stat-suppressed', 'health-version',
  ]) $(id).textContent = '—';
  for (const id of ['key-list', 'domain-list', 'history-list', 'suppression-list', 'webhook-list', 'deliveries-list', 'audit-list']) $(id).replaceChildren();
  for (const id of ['history-table', 'deliveries-table']) $(id).hidden = true;
  for (const id of ['health-database', 'health-billing', 'health-live']) $(id).textContent = '—';
  for (const id of [
    'auth-status', 'account-status', 'billing-status', 'keys-status',
    'key-action-status', 'domains-status', 'domain-action-status',
    'cloudflare-status', 'sandbox-status', 'history-status',
    'suppressions-status', 'suppression-action-status', 'webhooks-status',
    'webhook-action-status', 'deliveries-status', 'health-status', 'audit-status',
  ]) notice(id);
  syncControls();
}

function signedOut(message = '', tone = '') {
  resetSession();
  show('auth');
  notice('auth-status', message, tone);
  if (message) $('auth-title').focus();
}

function waitError(message, retry, label = 'Retry') {
  retryWait = retry;
  notice('wait-status', message, 'error');
  $('wait-retry').textContent = label;
  $('wait-retry').hidden = false;
  $('wait-retry').focus();
}

function setActiveNavigation(index) {
  navLinks.forEach((link, position) => {
    if (position === index) link.setAttribute('aria-current', 'location');
    else link.removeAttribute('aria-current');
  });
}

function selectAnchor(focus = false) {
  const index = navLinks.findIndex((link) => link.hash === location.hash);
  setActiveNavigation(Math.max(0, index));
  if (focus) {
    const target = navTargets[Math.max(0, index)];
    target.focus({ preventScroll: true });
    if (index >= 0) target.scrollIntoView({ block: 'start' });
    else window.scrollTo(0, 0);
  }
  anchorScrollPosition = window.scrollY;
}

function queueNavigation() {
  if (navigationFrame || $('console-view').hidden) return;
  navigationFrame = requestAnimationFrame(() => {
    navigationFrame = 0;
    if ($('console-view').hidden || window.scrollY === anchorScrollPosition) return;
    anchorScrollPosition = undefined;
    const { scrollHeight, clientHeight } = document.scrollingElement;
    if (scrollHeight > clientHeight && window.scrollY + clientHeight >= scrollHeight - 2) {
      return setActiveNavigation(navTargets.length - 1);
    }
    const offset = (parseFloat(getComputedStyle(navTargets[0]).scrollMarginBlockStart) || 0) + 2;
    let index = navTargets.length - 1;
    while (index > 0 && navTargets[index].getBoundingClientRect().top > offset) index -= 1;
    setActiveNavigation(index);
  });
}

function drawAccount(account) {
  const { id, name, email, sandbox, live, subscription_status: subscription } = account ?? {};
  if (!isId(id) || !isText(name) || !isText(email) || !isText(subscription) || typeof live?.enabled !== 'boolean' ||
      ![sandbox?.used, sandbox?.limit, live.used, live.limit].every(Number.isFinite)) throw new Error('Invalid account');
  accountId = id;
  $('account-name').textContent = name;
  $('account-email').textContent = email;
  $('sandbox-used').textContent = number.format(sandbox.used);
  $('sandbox-limit').textContent = number.format(sandbox.limit);
  $('live-used').textContent = number.format(live.used);
  $('live-limit').textContent = number.format(live.limit);
  notice('live-enabled', live.enabled ? 'Available' : 'Not available', live.enabled ? 'success' : '');
  $('subscription-status').textContent = subscription;
}

function drawKeys(items) {
  const rows = items.map(({ id, name, prefix }) => {
    if (!isId(id) || !isText(name) || !isText(prefix)) throw new Error('Invalid key record');
    const row = node('li');
    const top = node('div', undefined, 'record-top');
    const title = node('div', undefined, 'record-title');
    title.append(node('strong', name), node('code', prefix));
    top.append(title, action('Revoke', `Revoke API key: ${name}`, () => revokeKey(id)));
    row.append(top);
    return row;
  });
  $('key-list').replaceChildren(...rows);
}

function validateDomain(item) {
  if (!isText(item?.domain) || !isText(item.record_name) || !isText(item.record_value) ||
      typeof item.verified !== 'boolean') throw new Error('Invalid domain record');
}

function drawDomains(items) {
  const rows = items.map((item) => {
    validateDomain(item);
    const { domain, record_name: name, record_value: value, verified } = item;
    const row = node('li');
    const top = node('div', undefined, 'record-top');
    const badge = node('span', verified ? 'Ownership verified' : 'Not verified', 'badge');
    if (verified) badge.dataset.tone = 'success';
    top.append(node('strong', domain), badge);
    const dns = node('dl', undefined, 'dns-record');
    for (const [label, record] of [['Type', 'TXT'], ['Name', name], ['Value', value]]) {
      const detail = node('dd');
      detail.append(node('code', record));
      dns.append(node('dt', label), detail);
    }
    row.append(top, dns, action('Verify', `Verify domain: ${domain}`, () => verifyDomain(domain)));
    return row;
  });
  $('domain-list').replaceChildren(...rows);
  domainRecords = items;
  drawCloudflareDomains(items);
}

function clearCloudflareCredentials() {
  $('cloudflare-zone').value = '';
  $('cloudflare-token').value = '';
  notice('cloudflare-status');
}

function drawCloudflareDomains(items) {
  const select = $('cloudflare-domain');
  const selected = select.value;
  const placeholder = node('option', items.length ? 'Select a domain' : 'Add a domain first');
  placeholder.value = '';
  select.replaceChildren(placeholder, ...items.map(({ domain }) => {
    const option = node('option', domain);
    option.value = domain;
    return option;
  }));
  if (items.some(({ domain }) => domain === selected)) select.value = selected;
  else if (selected) clearCloudflareCredentials();
}

function drawMessages(items) {
  const rows = items.map(({ id, sender, recipient, subject, status, created_at: created }) => {
    const date = new Date(created * 1000);
    if (!isId(id) || ![sender, recipient, subject, status].every(isText) ||
        !Number.isFinite(created) || !Number.isFinite(date.getTime())) throw new Error('Invalid message record');
    const row = node('tr');
    const message = node('td', subject);
    message.append(node('small', id));
    const state = node('td');
    state.append(node('span', status, 'badge'));
    const timestamp = node('td');
    const time = node('time', dateTime.format(date));
    time.dateTime = date.toISOString();
    timestamp.append(time);
    row.append(message, node('td', sender), node('td', recipient), state, timestamp);
    return row;
  });
  $('history-list').replaceChildren(...rows);
  $('history-table').hidden = rows.length === 0;
}

function drawSuppressions(items) {
  const rows = items.map(({ email }) => {
    if (!isText(email) || !email.includes('@')) throw new Error('Invalid suppression record');
    const row = node('li');
    const top = node('div', undefined, 'record-top');
    top.append(node('strong', email), action('Remove', `Remove suppression: ${email}`, () => removeSuppression(email)));
    row.append(top);
    return row;
  });
  $('suppression-list').replaceChildren(...rows);
}

function drawWebhooks(items) {
  const rows = items.map(({ id, name, url, events, enabled }) => {
    if (!isId(id) || !isText(name) || !isText(url) || !Array.isArray(events) ||
        !events.every(isText) || typeof enabled !== 'boolean') throw new Error('Invalid webhook record');
    const row = node('li');
    const top = node('div', undefined, 'record-top');
    const title = node('div', undefined, 'record-title');
    title.append(node('strong', name), node('code', url));
    top.append(title, node('span', enabled ? 'Enabled' : 'Disabled', 'badge'));
    row.append(top, node('small', events.join(', ')));
    const buttons = node('div', undefined, 'button-row');
    buttons.append(
      action('Deliveries', `View deliveries for: ${name}`, () => readDeliveries(id, name)),
      action('Test', `Send a test event to: ${name}`, () => testWebhook(id, name)),
      action('Delete', `Delete webhook: ${name}`, () => deleteWebhook(id, name)),
    );
    row.append(buttons);
    return row;
  });
  $('webhook-list').replaceChildren(...rows);
}

function drawDeliveries(items) {
  const rows = items.map(({ event_type: event, status_code: status, ok, created_at: created }) => {
    const date = new Date(created * 1000);
    if (!isText(event) || typeof ok !== 'boolean' || !Number.isFinite(created) ||
        !Number.isFinite(date.getTime()) || (status !== null && !Number.isFinite(status))) {
      throw new Error('Invalid delivery record');
    }
    const row = node('tr');
    const state = node('td');
    state.append(node('span', ok ? 'Delivered' : 'Failed', 'badge'));
    if (ok) state.firstChild.dataset.tone = 'success';
    const timestamp = node('td');
    const time = node('time', dateTime.format(date));
    time.dateTime = date.toISOString();
    timestamp.append(time);
    row.append(node('td', event), state, node('td', status === null ? '—' : String(status)), timestamp);
    return row;
  });
  $('deliveries-list').replaceChildren(...rows);
  $('deliveries-table').hidden = rows.length === 0;
}

function drawAudit(items) {
  const rows = items.map(({ action: event, actor, resource_type: type, resource_id: resource, created_at: created, detail }) => {
    const date = new Date(created * 1000);
    if (![event, actor, type].every(isText) || !Number.isFinite(created) ||
        !Number.isFinite(date.getTime())) throw new Error('Invalid audit record');
    const row = node('tr');
    const timestamp = node('td');
    const time = node('time', dateTime.format(date));
    time.dateTime = date.toISOString();
    timestamp.append(time);
    const target = node('td', type);
    if (isText(resource) && resource) target.append(node('small', resource));
    if (isText(detail) && detail !== '{}') target.title = detail;
    row.append(timestamp, node('td', actor), node('td', event), target);
    return row;
  });
  $('audit-list').replaceChildren(...rows);
}

function drawStats(data) {
  if (![data?.total_messages, data?.sent_24h, data?.verified_domains, data?.suppressed].every(Number.isFinite)) {
    throw new Error('Invalid workspace statistics');
  }
  $('stat-total').textContent = number.format(data.total_messages);
  $('stat-sent').textContent = number.format(data.sent_24h);
  $('stat-domains').textContent = number.format(data.verified_domains);
  $('stat-suppressed').textContent = number.format(data.suppressed);
}

function drawHealth(data) {
  const checks = data?.checks;
  if (!isText(data?.status) || !isText(data?.version) || !checks ||
      !['database', 'billing', 'live_sending', 'ai'].every((key) => typeof checks[key] === 'boolean')) {
    throw new Error('Invalid service health');
  }
  $('health-version').textContent = data.version;
  for (const [id, ready, label] of [
    ['health-database', checks.database, 'Database'],
    ['health-billing', checks.billing, 'Billing'],
    ['health-live', checks.live_sending, 'Live pipeline'],
    ['health-ai', checks.ai, 'AI'],
  ]) {
    const badge = $(id);
    badge.textContent = `${label}: ${ready ? 'Ready' : 'Inactive'}`;
    badge.dataset.tone = ready ? 'success' : '';
  }
  notice('health-status', data.status === 'ok' ? 'Core services are reachable.' : 'Some services need attention.', data.status === 'ok' ? 'success' : 'error');
}

function drawAiStatus(data) {
  if (!data || !isText(data.provider) || !isText(data.model)
      || !Number.isFinite(data.remaining) || !Number.isFinite(data.limit)) {
    throw new Error('Invalid AI status');
  }
  $('ai-provider').textContent = `Provider: ${data.provider}`;
  $('ai-model').textContent = `Model: ${data.model}`;
  $('ai-remaining').textContent = `Daily budget: ${data.remaining} / ${data.limit}`;
  $('ai-provider').dataset.tone = data.provider === 'local' || data.remote_configured ? 'success' : '';
}

function aiStatusMessage(data) {
  const kind = data.provider === 'local' ? 'Local deterministic assistants' : 'Configured assistants';
  return `${kind} are available with ${data.remaining} of ${data.limit} runs left today.`;
}

function drawAiRuns(items) {
  const list = $('ai-run-list');
  list.replaceChildren();
  for (const item of items) {
    if (!isId(item.id) || !isText(item.task)) continue;
    const label = aiTaskLabels[item.task] || item.task;
    const row = node('div', '', 'record-top');
    const title = node('div', '', 'record-title');
    title.append(node('strong', label));
    title.append(node('small', `${item.provider}${item.fallback ? ' · fallback' : ''}`));
    row.append(title);
    if (item.approved) row.append(node('span', 'Reviewed', 'badge'));
    else row.append(action('Review', `Review ${label} run`, () => void reviewAiRun(String(item.id))));
    const entry = node('li');
    entry.append(row);
    if (isText(item.preview) && item.preview) entry.append(node('small', item.preview));
    if (Number.isFinite(item.created_at)) entry.append(node('small', dateTime.format(new Date(item.created_at * 1000))));
    list.append(entry);
  }
}

function toast(message, tone = 'success') {
  const item = node('div', message, 'toast');
  item.dataset.tone = tone;
  $('toasts').append(item);
  setTimeout(() => item.remove(), 5200);
}

function openInspector(title) {
  inspectorReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  $('inspector-title').textContent = title;
  $('inspector-body').replaceChildren();
  $('inspector').hidden = false;
  $('inspector-close').focus();
}

function closeInspector() {
  if ($('inspector').hidden) return;
  $('inspector').hidden = true;
  const target = inspectorReturnFocus;
  inspectorReturnFocus = null;
  if (target && target.isConnected) target.focus();
}

function aiBlock(body, label, content, code = false) {
  const block = node('div', '', 'ai-block');
  block.append(node('strong', label));
  if (Array.isArray(content)) {
    const list = node('ul');
    for (const value of content) list.append(node('li', String(value)));
    block.append(list);
  } else if (content instanceof Node) {
    block.append(content);
  } else {
    block.append(node(code ? 'pre' : 'p', String(content), code ? 'ai-code' : ''));
  }
  body.append(block);
}

function renderAiResult(result, title) {
  const output = result.output && typeof result.output === 'object' ? result.output : result;
  const runId = result.id || result.run_id || output.run_id;
  const reviewed = Boolean(result.approved || output.approved);
  openInspector(title);
  const body = $('inspector-body');

  if (Array.isArray(output.subjects)) aiBlock(body, 'Suggested subjects', output.subjects);
  if (isText(output.preview_text) && output.preview_text) aiBlock(body, 'Preview text', output.preview_text);
  if (isText(output.draft) && output.draft) aiBlock(body, 'Reply draft', output.draft, true);
  if (isText(output.text) && output.text) aiBlock(body, 'Plain text', output.text, true);
  if (isText(output.html) && output.html) aiBlock(body, 'HTML', output.html, true);
  if (isText(output.summary) && output.summary) aiBlock(body, 'Summary', output.summary);
  if (isText(output.interpretation) && output.interpretation) aiBlock(body, 'Interpretation', output.interpretation);
  if (output.result && typeof output.result === 'object') {
    const answer = output.result;
    aiBlock(body, 'Query result', `${answer.metric} · ${answer.range_days} day(s) · count ${answer.count}`);
    if (isText(answer.note) && answer.note) aiBlock(body, 'Note', answer.note);
    if (Array.isArray(answer.breakdown)) {
      aiBlock(body, 'Breakdown', answer.breakdown.map((row) => `${row[Object.keys(row)[0]]}: ${row.count}`));
    }
  }
  const checks = output.checks;
  if (checks && typeof checks === 'object' && !Array.isArray(checks)) {
    aiBlock(body, 'Readiness', `Score ${checks.score}/100 · ${checks.ready ? 'ready to review' : 'needs changes'}`);
    if (Array.isArray(checks.findings)) aiBlock(body, 'Findings', checks.findings.map((item) => `${item.severity}: ${item.message}`));
  } else if (Array.isArray(checks)) {
    aiBlock(body, 'Checks', checks.map((item) => `${item.severity}: ${item.message}`));
  }
  if (Array.isArray(output.actions)) aiBlock(body, 'Recommended actions', output.actions);
  if (!body.children.length) aiBlock(body, 'Result', 'No structured details were returned.');

  if (isId(runId)) {
    const button = action(reviewed ? 'Reviewed' : 'Mark reviewed', 'Mark this AI run as reviewed', () => void approveAiRun(String(runId)));
    button.disabled = reviewed;
    body.append(button);
  }
}

async function approveAiRun(id) {
  await run('ai', 'ai-action-status', 'Recording review…', () => 'Could not record the review. Try again.', async (signal) => {
    await request(`/v1/ai/runs/${encodeURIComponent(id)}/approve`, signal, { method: 'POST' });
    if (!current(signal)) return;
    toast('AI run marked reviewed.');
    closeInspector();
    await Promise.all([read('aiRuns'), read('audit')]);
  });
}

async function reviewAiRun(id) {
  await run('ai', 'ai-runs-status', 'Loading AI run…', () => 'Could not load that AI run.', async (signal) => {
    const result = await request(`/v1/ai/runs/${encodeURIComponent(id)}`, signal);
    if (!current(signal)) return;
    renderAiResult(result, `${aiTaskLabels[result.task] || 'AI run'} result`);
  });
}

function parseAiVariables(raw) {
  const variables = [];
  for (const line of String(raw || '').split('\n')) {
    const parts = line.split('|').map((part) => part.trim());
    if (!parts[0]) continue;
    variables.push({ name: parts[0], fallback: parts[1] || '', required: ['required', '1', 'true'].includes((parts[2] || '').toLowerCase()) });
  }
  return variables;
}

function parseAiRecords(raw) {
  const records = [];
  for (const line of String(raw || '').split('\n')) {
    const match = line.trim().match(/^(\S+)\s+(\S+)\s+(.+)$/);
    if (!match) continue;
    let value = match[3].trim();
    const proxied = /\s+proxied$/i.test(value);
    if (proxied) value = value.replace(/\s+proxied$/i, '');
    records.push({ type: match[1].toUpperCase(), name: match[2], value, proxied });
  }
  return records;
}

function selectAiTask(task, focus = false) {
  if (!(task in aiTaskLabels)) return;
  for (const form of document.querySelectorAll('.ai-form')) form.hidden = form.dataset.task !== task;
  for (const button of document.querySelectorAll('[data-ai-task]')) {
    button.setAttribute('aria-pressed', String(button.dataset.aiTask === task));
  }
  if (focus) {
    $('ai').scrollIntoView({ block: 'start' });
    const form = document.querySelector(`.ai-form[data-task="${task}"]`);
    (form?.querySelector('input, select, textarea') || form)?.focus({ preventScroll: true });
  }
}

function aiFormBody(task, form) {
  if (task === 'draft') return {
    purpose: submitValue(form, 'purpose'), goal: submitValue(form, 'goal').trim(),
    audience: submitValue(form, 'audience').trim(), details: submitValue(form, 'details'),
    brand: submitValue(form, 'brand').trim(), tone: submitValue(form, 'tone'),
  };
  if (task === 'preflight') return {
    stream: submitValue(form, 'stream'), subject: submitValue(form, 'subject'),
    text: submitValue(form, 'text'), html: submitValue(form, 'html'),
    variables: parseAiVariables(submitValue(form, 'variables')),
  };
  if (task === 'dns') return {
    domain: submitValue(form, 'domain').trim(), records: parseAiRecords(submitValue(form, 'records')),
  };
  if (task === 'analytics') return { question: submitValue(form, 'question').trim() };
  return {
    thread_text: submitValue(form, 'thread_text'), intent: submitValue(form, 'intent').trim(),
    tone: submitValue(form, 'tone'),
  };
}

const aiProgress = {
  draft: 'Drafting template…', preflight: 'Preflighting content…', dns: 'Diagnosing DNS records…',
  analytics: 'Interpreting analytics question…', inbox: 'Drafting reply…',
};

function submitAiTask(task, form) {
  const body = aiFormBody(task, form);
  const label = aiTaskLabels[task];
  void run('ai', 'ai-action-status', aiProgress[task], (status) => {
    if (status === 422) return `Check the ${label.toLowerCase()} details and try again.`;
    if (status === 429) return 'The daily AI budget is exhausted. Try again tomorrow.';
    return `Could not complete ${label.toLowerCase()}. Try again.`;
  }, async (signal) => {
    const result = await request(`/v1/ai/${task}`, signal, { method: 'POST', body });
    if (!current(signal)) return;
    form.reset();
    toast(`${label} complete.`);
    renderAiResult(result, `${label} result`);
    await Promise.all([read('ai'), read('aiRuns'), read('audit')]);
  });
}

function applyTheme(theme) {
  const dark = theme === 'dark';
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  $('theme-toggle').textContent = `Theme: ${dark ? 'dark' : 'light'}`;
  $('theme-toggle').setAttribute('aria-pressed', String(dark));
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.content = dark ? '#0c1418' : '#17252d';
  try { localStorage.setItem('postline-os-theme', dark ? 'dark' : 'light'); } catch { /* storage is optional */ }
}

function initTheme() {
  let stored = '';
  try { stored = localStorage.getItem('postline-os-theme') || ''; } catch { /* storage is optional */ }
  const preferred = window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  applyTheme(stored === 'dark' || stored === 'light' ? stored : preferred);
}

function wireQuickActions() {
  for (const el of document.querySelectorAll('[data-goto]')) {
    el.addEventListener('click', () => {
      const id = el.getAttribute('data-goto');
      if (id) scrollToSection(id);
    });
  }
  const setupBtn = $('open-setup');
  if (setupBtn) setupBtn.addEventListener('click', () => scrollToSection('setup'));
}

function toggleTheme() {
  applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
}

function buildCommands() {
  commandItems = [
    ...navLinks.map((link) => ({
      label: `Go to ${link.textContent.trim()}`, group: 'Navigate', section: link.hash.slice(1),
    })),
    ...Object.entries(aiTaskLabels).map(([task, label]) => ({
      label: `AI: ${label}`, group: 'AI Studio', task,
    })),
    { label: 'Toggle light / dark theme', group: 'Display', command: 'theme' },
  ];
}

function drawCommands() {
  const query = $('command-input').value.trim().toLowerCase();
  const list = $('command-list');
  commandMatches = commandItems.filter((item) => item.label.toLowerCase().includes(query));
  commandSelection = Math.min(commandSelection, Math.max(0, commandMatches.length - 1));
  list.replaceChildren();
  for (const [index, item] of commandMatches.entries()) {
    const button = node('button', '', 'command-item');
    button.type = 'button';
    button.setAttribute('role', 'option');
    button.setAttribute('aria-selected', String(index === commandSelection));
    button.append(node('strong', item.label));
    button.append(node('small', item.group));
    button.addEventListener('click', () => void activateCommand(item));
    const entry = node('li');
    entry.append(button);
    list.append(entry);
  }
  notice('command-status', commandMatches.length ? '' : 'No matching commands.');
  list.children[commandSelection]?.scrollIntoView({ block: 'nearest' });
}

function openCommandPalette() {
  if ($('console-view').hidden || !$('command-palette').hidden) return;
  commandReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  $('command-palette').hidden = false;
  $('command-input').value = '';
  commandSelection = 0;
  drawCommands();
  $('command-input').focus();
}

function closeCommandPalette() {
  if ($('command-palette').hidden) return;
  $('command-palette').hidden = true;
  const target = commandReturnFocus;
  commandReturnFocus = null;
  if (target && target.isConnected) target.focus();
}

async function activateCommand(item) {
  closeCommandPalette();
  if (item.command === 'theme') return toggleTheme();
  if (item.section) {
    if (location.hash === `#${item.section}`) selectAnchor(true);
    else location.hash = item.section;
    return;
  }
  selectAiTask(item.task, true);
  void read('ai');
}

function isTypingTarget(target) {
  return target instanceof HTMLElement
    && (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName));
}

const resources = {
  account: { label: 'account usage and subscription', status: 'account-status', draw: drawAccount },
  keys: { label: 'API keys', status: 'keys-status', draw: drawKeys, empty: 'No API keys yet.' },
  domains: { label: 'domains', status: 'domains-status', draw: drawDomains, empty: 'No domains added yet.' },
  messages: { label: 'message history', status: 'history-status', draw: drawMessages, empty: 'No messages recorded yet.' },
  suppressions: { label: 'suppressions', status: 'suppressions-status', draw: drawSuppressions, empty: 'No suppressed addresses.' },
  webhooks: { label: 'webhooks', status: 'webhooks-status', draw: drawWebhooks, empty: 'No webhooks configured.' },
  audit: { label: 'audit activity', status: 'audit-status', draw: drawAudit, empty: 'No account activity recorded yet.' },
  ai: { label: 'AI status', status: 'ai-status', draw: drawAiStatus, message: aiStatusMessage },
  aiRuns: { label: 'AI activity', status: 'ai-runs-status', draw: drawAiRuns, empty: 'No AI activity recorded yet.' },
  stats: { label: 'workspace statistics', status: 'health-status', draw: drawStats },
  health: { label: 'service health', status: 'health-status', draw: drawHealth },
  workflows: { label: 'workflows', status: 'workflows-status', draw: drawWorkflows, empty: 'No workflows yet.' },
  workflowRuns: { label: 'workflow runs', status: 'workflows-status', draw: drawWorkflowRuns, empty: 'No workflow runs yet.' },
  setup: { label: 'setup status', status: 'setup-status', draw: drawSetup },
  timeline: { label: 'timeline', status: 'timeline-status', draw: drawTimeline, empty: 'No activity yet.' },
};

function current(signal) {
  return signal === session.signal && !signal.aborted;
}

async function read(scope) {
  const { label, status, draw, empty, message } = resources[scope];
  const signal = session.signal;
  const version = (revisions.get(scope) ?? 0) + 1;
  revisions.set(scope, version);
  const latest = () => current(signal) && revisions.get(scope) === version;
  notice(status, `Loading ${label}…`);
  try {
    const path = scope === 'aiRuns' ? '/v1/ai/runs' : scope === 'workflowRuns' ? '/v1/workflows/runs' : scope === 'setup' ? '/v1/setup/status' : scope === 'timeline' ? '/v1/timeline' : `/v1/${scope}`;
    const data = await request(path, signal);
    if (!latest()) return;
    if (scope === 'account' && isId(data?.id) && data.id !== accountId) return void bootstrap();
    if (empty && !Array.isArray(data)) throw new Error('Invalid list');
    draw(data);
    loaded.add(scope);
    notice(status, empty && !data.length ? empty : (typeof message === 'function' ? message(data) : ''));
    syncControls();
  } catch (error) {
    if (!latest()) return;
    if (error.status === 401) return signedOut('Your session ended. Sign in to continue.', 'error');
    const stale = loaded.has(scope) ? ' Showing the last loaded data.' : '';
    notice(status, `Could not load ${label}.${stale} Select Refresh data to retry.`, 'error');
  }
}

async function bootstrap(afterAuth = '') {
  resetSession();
  show('wait');
  notice('wait-status', 'Checking your session…');
  const signal = session.signal;
  try {
    const account = await request('/v1/account', signal);
    if (!current(signal)) return;
    drawAccount(account);
    loaded.add('account');
    show('console');
    selectAnchor(true);
    const billing = new URLSearchParams(location.search).get('billing');
    if (billing === 'return' || billing === 'cancel') {
      notice('billing-status', 'Subscription status reflects the latest confirmation from Stripe. Refresh data if it hasn’t updated yet.');
    }
    for (const scope of [
      'keys', 'domains', 'messages', 'suppressions', 'webhooks', 'ai', 'aiRuns', 'workflows', 'workflowRuns', 'setup', 'timeline', 'audit', 'stats', 'health',
    ]) void read(scope);
  } catch (error) {
    if (!current(signal)) return;
    if (error.status === 401) {
      if (afterAuth === 'register') return signedOut('Account created. Sign in to continue.', 'success');
      if (afterAuth === 'login') return signedOut('Sign-in did not start a session. Try again.', 'error');
      return signedOut();
    }
    waitError('Could not load your account. Try again.', () => bootstrap(afterAuth));
  }
}

async function run(scope, status, progress, failure, operation, owner = true) {
  if (busy.has(scope)) return;
  const signal = session.signal;
  busy.add(scope);
  syncControls();
  if (status) notice(status, progress);
  try {
    await operation(signal);
  } catch (error) {
    if (!current(signal)) return;
    if (owner && error.status === 401) return signedOut('Your session ended. Sign in to continue.', 'error');
    if (status) notice(status, failure(error.status), 'error');
  } finally {
    if (current(signal)) {
      busy.delete(scope);
      syncControls();
    }
  }
}

function onSubmit(id, callback) {
  $(id).addEventListener('submit', (event) => {
    event.preventDefault();
    callback(event.currentTarget);
  });
}

$('auth-switch').addEventListener('click', () => {
  if (busy.has('auth')) return;
  setAuthMode(authMode === 'login' ? 'register' : 'login');
  notice('auth-status');
  $(authMode === 'register' ? 'auth-name' : 'auth-email').focus();
});

onSubmit('auth-form', (form) => {
  const mode = authMode;
  const signup = mode === 'register';
  const body = { email: submitValue(form, 'email').trim(), password: $('auth-password').value };
  $('auth-password').value = '';
  if (signup) body.name = $('auth-name').value.trim();
  void run('auth', 'auth-status', signup ? 'Creating your account…' : 'Signing in…', (status) => {
    if (status === 401 && !signup) return 'Email or password is incorrect.';
    if (status === 409 && signup) return 'An account already exists for this email address.';
    if (status === 400 || status === 422) return 'Check your account details and try again.';
    if (status === 429) return 'Too many attempts. Wait before trying again.';
    return signup ? 'Could not create your account. Try again.' : 'Could not sign in. Try again.';
  }, async (signal) => {
    const pending = request(`/v1/auth/${mode}`, signal, { method: 'POST', body, parse: false });
    body.password = '';
    await pending;
    if (current(signal)) void bootstrap(mode);
  }, false);
});

async function logout() {
  resetSession();
  show('wait');
  notice('wait-status', 'Signing out…');
  const signal = session.signal;
  try {
    await request('/v1/auth/logout', signal, { method: 'POST', parse: false });
    if (current(signal)) signedOut('Signed out.', 'success');
  } catch (error) {
    if (!current(signal)) return;
    if (error.status === 401) return signedOut('Signed out.', 'success');
    waitError('Could not confirm sign-out. Try again before leaving this device.', logout, 'Retry sign-out');
  }
}

$('wait-retry').addEventListener('click', () => retryWait?.());
$('logout').addEventListener('click', logout);

function drawWorkflows(items) {
  const list = $('workflow-list'); list.replaceChildren();
  for (const item of items) {
    if (!isId(item.id) || !isText(item.name)) continue;
    const row = node('div', '', 'record-top');
    const title = node('div', '', 'record-title');
    title.append(node('strong', item.name));
    title.append(node('small', `${item.action} · every ${item.schedule_seconds || 0}s · ${item.enabled ? 'enabled' : 'paused'}`));
    row.append(title);
    const buttons = node('div', '', 'button-row');
    buttons.append(action('Run now', `Run ${item.name}`, () => void runWorkflow(item.id)));
    buttons.append(action(item.enabled ? 'Pause' : 'Enable', `Toggle ${item.name}`, () => void toggleWorkflow(item.id)));
    row.append(buttons);
    const entry = node('li'); entry.append(row); list.append(entry);
  }
}
function drawWorkflowRuns(items) {
  const list = $('workflow-run-list'); list.replaceChildren();
  for (const item of items) {
    if (!isId(item.id)) continue;
    const entry = node('li');
    entry.append(node('strong', `${item.status} · ${String(item.workflow_id || '').slice(0,8)}`));
    entry.append(node('div', isText(item.created_at) ? item.created_at : new Date((item.created_at||0)*1000).toLocaleString()));
    list.append(entry);
  }
}
async function runWorkflow(id) {
  await run('workflows', 'workflow-action-status', 'Running workflow…', () => 'Could not run workflow.', async (signal) => {
    await request(`/v1/workflows/${encodeURIComponent(id)}/run`, signal, { method: 'POST' });
    if (!current(signal)) return;
    notice('workflow-action-status', 'Workflow ran.', 'success');
    await Promise.all([read('workflows'), read('workflowRuns'), read('audit')]);
  });
}
async function toggleWorkflow(id) {
  await run('workflows', 'workflow-action-status', 'Updating workflow…', () => 'Could not update workflow.', async (signal) => {
    await request(`/v1/workflows/${encodeURIComponent(id)}/toggle`, signal, { method: 'POST' });
    if (!current(signal)) return;
    await Promise.all([read('workflows'), read('audit')]);
  });
}
onSubmit('workflow-form', (form) => {
  const body = { name: submitValue(form,'name').trim(), action: submitValue(form,'action'), schedule_seconds: Number(submitValue(form,'schedule_seconds')||0), enabled: form.elements.namedItem('enabled').checked, payload: {} };
  void run('workflows', 'workflow-action-status', 'Creating workflow…', () => 'Could not create workflow.', async (signal) => {
    await request('/v1/workflows', signal, { method:'POST', body });
    if (!current(signal)) return;
    form.reset(); form.elements.namedItem('schedule_seconds').value = '3600'; form.elements.namedItem('enabled').checked = true;
    notice('workflow-action-status', 'Workflow created.', 'success');
    await Promise.all([read('workflows'), read('audit')]);
  });
});

function drawSetup(data) {
  const summary = $('setup-summary');
  const missing = $('setup-missing');
  const commands = $('setup-commands');
  summary.replaceChildren();
  missing.replaceChildren();
  const score = $('setup-score');
  if (score) score.textContent = String(data.readiness_score ?? '-');
  const next = $('setup-next-action');
  if (next) next.textContent = data.next_action || 'Review setup status.';
  const mission = $('setup-mission');
  if (mission) {
    mission.replaceChildren();
    for (const step of (Array.isArray(data.mission) ? data.mission : [])) {
      const li = node('li', '', `mission-step ${step.ok ? 'is-ok' : 'is-warn'}`);
      const dot = node('span', step.ok ? '✓' : '•', 'mission-dot');
      dot.setAttribute('aria-hidden', 'true');
      const body = node('div', '', 'mission-step-body');
      body.append(node('strong', step.label || step.id || 'Step'));
      body.append(node('span', step.detail || ''));
      li.append(dot, body);
      mission.append(li);
    }
  }
  const over = $('overview-readiness');
  if (over) {
    over.replaceChildren();
    for (const [k,v] of [['Readiness', `${data.readiness_score ?? '-'} / 100 (${data.readiness_label || 'status'})`], ['Next action', data.next_action || 'Review setup'], ['Verified domain', data.verified_domain || 'None yet']]) {
      const line = node('div', '', 'setup-row');
      line.append(node('span', k, 'setup-k'));
      line.append(node('strong', String(v)));
      over.append(line);
    }
  }
  const ov = $('overview-setup-status');
  const ready = !(data.missing && data.missing.length);
  if (ov) notice('overview-setup-status', ready ? 'No setup blockers detected. Sandbox is ready; enable Live only after infra checks pass.' : `${data.missing.length} setup item(s) need attention.`, ready ? 'success' : '');
  const modeBadge = $('overview-mode-badge');
  if (modeBadge) {
    modeBadge.textContent = data.live_sending ? 'Mode: LIVE (operator-enabled)' : 'Mode: Sandbox-first (Live gated)';
    modeBadge.className = `badge ${data.live_sending ? 'is-ready' : ''}`.trim();
  }
  const sendReady = $('send-readiness-status');
  if (sendReady) {
    const blockers = Array.isArray(data.missing) ? data.missing : [];
    if (data.live_sending && blockers.length === 0) {
      notice('send-readiness-status', 'Live mode is enabled and setup checks look ready. Use a small verified test first.', 'success');
    } else {
      const why = blockers[0] ? ` Next: ${blockers[0]}.` : ' Live sending is still gated by operator config.';
      notice('send-readiness-status', `Live send is gated right now.${why}`, blockers.length ? '' : 'success');
    }
  }
  // friendly quick-start integration
  const qs = [
    ['qs-key', !!data.has_api_key],
    ['qs-domain', !!data.has_verified_domain],
    ['qs-setup', Number(data.readiness_score || 0) >= 70],
    ['qs-send', !!data.has_api_key && !!data.has_verified_domain],
  ];
  for (const [id, ok] of qs) {
    const el = $(id);
    if (el) { el.textContent = ok ? 'Ready' : 'Pending'; el.className = `badge ${ok ? 'is-ready' : ''}`.trim(); }
  }
  const rows = [
    ['Public origin', data.public_origin],
    ['AI provider', data.ai_provider],
    ['AI ready', data.ai_ready ? 'yes' : 'no'],
    ['API key created', data.has_api_key ? 'yes' : 'no'],
    ['Domain added', data.has_domain ? 'yes' : 'no'],
    ['Domain verified', data.has_verified_domain ? (data.verified_domain || 'yes') : 'no'],
    ['Live sending enabled', data.live_sending ? 'yes' : 'no'],
    ['Live pilot ready', data.live_pilot_ready ? 'yes' : 'no'],
  ];
  for (const [k,v] of rows) {
    const line = node('div', '', 'setup-row');
    line.append(node('span', k, 'setup-k'));
    line.append(node('strong', String(v ?? '—')));
    summary.append(line);
  }
  const items = Array.isArray(data.missing) ? data.missing : [];
  if (!items.length) {
    const li = node('li'); li.append(node('strong', 'No blocking setup items detected by the control plane.')); missing.append(li);
  } else {
    for (const item of items) { const li=node('li'); li.append(node('span', String(item))); missing.append(li); }
  }
  const cmds = data.operator_commands || {};
  const lines = [
    '# Open console',
    (data.setup_links && data.setup_links.console) || '',
    '',
    '# Check setup status (requires API key)',
    cmds.check_setup || `python -m saas.cli --origin ${data.public_origin || ''} --key $POSTLINE_API_KEY setup`,
    '',
    '# Run autonomous workflow scheduler manually (timer also runs it)',
    cmds.autonomy_runner || 'python -m saas.autonomy',
    '',
    '# Send a sandbox test (terminal)',
    cmds.send_sandbox || '',
    '',
    '# Run a workflow now (terminal)',
    cmds.run_workflow || '',
    '',
    '# Server env template (/etc/postline-os/postline-os.env) - edit then: systemctl restart postline-os',
    data.env_template || '',
  ].filter((v, i, a) => !(v === '' && a[i-1] === ''));
  commands.textContent = lines.join('\n');
}
onSubmit('setup-bootstrap-form', (form) => {
  const fd = new FormData(form);
  const body = {};
  for (const [k,v] of fd.entries()) {
    const val = String(v).trim();
    if (val) body[k] = val;
  }
  body.confirm = form.elements.namedItem('confirm').checked;
  if (body.schedule_seconds) body.schedule_seconds = Number(body.schedule_seconds);
  void run('setup', 'setup-bootstrap-status', 'Running bootstrap…', (d) => d?.detail || 'Bootstrap failed.', async (signal) => {
    const result = await request('/v1/bootstrap/cloudflare', signal, { method:'POST', body });
    if (!current(signal)) return;
    $('setup-bootstrap-result').textContent = JSON.stringify(result, null, 2);
    notice('setup-bootstrap-status', 'Bootstrap completed. Review result and next steps.', 'success');
    await Promise.all([read('setup'), read('domains'), read('audit')]);
  });
});

function timelineTone(status) {
  const s = String(status || '').toLowerCase();
  if (['ok','delivered','submitted','sandboxed','reviewed'].includes(s)) return 'is-success';
  if (['warn','blocked','paused','needs review'].includes(s)) return 'is-warn';
  if (['error','failed','bounced','complained'].includes(s)) return 'is-error';
  return '';
}
function drawTimeline(items) {
  const render = (listId, limit) => {
    const list = $(listId);
    if (!list) return;
    list.replaceChildren();
    for (const item of (items || []).slice(0, limit)) {
      const entry = node('li', '', `timeline-item ${timelineTone(item.status)}`.trim());
      const top = node('div', '', 'record-top');
      const title = node('div', '', 'record-title');
      title.append(node('strong', isText(item.title) ? item.title : String(item.kind || 'event')));
      title.append(node('small', isText(item.kind) ? item.kind : ''));
      top.append(title);
      const meta = node('small', isText(item.created_at_text) ? item.created_at_text : formatTime(item.created_at));
      top.append(meta);
      entry.append(top);
      entry.append(node('p', isText(item.detail) ? item.detail : ''));
      entry.addEventListener('click', () => {
        openInspector(isText(item.title) ? item.title : 'Timeline item');
        const body = $('inspector-body');
        for (const [k,v] of Object.entries(item)) {
          if (v && typeof v === 'object') aiBlock(body, k, JSON.stringify(v, null, 2), true);
          else aiBlock(body, k, String(v ?? ''));
        }
      });
      list.append(entry);
    }
  };
  render('timeline-list', 60);
  render('overview-timeline', 8);
}

$('refresh').addEventListener('click', () => {
  void run('refresh', null, null, null, () => Promise.all(Object.keys(resources).map(read)));
});

for (const button of document.querySelectorAll('[data-ai-task]')) {
  button.addEventListener('click', () => selectAiTask(button.dataset.aiTask, true));
}
for (const [task, id] of Object.entries({
  draft: 'ai-draft-form', preflight: 'ai-preflight-form', dns: 'ai-dns-form',
  analytics: 'ai-analytics-form', inbox: 'ai-inbox-form',
})) onSubmit(id, (form) => submitAiTask(task, form));

$('inspector-close').addEventListener('click', closeInspector);
$('theme-toggle').addEventListener('click', toggleTheme);
$('command-open').addEventListener('click', openCommandPalette);
$('command-input').addEventListener('input', () => {
  commandSelection = 0;
  drawCommands();
});

document.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && ['k', 'p'].includes(event.key.toLowerCase())) {
    event.preventDefault();
    if ($('command-palette').hidden) openCommandPalette();
    else closeCommandPalette();
    return;
  }
  if (event.key === 'Escape') {
    if (!$('command-palette').hidden) {
      event.preventDefault();
      closeCommandPalette();
    } else if (!$('inspector').hidden) {
      event.preventDefault();
      closeInspector();
    }
    return;
  }
  if (!$('command-palette').hidden) {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (commandMatches.length) {
        commandSelection = (commandSelection + (event.key === 'ArrowDown' ? 1 : -1) + commandMatches.length) % commandMatches.length;
        drawCommands();
      }
    } else if (event.key === 'Enter' && commandMatches[commandSelection]) {
      event.preventDefault();
      void activateCommand(commandMatches[commandSelection]);
    }
    return;
  }
  if (event.key.toLowerCase() === 'm' && !event.metaKey && !event.ctrlKey && !event.altKey && !isTypingTarget(event.target)) {
    toggleTheme();
  }
});

onSubmit('key-form', (form) => {
  const name = submitValue(form, 'name').trim();
  if (!name) return notice('key-action-status', 'Enter a key name.', 'error');
  void run('keys', 'key-action-status', 'Creating API key…', () => 'Could not create an API key. Try again.', async (signal) => {
    clearSecret();
    const version = secretVersion;
    const result = await request('/v1/keys', signal, { method: 'POST', body: { name } });
    if (!current(signal)) return;
    form.reset();
    void read('keys');
    void read('audit');
    if (version !== secretVersion) {
      return notice('key-action-status', 'The key was created, but its secret was cleared when you left this page. Revoke the key if you cannot use it.', 'error');
    }
    if (!isId(result?.id) || !isText(result.secret) || !result.secret) {
      return notice('key-action-status', 'No key secret was returned. Review your account keys before retrying.', 'error');
    }
    secretKeyId = result.id;
    $('key-secret').textContent = result.secret;
    $('secret-panel').hidden = false;
    notice('key-action-status', 'API key created.', 'success');
    $('secret-panel').focus();
  });
});

async function revokeKey(id) {
  const sessionSignal = session.signal;
  await run('keys', 'key-action-status', 'Revoking API key…', () => 'Could not revoke the API key. Refresh your account keys before retrying.', async (signal) => {
    await request(`/v1/keys/${encodeURIComponent(id)}`, signal, { method: 'DELETE', parse: false });
    if (!current(signal)) return;
    if (secretKeyId === id) clearSecret();
    notice('key-action-status', 'API key revoked.', 'success');
    await Promise.all([read('keys'), read('audit')]);
  });
  if (current(sessionSignal) && document.activeElement === document.body) $('key-name').focus();
}

$('dismiss-secret').addEventListener('click', () => {
  clearSecret();
  $('key-name').focus();
});

$('copy-secret').addEventListener('click', async (event) => {
  const button = event.currentTarget;
  const version = secretVersion;
  if ($('secret-panel').hidden || button.disabled) return;
  button.disabled = true;
  try {
    await navigator.clipboard.writeText($('key-secret').textContent);
    if (version === secretVersion) notice('copy-status', 'API key copied.', 'success');
  } catch {
    if (version === secretVersion) notice('copy-status', 'Could not copy automatically. Select the key and copy it manually.', 'error');
  } finally {
    if (version === secretVersion) {
      button.disabled = false;
      if (document.activeElement === document.body) button.focus();
    }
  }
});

onSubmit('suppression-form', (form) => {
  const email = submitValue(form, 'email').trim();
  if (!email) return notice('suppression-action-status', 'Enter an email address.', 'error');
  void run('suppressions', 'suppression-action-status', 'Adding suppression…', (status) => {
    if (status === 409) return 'This address is already suppressed.';
    if (status === 400 || status === 422) return 'Enter a valid email address.';
    return 'Could not add the suppression. Refresh the list before retrying.';
  }, async (signal) => {
    const result = await request('/v1/suppressions', signal, { method: 'POST', body: { email } });
    if (!current(signal)) return;
    form.reset();
    notice('suppression-action-status', `${result.email} is now suppressed.`, 'success');
    await Promise.all([read('suppressions'), read('stats'), read('audit')]);
  });
});

async function removeSuppression(email) {
  await run('suppressions', 'suppression-action-status', `Removing suppression for ${email}…`, () => 'Could not remove the suppression. Refresh the list before retrying.', async (signal) => {
    await request(`/v1/suppressions/${encodeURIComponent(email)}`, signal, { method: 'DELETE', parse: false });
    if (!current(signal)) return;
    notice('suppression-action-status', `${email} can be sent to again.`, 'success');
    await Promise.all([read('suppressions'), read('stats'), read('audit')]);
  });
}

onSubmit('webhook-form', (form) => {
  const name = submitValue(form, 'name').trim();
  const url = submitValue(form, 'url').trim();
  const events = [...form.querySelectorAll('input[name="events"]:checked')].map((input) => input.value);
  if (!name) return notice('webhook-action-status', 'Enter a webhook name.', 'error');
  if (!events.length) return notice('webhook-action-status', 'Select at least one event.', 'error');
  void run('webhooks', 'webhook-action-status', 'Creating webhook…', (status) => {
    if (status === 400 || status === 422) return 'Check the name, HTTPS endpoint, and selected events.';
    return 'Could not create the webhook. Try again.';
  }, async (signal) => {
    clearWebhookSecret();
    const version = webhookSecretVersion;
    const result = await request('/v1/webhooks', signal, { method: 'POST', body: { name, url, events } });
    if (!current(signal)) return;
    form.reset();
    form.querySelectorAll('input[name="events"]').forEach((input) => { input.checked = input.defaultChecked; });
    void read('webhooks');
    void read('audit');
    if (version !== webhookSecretVersion) return;
    if (!isText(result?.secret) || !result.secret) {
      return notice('webhook-action-status', 'Webhook created, but no secret was returned. Delete and recreate it if you need the secret.', 'error');
    }
    $('webhook-secret').textContent = result.secret;
    $('webhook-secret-panel').hidden = false;
    notice('webhook-action-status', 'Webhook created.', 'success');
    $('webhook-secret-panel').focus();
  });
});

async function deleteWebhook(id, name) {
  await run('webhooks', 'webhook-action-status', `Deleting webhook ${name}…`, () => 'Could not delete the webhook. Refresh the list before retrying.', async (signal) => {
    await request(`/v1/webhooks/${encodeURIComponent(id)}`, signal, { method: 'DELETE', parse: false });
    if (!current(signal)) return;
    $('deliveries-list').replaceChildren();
    $('deliveries-table').hidden = true;
    notice('deliveries-status');
    notice('webhook-action-status', `Webhook ${name} deleted.`, 'success');
    await Promise.all([read('webhooks'), read('audit')]);
  });
}

async function testWebhook(id, name) {
  await run('webhooks', 'deliveries-status', `Sending a test event to ${name}…`, (status) => {
    if (status === 422) return 'This endpoint is not an allowed public HTTPS destination.';
    return 'The test event could not be delivered. Review the endpoint and try again.';
  }, async (signal) => {
    const result = await request(`/v1/webhooks/${encodeURIComponent(id)}/test`, signal, { method: 'POST' });
    if (!current(signal)) return;
    notice('deliveries-status', result.ok ? `Test event accepted (HTTP ${result.status_code}).` : `Test failed${result.error ? `: ${result.error}` : '.'}`, result.ok ? 'success' : 'error');
    await Promise.all([readDeliveries(id, name), read('audit')]);
  });
}

async function readDeliveries(id, name) {
  await run('deliveries', 'deliveries-status', `Loading deliveries for ${name}…`, () => 'Could not load webhook deliveries.', async (signal) => {
    const items = await request(`/v1/webhooks/${encodeURIComponent(id)}/deliveries`, signal);
    if (!current(signal) || !Array.isArray(items)) return;
    drawDeliveries(items);
    notice('deliveries-status', items.length ? '' : 'No deliveries recorded for this webhook.');
  });
}

$('dismiss-webhook-secret').addEventListener('click', () => {
  clearWebhookSecret();
  $('webhook-name').focus();
});

$('copy-webhook-secret').addEventListener('click', async (event) => {
  const button = event.currentTarget;
  const version = webhookSecretVersion;
  if ($('webhook-secret-panel').hidden || button.disabled) return;
  button.disabled = true;
  try {
    await navigator.clipboard.writeText($('webhook-secret').textContent);
    if (version === webhookSecretVersion) notice('webhook-copy-status', 'Webhook secret copied.', 'success');
  } catch {
    if (version === webhookSecretVersion) notice('webhook-copy-status', 'Could not copy automatically. Select the secret and copy it manually.', 'error');
  } finally {
    if (version === webhookSecretVersion) {
      button.disabled = false;
      if (document.activeElement === document.body) button.focus();
    }
  }
});

function upsertDomain(item) {
  validateDomain(item);
  const items = [...domainRecords];
  const index = items.findIndex(({ domain }) => domain === item.domain);
  if (index < 0) items.unshift(item);
  else items[index] = item;
  drawDomains(items);
  syncControls();
}

onSubmit('domain-form', (form) => {
  const domain = submitValue(form, 'domain').trim();
  if (!domain) return notice('domain-action-status', 'Enter a domain name.', 'error');
  void run('domains', 'domain-action-status', 'Adding domain…', (status) => {
    if (status === 409) return 'This domain could not be added because it is already registered.';
    if (status === 400 || status === 422) return 'Enter a valid domain name without a scheme or path.';
    return 'Could not add the domain. Refresh your account domains before retrying.';
  }, async (signal) => {
    const result = await request('/v1/domains', signal, { method: 'POST', body: { domain } });
    if (!current(signal)) return;
    upsertDomain(result);
    form.reset();
    notice('domain-action-status', 'Domain added. Publish the TXT record shown for this domain.', 'success');
    void read('domains');
    void read('audit');
  });
});

function verifyDomain(domain) {
  void run('domains', 'domain-action-status', 'Checking for the DNS TXT record…', () => 'Could not verify ownership. Check the TXT name and value at your DNS provider and try again.', async (signal) => {
    const result = await request(`/v1/domains/${encodeURIComponent(domain)}/verify`, signal, { method: 'POST' });
    if (!current(signal)) return;
    upsertDomain(result);
    notice('domain-action-status', result.verified ? 'Domain ownership verified.' : 'TXT record not verified yet. Check the name and value, allow time for DNS updates, then retry.', result.verified ? 'success' : '');
    void read('domains');
    void read('audit');
  });
}

$('dns-method').addEventListener('change', () => {
  clearCloudflareCredentials();
  syncControls();
});
$('cloudflare-domain').addEventListener('change', clearCloudflareCredentials);

onSubmit('dns-form', () => {
  if ($('dns-method').value !== 'cloudflare' || busy.has('domains')) return;
  const domain = $('cloudflare-domain').value;
  const body = { zone_id: $('cloudflare-zone').value, api_token: $('cloudflare-token').value };
  clearCloudflareCredentials();
  if (!domainRecords.some((item) => item.domain === domain)) {
    return notice('cloudflare-status', 'Select an account domain first.', 'error');
  }
  void run('domains', 'cloudflare-status', `Publishing the ownership TXT for ${domain}…`, (status) => {
    if (status === 409) return 'Choose the Cloudflare zone for this domain or its parent.';
    if (status === 429) return 'Too many Cloudflare attempts. Wait before trying again.';
    if (status === 404) return 'This domain is no longer in your account. Refresh your domains.';
    return 'Could not publish the TXT. Check the Zone ID and token permissions, or switch to Manual DNS.';
  }, async (signal) => {
    const pending = request(`/v1/domains/${encodeURIComponent(domain)}/cloudflare`, signal, { method: 'POST', body });
    body.api_token = '';
    body.zone_id = '';
    const result = await pending;
    if (!current(signal) || $('cloudflare-domain').value !== domain) return;
    if (result?.status !== 'created' && result?.status !== 'already_present') throw new Error('Invalid Cloudflare result');
    const message = result.status === 'created' ? 'TXT published' : 'TXT already present';
    notice('cloudflare-status', `${message} for ${domain}. Allow time for DNS to update, then select Verify.`, 'success');
  });
});

function idempotencyKey() {
  if (crypto.randomUUID) return crypto.randomUUID();
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

const sendMode = () => String($('send-mode').value || 'sandbox');
function syncSendMode() {
  const live = sendMode() === 'live';
  const submit = $('send-submit'); if (submit) submit.textContent = live ? 'Send live test' : 'Send sandbox test';
  const dest = $('route-dest'); if (dest) dest.textContent = live ? 'Live (gated)' : 'Sandbox';
  const title = $('route-title'); if (title) title.textContent = live ? 'Live (gated)' : 'Sandbox first / Live gated';
  const copy = $('route-note-copy'); if (copy) copy.textContent = live
    ? 'Live mode is operator-gated: verified sender domain, active subscription/eligibility, quota, and SAAS_LIVE_SENDING + live pilot env must be configured. No bypass.'
    : 'Sandbox is the default and safe. Live mode works only after setup/readiness is complete and live sending is explicitly enabled in server env.';
}
const sendModeEl = $('send-mode');
if (sendModeEl) sendModeEl.addEventListener('change', syncSendMode);
syncSendMode();

onSubmit('sandbox-form', (form) => {
  let key = $('sandbox-key').value.trim();
  $('sandbox-key').value = '';
  const mode = sendMode();
  const label = mode === 'live' ? 'live' : 'sandbox';
  if (!key) return notice('sandbox-status', `Paste an API key to send a ${label} test.`, 'error');
  const body = {
    sender: submitValue(form, 'sender').trim(), recipient: submitValue(form, 'recipient').trim(),
    subject: submitValue(form, 'subject'), text: submitValue(form, 'text'), mode,
  };
  void run('sandbox', 'sandbox-status', `Submitting ${label} request…`, (status) => {
    if (status === 401) return 'That API key was not accepted. Paste an active key for this workspace.';
    if (status === 403) return mode === 'live'
      ? 'Live send blocked by safety gates (domain verification, subscription/eligibility, or live sending not enabled/configured). Complete Setup and enable live sending explicitly.'
      : 'The sandbox is unavailable for this account. Confirm you have an active account key, a verified sender domain, and an active subscription when required.';
    if (status === 422) return 'Check the sender, recipient, subject, and message text.';
    if (status === 429) return `This account has reached its ${label} request limit.`;
    if (status === 404) return 'The sender domain was not found. Verify the domain, then try again.';
    return `Could not submit the ${label} request. Check the message details and try again.`;
  }, async (signal) => {
    const sender = String(body.sender ?? '').trim().toLowerCase();
    if (!domainVerified(sender)) {
      if (current(signal)) {
        notice('sandbox-status', `Verify ${senderDomain(sender) || 'the sender domain'} before sending. Open the Domains section, then try again.`, 'error');
        scrollToSection('domains');
      }
      return;
    }
    const data = await request('/v1/messages', signal, { method: 'POST', auth: key, idempotency: true, body });
    key = '';
    if (!current(signal)) return;
    form.reset();
    syncSendMode();
    notice('sandbox-status', `${mode === 'live' ? 'Live' : 'Sandbox'} request accepted. Message ${String(data.id).slice(0, 8)} recorded (${data.status || mode}).`, 'success');
    await Promise.all([read('history'), read('stats'), read('audit')]);
  });
});

function openBilling(route, origin, progress) {
  void run('billing', 'billing-status', progress, (status) => {
    if (status === 503) return 'Billing is not configured for this workspace.';
    if (status === 409) return route === 'checkout'
      ? 'Checkout is not available for the current subscription. Select Refresh data or Manage billing.'
      : 'Manage billing is available after you start checkout.';
    return 'Could not open Stripe billing. Try again later.';
  }, async (signal) => {
    const result = await request(`/v1/billing/${route}`, signal, { method: 'POST' });
    if (!current(signal)) return;
    if (!isText(result?.url)) throw new Error('Missing billing destination');
    const url = new URL(result.url);
    if (url.origin !== origin || url.protocol !== 'https:' || url.username || url.password) throw new Error('Unexpected billing destination');
    location.assign(url.href);
  });
}

$('checkout').addEventListener('click', () => openBilling('checkout', 'https://checkout.stripe.com', 'Opening Stripe checkout…'));
$('portal').addEventListener('click', () => openBilling('portal', 'https://billing.stripe.com', 'Opening Stripe billing portal…'));
window.addEventListener('hashchange', () => selectAnchor());
window.addEventListener('scroll', queueNavigation, { passive: true });
window.addEventListener('resize', () => {
  anchorScrollPosition = undefined;
  queueNavigation();
});
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'hidden') return;
  clearSecret();
  clearWebhookSecret();
  closeCommandPalette();
  $('auth-password').value = '';
  $('sandbox-key').value = '';
});
window.addEventListener('pagehide', () => {
  resetSession();
  closeInspector();
  show('wait');
  notice('wait-status', 'Checking your session…');
});
window.addEventListener('pageshow', (event) => {
  if (event.persisted) void bootstrap();
});
initTheme();
buildCommands();
wireQuickActions();
void bootstrap();
