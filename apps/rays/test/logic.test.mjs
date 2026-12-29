import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { transform } from 'esbuild';

const source = await readFile(new URL('../src/ui/logic.ts', import.meta.url), 'utf8');
const appSource = await readFile(new URL('../src/ui/App.tsx', import.meta.url), 'utf8');
const pickerSource = await readFile(new URL('../src/ui/StyledPicker.tsx', import.meta.url), 'utf8');
const stylesSource = await readFile(new URL('../src/ui/styles.css', import.meta.url), 'utf8');
const compiled = await transform(source, { loader: 'ts', format: 'esm' });
const logic = await import(`data:text/javascript;base64,${Buffer.from(compiled.code).toString('base64')}`);

test('profile input distinguishes empty, malformed, incomplete, and well-shaped profiles', () => {
  assert.equal(logic.profileDocumentState('  '), 'empty');
  assert.equal(logic.profileDocumentState('{oops'), 'invalid_json');
  assert.equal(logic.profileDocumentState('{"version":1}'), 'missing_fields');
  const profile = { version: 1, name: 'test', server_public_key: 'x', device_private_key: 'y', tunnel_token: 'z', endpoints: [{ id: 'edge' }] };
  assert.equal(logic.profileDocumentState(JSON.stringify(profile)), 'ready');
});

test('connection import distinguishes a profile from a server catalog', () => {
  assert.equal(logic.connectionDocumentKind(''), 'empty');
  assert.equal(logic.connectionDocumentKind('{'), 'invalid_json');
  assert.equal(logic.connectionDocumentKind('{"version":1,"servers":[]}'), 'catalog');
  assert.equal(logic.connectionDocumentKind('{"version":1}'), 'invalid');
  const profile = { version: 1, name: 'test', server_public_key: 'x', device_private_key: 'y', tunnel_token: 'z', endpoints: [] };
  assert.equal(logic.connectionDocumentKind(JSON.stringify(profile)), 'profile');
});

test('SOCKS proxy state mapping only treats running engine states as ready', () => {
  assert.equal(logic.isProxyReady('disconnected'), false);
  assert.equal(logic.isProxyReady('ready'), true);
  assert.equal(logic.isProxyReady('connected'), true);
  assert.equal(logic.isProxyReady('reconnecting'), true);
  assert.equal(logic.isProxyReady('measuring'), false);
  assert.equal(logic.isProxyReady('unknown'), false);
});

test('idle ready SOCKS state is labeled ready and keeps the proxy stoppable', () => {
  assert.equal(logic.proxyStatusLabel('ready'), 'proxyReady');
  assert.equal(logic.proxyStatusLabel('connected'), 'connected');
  assert.equal(logic.proxyStatusLabel('disconnected'), 'disconnected');
  assert.equal(logic.isProxyActive('ready'), true);
  assert.equal(logic.canChangeProxySettings('ready'), false);
});

test('a failed individual SOCKS flow does not mark a healthy proxy session as failed', () => {
  assert.equal(logic.shouldShowProxyFlowError('connected', true), false);
  assert.equal(logic.shouldShowProxyFlowError('ready', true), false);
  assert.equal(logic.shouldShowProxyFlowError('disconnected', true), true);
  assert.equal(logic.shouldShowProxyFlowError('reconnecting', true), false);
});

test('direct SOCKS and UDP associations stay stoppable without claiming encrypted tunnel traffic', () => {
  for (const state of ['connected_direct', 'connected_udp']) {
    assert.equal(logic.isProxyActive(state), true);
    assert.equal(logic.isProxyReady(state), false);
    assert.equal(logic.proxyStatusLabel(state), 'directTraffic');
    assert.equal(logic.canChangeProxySettings(state), false);
  }
});

test('Android VPN direct routes accept IP and CIDR rules but fail closed for domain rules', () => {
  assert.equal(logic.vpnSupportsDirectRouteKinds([]), true);
  assert.equal(logic.vpnSupportsDirectRouteKinds(['ip', 'cidr']), true);
  assert.equal(logic.vpnSupportsDirectRouteKinds(['domain_exact']), true);
  assert.equal(logic.vpnSupportsDirectRouteKinds(['domain_suffix']), true);
});

test('measuring is active so Stop stays available and endpoint changes remain locked', () => {
  for (const state of ['measuring', 'ready', 'connected', 'reconnecting']) {
    assert.equal(logic.isProxyActive(state), true);
    assert.equal(logic.canChangeProxySettings(state), false);
  }
  for (const state of ['checking', 'disconnected', 'unknown']) {
    assert.equal(logic.isProxyActive(state), false);
  }
  assert.equal(logic.canChangeProxySettings('checking'), false);
  assert.equal(logic.canChangeProxySettings('disconnected'), true);
});

test('Android VPN startup, cleanup-pending, and running states keep Stop available', () => {
  for (const state of ['starting', 'running', 'stopping']) {
    assert.equal(logic.isSystemVpnActive(state), true);
    assert.equal(logic.isSystemVpnStopRequired(state), true);
  }
  for (const state of ['checking', 'stopped', 'failed', 'unknown']) {
    assert.equal(logic.isSystemVpnActive(state), false);
    assert.equal(logic.isSystemVpnStopRequired(state), false);
  }
  assert.equal(logic.isSystemVpnStopRequired('failed', true), true);
});

test('macOS VPN waits for authenticated helper and SOCKS readiness, and stages route edits', () => {
  assert.equal(logic.isMacVpnReady('running', true), true);
  assert.equal(logic.isMacVpnReady('running', false), false);
  assert.equal(logic.isMacVpnReady('awaiting_helper', true), false);
  assert.equal(logic.macVpnNeedsStop('awaiting_helper', false), false);
  assert.equal(logic.macVpnNeedsStop('running', false), true);
  assert.equal(logic.macVpnNeedsStop('failed', true), true);
  assert.equal(logic.macVpnStopConfirmed('stopped', false, false), true);
  assert.equal(logic.macVpnStopConfirmed('stopped', false, true), false);
  assert.equal(logic.windowsVpnCanStartWithRoutes(0), true);
  assert.equal(logic.windowsVpnCanStartWithRoutes(1), true);
  assert.equal(logic.windowsVpnCanStartWithRoutes(256), true);
  assert.equal(logic.windowsVpnCanStartWithRoutes(257), false);
  assert.equal(logic.windowsVpnCanStartWithRoutes(-1), false);
  assert.equal(logic.macVpnButtonActive('awaiting_helper', false, 'ready'), false);
  assert.equal(logic.macVpnButtonActive('awaiting_helper', false, 'disconnected'), false);
  assert.equal(logic.macVpnButtonActive('cleanup_pending', true, 'disconnected'), true);
  assert.match(appSource, /invoke<VpnStatus>\('macos_vpn_status'\)/);
  assert.match(appSource, /invoke<VpnStatus>\('start_macos_vpn'\)/);
  assert.match(appSource, /invoke<VpnStatus>\('stop_macos_vpn'\)/);
  assert.match(appSource, /macVpnStopConfirmed\(next\.state, next\.cleanupPending === true, next\.socksReady === true\)/);
  assert.match(appSource, /windowsClient && !windowsVpnCanStartWithRoutes\(routingRules\.bypass\.length\)/);
  assert.doesNotMatch(appSource, /androidClient && !vpnSupportsDirectRouteKinds/);
  assert.doesNotMatch(appSource, /macosClient && !vpnSupportsDirectRouteKinds/);
  assert.match(appSource, /macVpnDomainCaveat: 'Exact and suffix domain rules go direct using the physical network and its captured DNS\. Unmatched names stay tunneled\. CIDR rules match literal IP destinations only/);
  assert.match(appSource, /macVpnDomainCaveat: 'قواعد دقیق و پسوند دامنه با DNS ذخیره‌شدهٔ شبکهٔ فیزیکی/);
  assert.match(appSource, /macosClient && connectionMode === 'vpn' \? t\('macVpnDomainCaveat'\)/);
  assert.match(appSource, /const routingSavedNotice = \(\) => selectionRequiresStop/);
  assert.match(appSource, /Direct routes saved\. Reconnect to apply them\./);
  assert.match(appSource, /vpnStatus\.state === 'awaiting_helper' \? t\(vpnStatus\.socksReady \? 'macVpnAwaiting' : 'macVpnPreparing'\)/);
  assert.match(appSource, /macVpnPreparing: 'Start VPN checks the connection and installs the VPN helper/);
  assert.match(appSource, /macVpnPreparing: 'شروع VPN اتصال را بررسی می‌کند/);
  assert.match(appSource, /macVpnSetupOpen &&[\s\S]*?role="dialog"/);
  assert.match(appSource, /Start VPN handles setup inside Rays Connect/);
  assert.doesNotMatch(appSource, /macos_vpn_(?:install|launch|bootstrap)/);
});

test('language selection sets Persian RTL and English LTR', () => {
  assert.equal(logic.localeDirection('fa'), 'rtl');
  assert.equal(logic.localeDirection('en'), 'ltr');
});

test('API base accepts HTTPS and loopback HTTP, but rejects unsafe remote URLs', () => {
  assert.equal(logic.secureApiBase('https://control.example.test/path'), 'https://control.example.test');
  assert.equal(logic.secureApiBase('http://127.0.0.1:8080'), 'http://127.0.0.1:8080');
  assert.throws(() => logic.secureApiBase('http://control.example.test'));
  assert.throws(() => logic.secureApiBase('https://admin:secret@control.example.test'));
  assert.throws(() => logic.secureApiBase('https://control.example.test/?token=secret'));
});

test('an explicitly configured control origin takes precedence over local server discovery', () => {
  assert.equal(logic.shouldUseLocalServerApiOrigin('', ''), true);
  assert.equal(logic.shouldUseLocalServerApiOrigin('https://control.example.test', ''), false);
  assert.equal(logic.shouldUseLocalServerApiOrigin('', 'https://build.example.test'), false);
  assert.equal(logic.shouldUseLocalServerApiOrigin('  ', '  '), true);
});

test('health check rejects SPA HTML with a 200 status and accepts valid API health payloads', async () => {
  const html = new Response('<!doctype html><html><body>app</body></html>', { status: 200, headers: { 'content-type': 'text/html' } });
  await assert.rejects(logic.healthCheck('https://api.example.test', async () => html.clone()));
  const json = new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } });
  assert.equal(await logic.healthCheck('https://api.example.test', async () => json.clone()), true);
  const text = new Response('ok', { status: 200, headers: { 'content-type': 'text/plain' } });
  assert.equal(await logic.healthCheck('http://127.0.0.1:8765', async () => text.clone()), true);
  const wrong = new Response('{"status":"ok"}', { status: 200, headers: { 'content-type': 'application/json' } });
  await assert.rejects(logic.healthCheck('https://api.example.test', async () => wrong.clone()));
});

test('authenticated API helper sends the bearer token and preserves auth errors', async () => {
  const originalFetch = globalThis.fetch;
  let request;
  globalThis.fetch = async (url, init) => {
    request = { url, init };
    return new Response('{"error":"unauthorized"}', { status: 401, headers: { 'content-type': 'application/json' } });
  };
  try {
    await assert.rejects(logic.apiRequest('', '/users', {}, 'test-token'), error => error.status === 401);
    assert.equal(request.url, '/api/v1/users');
    assert.equal(request.init.headers.get('Authorization'), 'Bearer test-token');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('admin list pages stay bounded and use the API offset contract', () => {
  assert.equal(logic.adminPagePath('users', 0), '/users?limit=51&offset=0');
  assert.equal(logic.adminPagePath('devices', 1), '/devices?limit=51&offset=50');
  assert.equal(logic.adminPagePath('usage', 2000), '/usage?limit=51&offset=100000');
  assert.equal(logic.ADMIN_MAX_PAGE_INDEX, 2000);
  assert.throws(() => logic.adminPagePath('users', -1), RangeError);
  assert.throws(() => logic.adminPagePath('users', 2001), RangeError);
  assert.throws(() => logic.adminPagePath('users', 1.5), RangeError);
});

test('admin page lookahead identifies more rows without inflating the displayed page', () => {
  const first = Array.from({ length: 51 }, (_, index) => index);
  assert.deepEqual(logic.splitAdminPage(first), { rows: first.slice(0, 50), hasNext: true });
  assert.deepEqual(logic.splitAdminPage(first.slice(0, 50)), { rows: first.slice(0, 50), hasNext: false });
});

test('changing an endpoint while SOCKS or Android VPN is active requires explicit stop confirmation', () => {
  assert.equal(logic.selectionRequiresStop('ready', 'stopped'), true);
  assert.equal(logic.selectionRequiresStop('disconnected', 'running'), true);
  assert.equal(logic.selectionRequiresStop('disconnected', 'failed', true), true);
  assert.equal(logic.selectionRequiresStop('disconnected', 'stopped'), false);
});

test('transport controls and destructive confirmations use accessible in-app UI', () => {
  assert.doesNotMatch(appSource, /<select\b|window\.(?:confirm|alert)\s*\(/);
  assert.match(pickerSource, /aria-haspopup=\"listbox\"/);
  assert.match(appSource, /role=\"alertdialog\"/);
  assert.match(appSource, /selectionRequiresStop\(status\.state, vpnStatus\.state/);
});

test('client overview keeps controls separate and presents one useful empty session state', () => {
  assert.match(appSource, /<h1>\{t\('connectionTitle'\)\}<\/h1>/);
  assert.match(appSource, /className="connect-main-row"/);
  assert.match(appSource, /className="connect-guidance"/);
  assert.doesNotMatch(appSource, /className="connection-meta"/);
  assert.match(appSource, /t\('sessionEmpty'\)/);
  assert.doesNotMatch(appSource, /className="session-values"|className="session-foot"/);
  assert.match(appSource, /t\(profileName \? 'changeProfile' : 'import'\)/);
});

test('macOS VPN helper status and actions stay separate, with guidance on its own full row', () => {
  assert.match(appSource, /connect-actions-row[\s\S]*?<\/button><\/div><\/div><div className="connect-guidance"/);
  assert.match(stylesSource, /\.connect-main-row\{display:grid;grid-template-columns:minmax\(150px,1fr\) auto/);
  assert.match(stylesSource, /\.connect-main-row>\.connect-state\{grid-column:1;grid-row:1/);
  assert.match(stylesSource, /\.connect-main-row>\.connect-actions-row\{grid-column:2;grid-row:1/);
  assert.match(stylesSource, /\.connect-panel>\.connect-guidance\{align-self:stretch;width:100%/);
  assert.match(stylesSource, /@media\(max-width:760px\)[\s\S]*?\.connect-main-row\{grid-template-columns:minmax\(0,1fr\)/);
});

test('user saves distinguish gateway limits, authentication, validation and network failures', async () => {
  const original = globalThis.fetch;
  try {
    for (const [status, body, expected] of [
      [429, 'error code: 1027', /Cloudflare.*daily request limit/],
      [429, 'Too many requests', /limiting requests/],
      [401, '', /Sign in again/],
      [400, JSON.stringify({error:'quota cannot be lowered below used and pending bytes'}), /quota must cover/],
      [500, '<html>private upstream details</html>', /server could not save/],
    ]) {
      globalThis.fetch = async () => new Response(body, {status});
      await assert.rejects(logic.apiRequest('', '/users/test', {method:'PUT'}), error => {
        assert.match(logic.userSaveError(error, 'en'), expected);
        if (status !== 400) assert.doesNotMatch(logic.userSaveError(error, 'en'), /quota must cover/);
        return true;
      });
    }
    assert.match(logic.userSaveError(new TypeError('Failed to fetch'), 'en'), /Check your connection/);
  } finally { globalThis.fetch = original; }
});

test('control requests use the supplied native transport and retain auth and status errors', async () => {
  const calls = [];
  const transport = async (url, init) => {
    calls.push({url, init});
    return new Response('{"ok":true}', {status:200, headers:{'Content-Type':'application/json'}});
  };
  assert.deepEqual(await logic.apiRequest('https://admin.example', '/users/id', {method:'PUT', body:'{}'}, 'private-token', transport), {ok:true});
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://admin.example/api/v1/users/id');
  assert.equal(calls[0].init.headers.get('Authorization'), 'Bearer private-token');
  assert.equal(calls[0].init.method, 'PUT');
  await assert.rejects(logic.apiRequest('https://admin.example', '/users', {}, null, async () => new Response('error code: 1027', {status:429})), e => e.code === 'cloudflare_daily_limit');
});


test('expired authenticated sessions notify recovery once without replaying writes', async () => {
  const expired = []; let calls = 0;
  const fetcher = async () => { calls++; return new Response('', { status: 401 }); };
  await assert.rejects(logic.apiRequest('https://example.test', '/users', { method: 'POST', body: '{}' }, 'expired-session', fetcher, token => expired.push(token)), error => error.status === 401);
  assert.deepEqual(expired, ['expired-session']);
  assert.equal(calls, 1);
});

test('login failures and authorization denial do not trigger session recovery', async () => {
  let expired = 0;
  for (const [token, status] of [[null, 401], ['valid-session', 403], ['valid-session', 503]]) {
    await assert.rejects(logic.apiRequest('https://example.test', '/login', {}, token, async () => new Response('', { status }), () => expired++));
  }
  assert.equal(expired, 0);
});
