#!/usr/bin/env node
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

function options(argv) {
  const result = {};
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if (!key.startsWith('--') || !argv[i + 1]) throw new Error(`Expected a value after ${key}`);
    result[key.slice(2)] = argv[++i];
  }
  for (const key of ['serial', 'avd-name', 'cli', 'resolver', 'target-host', 'dns-host', 'probe-apk']) {
    if (!result[key]) throw new Error(`Missing required --${key}`);
  }
  return result;
}

const args = options(process.argv.slice(2));
const adb = process.env.ADB ?? 'adb';
const cli = path.resolve(args.cli);
const probeApk = path.resolve(args['probe-apk']);
const serial = args.serial;
const targetHost = args['target-host'];
const resolver = args.resolver;
const dnsHost = args['dns-host'];
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rays-android-lifecycle-'));
fs.chmodSync(stateDir, 0o700);
const adminPassword = crypto.randomBytes(32).toString('base64url');
let apiPort = 0;
let tcpPort = 0;
let udpPort = 0;
let devtoolsPort = 0;
let madeReverse = false;
let madeForward = false;
let validatedDisposableAvd = false;
let probeInstalled = false;
let apiChild;
let tcpListener;
let udpListener;
const tcpSockets = new Set();
let tcpCount = 0;
let tcpBytes = 0;
let udpCount = 0;
let udpBytes = 0;
let tcpObserved = '';
let debugPage;
let nextCdpId = 1;

function runAdb(command, { allowFailure = false, timeoutMs = 5000 } = {}) {
  const result = spawnSync(adb, ['-s', serial, ...command], { encoding: 'utf8', maxBuffer: 2 * 1024 * 1024, timeout: timeoutMs });
  if (result.error?.code === 'ETIMEDOUT') throw new Error(`adb ${command[0]} exceeded its ${timeoutMs}ms safety timeout`);
  if (!allowFailure && result.status !== 0) {
    throw new Error(`adb ${command[0]} failed: ${(result.stderr || result.stdout || '').trim().slice(0, 300)}`);
  }
  return result;
}

function freePort(host, type = 'tcp') {
  return new Promise((resolve, reject) => {
    if (type === 'udp') {
      const socket = dgram.createSocket('udp4');
      socket.once('error', reject);
      socket.bind(0, host, () => {
        const port = socket.address().port;
        socket.close(() => resolve(port));
      });
      return;
    }
    const listener = net.createServer();
    listener.once('error', reject);
    listener.listen(0, host, () => {
      const port = listener.address().port;
      listener.close(() => resolve(port));
    });
  });
}

function assertTargetHostIsLocal(host) {
  const interfaces = Object.values(os.networkInterfaces()).flat().filter(Boolean);
  if (!interfaces.some(address => address.address === host)) {
    throw new Error('--target-host must be an IPv4 address assigned to this machine');
  }
}

function listenerPids(port) {
  const result = spawnSync('lsof', ['-nP', '-tiTCP:' + port, '-sTCP:LISTEN'], { encoding: 'utf8' });
  if (result.status !== 0 && result.status !== 1) throw new Error('lsof could not verify the child server listener');
  return (result.stdout || '').trim().split(/\s+/).filter(Boolean);
}

async function request(base, route, method = 'GET', body, token) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetch(base + route, {
      method,
      headers: {
        ...(body ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      redirect: 'error',
      signal: controller.signal,
    });
    const text = await response.text();
    let value;
    try { value = JSON.parse(text); } catch { value = text; }
    if (!response.ok) throw new Error(`Owned test server returned HTTP ${response.status} for ${route}`);
    return value;
  } finally {
    clearTimeout(timeout);
  }
}

async function waitForApi(base) {
  for (let i = 0; i < 100; i += 1) {
    if (apiChild.exitCode !== null) throw new Error('Owned test server exited during startup');
    try {
      const response = await fetch(base + '/health', { redirect: 'error', signal: AbortSignal.timeout(1000) });
      const body = await response.text();
      if (response.ok && body.trim() === 'ok') {
        const pids = listenerPids(apiPort);
        if (pids.length !== 1 || pids[0] !== String(apiChild.pid)) {
          throw new Error(`Refusing requests: port ${apiPort} is not owned only by the child CLI PID`);
        }
        return;
      }
    } catch (error) {
      if (String(error.message).includes('Refusing requests')) throw error;
    }
    await pause(100);
  }
  throw new Error('Owned test server health check timed out');
}

async function pageFor() {
  for (let i = 0; i < 40; i += 1) {
    try {
      const response = await fetch(`http://127.0.0.1:${devtoolsPort}/json/list`, { signal: AbortSignal.timeout(5000) });
      const pages = await response.json();
      if (pages.length) return pages[0];
    } catch {}
    await pause(250);
  }
  throw new Error('Rays Connect WebView debug endpoint is unavailable; use a debug APK');
}

async function evaluate(expression) {
  const page = debugPage ?? await pageFor();
  debugPage = page;
  const socket = new WebSocket(page.webSocketDebuggerUrl);
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('WebView IPC open timed out')), 5000);
      socket.onopen = () => { clearTimeout(timer); resolve(); };
      socket.onerror = error => { clearTimeout(timer); reject(error); };
    });
    const id = nextCdpId++;
    let result;
    result = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('WebView IPC evaluation timed out')), 5000);
      socket.onmessage = event => {
        const message = JSON.parse(event.data);
        if (message.id === id) { clearTimeout(timer); resolve(message); }
      };
      socket.send(JSON.stringify({
        id,
        method: 'Runtime.evaluate',
        params: { expression, awaitPromise: true, returnByValue: true },
      }));
    });
    if (result.result.exceptionDetails) throw new Error('Native IPC call failed in WebView');
    return result.result.result.value;
  } finally {
    socket.close();
  }
}

async function invoke(command, payload = {}) {
  try {
    return await evaluate(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(command)},${JSON.stringify(payload)})`);
  } catch (error) {
    throw new Error(`Native command ${command} failed: ${error.message}`);
  }
}

async function waitPluginState(expected, timeout = 15000) {
  const end = Date.now() + timeout;
  let latest;
  while (Date.now() < end) {
    latest = await invoke('plugin:rays-vpn|status');
    if (latest.state === expected && !latest.cleanupPending) return latest;
    await pause(250);
  }
  throw new Error(`VPN native state did not reach ${expected} (last=${latest?.state})`);
}

function answerVpnConsentIfVisible(answer) {
  const focused = runAdb(['shell', 'dumpsys', 'window', 'windows']).stdout;
  if (!focused.includes('com.android.vpndialogs/com.android.vpndialogs.ConfirmDialog')) return false;
  runAdb(['shell', 'uiautomator', 'dump', '/sdcard/rays-vpn-consent.xml'], { timeoutMs: 4000 });
  const xml = runAdb(['shell', 'cat', '/sdcard/rays-vpn-consent.xml']).stdout;
  const choice = answer === 'OK' ? 'button1' : 'button2';
  const button = xml.match(/<node\b[^>]*\/>/g)?.find(node =>
    node.includes('package="com.android.vpndialogs"') &&
    node.includes(`resource-id="android:id/${choice}"`) &&
    node.includes(`text="${answer}"`) && node.includes('clickable="true"'));
  const bounds = button?.match(/bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/);
  if (!bounds) return false;
  const x = Math.round((Number(bounds[1]) + Number(bounds[3])) / 2);
  const y = Math.round((Number(bounds[2]) + Number(bounds[4])) / 2);
  runAdb(['shell', 'input', 'tap', String(x), String(y)]);
  return true;
}

function settingsHierarchy() {
  runAdb(['shell', 'uiautomator', 'dump', '/sdcard/rays-vpn-settings.xml'], { timeoutMs: 4000 });
  return runAdb(['shell', 'cat', '/sdcard/rays-vpn-settings.xml']).stdout;
}

function tapNodeBounds(node) {
  const bounds = node?.match(/bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/);
  if (!bounds) return false;
  const x = Math.round((Number(bounds[1]) + Number(bounds[3])) / 2);
  const y = Math.round((Number(bounds[2]) + Number(bounds[4])) / 2);
  runAdb(['shell', 'input', 'tap', String(x), String(y)]);
  return true;
}

function osSnapshot(deadline) {
  const adbSnapshot = (command, allowFailure = false) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error('Android OS teardown polling reached its 10-second wall-clock deadline');
    return runAdb(command, { allowFailure, timeoutMs: Math.max(1, Math.min(1000, remaining)) });
  };
  const tun = adbSnapshot(['shell', 'ip', 'addr', 'show', 'tun0'], true);
  const connectivity = adbSnapshot(['shell', 'dumpsys', 'connectivity']).stdout;
  const services = adbSnapshot(['shell', 'dumpsys', 'activity', 'services', 'com.rays.connect']).stdout;
  const pid = adbSnapshot(['shell', 'pidof', 'com.rays.connect']).stdout.trim().split(/\s+/)[0];
  const fds = pid
    ? adbSnapshot(['shell', 'run-as', 'com.rays.connect', 'ls', '-l', `/proc/${pid}/fd`], true).stdout
    : '';
  return {
    tun: !((tun.stdout + tun.stderr).includes('does not exist')),
    vpnNetwork: connectivity.includes('VPN CONNECTED'),
    service: services.includes('RaysVpnService'),
    startRequested: services.match(/startRequested=(\w+)/)?.[1] ?? null,
    lastStartId: Number(services.match(/lastStartId=(\d+)/)?.[1] ?? 0),
    fdCount: fds.split('\n').filter(Boolean).length,
    tunFdTargets: fds.split('\n').filter(line => /\/dev\/tun|\btun\b/i.test(line)).length,
  };
}

async function waitOsTeardown(label, startedAt = Date.now(), timeoutMs = 10000) {
  const deadline = startedAt + timeoutMs;
  const observations = [];
  while (Date.now() <= deadline) {
    const native = await invoke('plugin:rays-vpn|status');
    const osState = osSnapshot(deadline);
    const elapsedMs = Date.now() - startedAt;
    observations.push({ ms: elapsedMs, state: native.state, cleanupPending: native.cleanupPending, ...osState });
    if (native.state === 'stopped' && !native.cleanupPending && !osState.tun && !osState.vpnNetwork && !osState.service) {
      console.log(`${label}_teardown=${JSON.stringify({ clearedAtMs: elapsedMs, samples: observations.length, ...osState })}`);
      return;
    }
    if (Date.now() < deadline) await pause(Math.min(500, deadline - Date.now()));
  }
  console.error(`${label}_teardown_failed=${JSON.stringify(observations.at(-1))}`);
  throw new Error(`${label} left the Android TUN/service active beyond the 10-second bound`);
}

async function probeTcp(marker, port) {
  runAdb(['logcat', '-c']);
  const result = runAdb(['shell', 'am', 'start', '-n', 'com.rays.qualification/.ProbeActivity',
    '--es', 'tcp_host', targetHost, '--ei', 'tcp_port', String(port), '--es', 'tcp_mode', 'echo',
    '--es', 'tcp_request', marker, '--es', 'tcp_expected', marker]);
  if (!result.stdout.includes('Starting:')) throw new Error('Separate-UID TCP probe did not start');
  for (let i = 0; i < 40; i += 1) {
    await pause(250);
    const log = runAdb(['logcat', '-d', '-s', 'RaysQualProbe:I', '*:S']).stdout;
    if (log.includes('probe suite complete')) return /tcp PASS/.test(log);
  }
  return false;
}

function statsUsage(stats) {
  return Number(stats?.consumed_quota_bytes ?? 0);
}

function childHasExited(child) {
  return child.exitCode !== null || child.signalCode !== null;
}

function waitForChildExit(child, timeout) {
  return new Promise(resolve => {
    if (childHasExited(child)) return resolve(true);
    const onExit = () => { clearTimeout(timer); resolve(true); };
    const timer = setTimeout(() => {
      child.removeListener('exit', onExit);
      resolve(false);
    }, timeout);
    child.once('exit', onExit);
  });
}

async function stopServerGracefully({ cleanupOnly = false } = {}) {
  const child = apiChild;
  if (!child) return;
  if (!childHasExited(child)) {
    child.kill('SIGINT');
    if (!await waitForChildExit(child, 15000)) {
      if (!cleanupOnly) throw new Error('Owned server did not stop gracefully after SIGINT');
      console.error('cleanup_warning=owned server ignored SIGINT; terminating only the spawned child');
      child.kill('SIGTERM');
      if (!await waitForChildExit(child, 3000)) {
        child.kill('SIGKILL');
        if (!await waitForChildExit(child, 1000)) throw new Error('Owned server could not be reaped during cleanup');
      }
    }
  }
  if (!cleanupOnly && (child.exitCode !== 0 || child.signalCode !== null)) {
    throw new Error('Owned server did not exit successfully after SIGINT');
  }
}

async function cleanup() {
  const attemptCleanup = async (label, action) => {
    try { await action(); }
    catch { console.error(`cleanup_warning=${label} failed`); }
  };
  try {
    if (validatedDisposableAvd) {
      await attemptCleanup('vpn_stop', async () => {
      const current = await invoke('plugin:rays-vpn|status');
      if (current?.generation > 0 && (current.state !== 'stopped' || current.cleanupPending)) {
        await invoke('plugin:rays-vpn|stop', { payload: { generation: current.generation } }).catch(() => {});
        await waitOsTeardown('cleanup').catch(() => {});
      }
      await invoke('disconnect').catch(() => {});
      await invoke('clear_profile').catch(() => {});
      });
    }
    await attemptCleanup('owned_server_stop', () => stopServerGracefully({ cleanupOnly: true }));
    await attemptCleanup('tcp_listener_close', () => tcpListener?.close());
    await attemptCleanup('udp_listener_close', () => udpListener?.close());
    for (const socket of tcpSockets) socket.destroy();
    tcpSockets.clear();
    if (validatedDisposableAvd && madeReverse) await attemptCleanup('adb_reverse_remove', () => runAdb(['reverse', '--remove', `tcp:${apiPort}`], { allowFailure: true }));
    if (validatedDisposableAvd && madeForward) await attemptCleanup('adb_forward_remove', () => runAdb(['forward', '--remove', `tcp:${devtoolsPort}`], { allowFailure: true }));
    if (validatedDisposableAvd && probeInstalled) await attemptCleanup('probe_uninstall', () => runAdb(['uninstall', 'com.rays.qualification'], { allowFailure: true }));
  } finally {
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
}

try {
  if (!fs.existsSync(cli) || !fs.existsSync(probeApk)) throw new Error('CLI or probe APK path does not exist');
  assertTargetHostIsLocal(targetHost);
  const connected = runAdb(['get-state']).stdout.trim();
  if (connected !== 'device') throw new Error(`ADB serial ${serial} is not a connected device`);
  if (!args['avd-name'].startsWith('RaysTask-')) throw new Error('Use a newly created disposable AVD named with the RaysTask- prefix');
  const avdResult = runAdb(['emu', 'avd', 'name']);
  const actualAvdName = avdResult.stdout.trim().split('\n')[0].trim();
  if (actualAvdName !== args['avd-name']) throw new Error(`Selected ADB serial belongs to ${actualAvdName || 'a non-emulator device'}, not the declared disposable AVD`);
  validatedDisposableAvd = true;
  if (!runAdb(['shell', 'pm', 'path', 'com.rays.connect']).stdout.includes('package:')) {
    throw new Error('Install the current debug com.rays.connect APK on the selected isolated emulator first');
  }

  [apiPort, devtoolsPort, tcpPort, udpPort] = await Promise.all([
    freePort('127.0.0.1'), freePort('127.0.0.1'), freePort(targetHost), freePort(targetHost, 'udp'),
  ]);
  const reverseList = runAdb(['reverse', '--list']).stdout;
  const forwardList = runAdb(['forward', '--list']).stdout;
  if (reverseList.split('\n').some(line => line.includes(`tcp:${apiPort}`)) || forwardList.split('\n').some(line => line.includes(`tcp:${devtoolsPort}`))) {
    throw new Error('ADB port collision; rerun to select another temporary port');
  }

  tcpListener = net.createServer(socket => {
    tcpSockets.add(socket);
    socket.once('close', () => tcpSockets.delete(socket));
    tcpCount += 1;
    socket.on('data', data => {
      tcpBytes += data.length;
      tcpObserved += data.toString('utf8');
      socket.write(data);
    });
    socket.on('error', () => {});
  });
  tcpListener.listen(tcpPort, targetHost);
  await new Promise((resolve, reject) => { tcpListener.once('listening', resolve); tcpListener.once('error', reject); });
  udpListener = dgram.createSocket('udp4');
  udpListener.on('message', (data, peer) => {
    udpCount += 1;
    udpBytes += data.length;
    udpListener.send(data, peer.port, peer.address);
  });
  udpListener.bind(udpPort, targetHost);
  await new Promise((resolve, reject) => { udpListener.once('listening', resolve); udpListener.once('error', reject); });

  apiChild = spawn(cli, ['server', '--allow-private-targets', '--listen', `127.0.0.1:${apiPort}`, '--state-dir', stateDir], {
    env: { ...process.env, RAYS_ADMIN_PASSWORD: adminPassword },
    stdio: 'ignore',
  });
  const base = `http://127.0.0.1:${apiPort}`;
  await waitForApi(base);
  const reverse = runAdb(['reverse', `tcp:${apiPort}`, `tcp:${apiPort}`]);
  if (reverse.status !== 0) throw new Error('Could not create the test-owned ADB reverse mapping');
  madeReverse = true;

  let appPid = runAdb(['shell', 'pidof', 'com.rays.connect']).stdout.trim().split(/\s+/)[0];
  if (!appPid) throw new Error('Launch the app before running this smoke test');
  const bindDevtools = () => {
    const result = runAdb(['forward', `tcp:${devtoolsPort}`, `localabstract:webview_devtools_remote_${appPid}`]);
    if (result.status !== 0) throw new Error('Could not create the test-owned WebView forward');
    madeForward = true;
    debugPage = undefined;
  };
  bindDevtools();

  const login = await request(base, '/api/v1/login', 'POST', { password: adminPassword });
  const user = await request(base, '/api/v1/users', 'POST', {
    name: 'Android lifecycle qualification', quota_bytes: 2000000, expires_at: null, max_devices: 1,
  }, login.token);
  const enrollment = await request(base, `/api/v1/users/${encodeURIComponent(user.id)}/enrollment`, 'POST', { ttl_seconds: 900 }, login.token);
  const serverInfo = await request(base, '/api/v1/server-info');
  const profile = await invoke('enroll_device', {
    controlBase: base, oneTimeToken: enrollment.token, serverPublicKey: serverInfo.server_public_key,
    policyPublicKey: serverInfo.policy_public_key, name: 'Android lifecycle qualification',
  });
  if (!profile?.profileSaved) throw new Error('Native enrollment profile was not saved privately');
  const validatedResolver = await invoke('validate_dns_resolver', { resolver });
  if (validatedResolver !== resolver) throw new Error('Native DNS resolver validation returned a different value');
  await evaluate(`localStorage.setItem('rays-dns-resolver',${JSON.stringify(resolver)})`);
  console.log('native_enrollment_and_private_dns_preference=PASS');

  runAdb(['shell', 'am', 'force-stop', 'com.rays.connect']);
  runAdb(['shell', 'am', 'start', '-n', 'com.rays.connect/.MainActivity']);
  await pause(5000);
  appPid = runAdb(['shell', 'pidof', 'com.rays.connect']).stdout.trim().split(/\s+/)[0];
  if (madeForward) runAdb(['forward', '--remove', `tcp:${devtoolsPort}`], { allowFailure: true });
  bindDevtools();
  const restored = await invoke('load_enrolled_profile');
  if (!restored?.profileSaved || restored.name !== 'Android lifecycle qualification') throw new Error('Native profile did not restore after app process restart');
  const privateCheck = await evaluate(`(()=>{const s=JSON.stringify(Object.keys(localStorage).map(k=>[k,localStorage.getItem(k)]));return !s.includes(${JSON.stringify(enrollment.token)})&&!s.includes(${JSON.stringify(serverInfo.server_public_key)})})()`);
  if (!privateCheck) throw new Error('Profile credentials appeared in WebView local storage');
  console.log('private_profile_restart_restore=PASS');

  const dns = await invoke('validate_dns_resolver', { resolver });
  console.log('restored_profile_and_resolver_validated=PASS');
  const client = await invoke('connect');
  if (!client?.socksAddress) throw new Error('Native SOCKS client did not start');
  console.log('native_client_started=PASS');
  const startVpn = async ({ denyConsentFirst = false } = {}) => {
    const startPayload = {
      payload: { socksAddr: '127.0.0.1:1080', dnsResolver: dns, ipv6Enabled: false, mtu: 1400 },
    };
    if (denyConsentFirst) {
      let deniedPrompt = false;
      try {
        await invoke('plugin:rays-vpn|start', startPayload);
      } catch (error) {
        if (!error.message.includes('WebView IPC evaluation timed out') || !answerVpnConsentIfVisible('Cancel')) throw error;
        deniedPrompt = true;
      }
      if (!deniedPrompt) throw new Error('Fresh-AVD consent denial check did not show the Android system confirmation dialog');
      console.log('vpn_consent=DENIED_ON_DISPOSABLE_AVD');
      await waitPluginState('stopped');
      await waitOsTeardown('consent-denied');
    }
    let result;
    try {
      result = await invoke('plugin:rays-vpn|start', startPayload);
    } catch (error) {
      if (!error.message.includes('WebView IPC evaluation timed out') || !answerVpnConsentIfVisible('OK')) throw error;
      console.log('vpn_consent=ACCEPTED_ON_DISPOSABLE_AVD');
      result = { state: 'starting' };
    }
    if (!['starting', 'running'].includes(result.state)) throw new Error('Native Android VPN service refused to start');
    await waitPluginState('running');
    console.log('android_vpn_bridge_running=PASS');
  };
  const stopVpn = async label => {
    const stopStartedAt = Date.now();
    const status = await invoke('plugin:rays-vpn|status');
    await invoke('plugin:rays-vpn|stop', { payload: { generation: status.generation } });
    await invoke('plugin:rays-vpn|stop', { payload: { generation: status.generation } });
    await waitPluginState('stopped', Math.max(1, 10000 - (Date.now() - stopStartedAt)));
    await waitOsTeardown(label, stopStartedAt);
    console.log(`${label}_total_stop_to_os_absence_ms=${Date.now() - stopStartedAt}`);
    await invoke('disconnect');
  };

  await startVpn({ denyConsentFirst: args['consent-denial'] === 'true' });
  const installProbe = runAdb(['install', '-r', probeApk]);
  if (installProbe.status !== 0) throw new Error('Could not install separate-UID probe APK');
  probeInstalled = true;
  const packageUidLine = runAdb(['shell', 'cmd', 'package', 'list', 'packages', '-U', 'com.rays.qualification']).stdout;
  const probeUid = Number(packageUidLine.match(/uid:(\d+)/)?.[1] ?? 0);
  const vpnDump = runAdb(['shell', 'dumpsys', 'connectivity']).stdout;
  const uidRanges = vpnDump.match(/Uids: <\{([^}]+)\}>/)?.[1]?.split(',').map(item => item.trim()) ?? [];
  const included = uidRanges.some(range => {
    const [first, last] = range.split('-').map(Number);
    return probeUid > 0 && probeUid >= first && probeUid <= (last ?? first);
  });
  if (!included) throw new Error('Separate-UID probe is not included in Android VPN UID routing ranges');
  console.log(`probe_uid_in_vpn=${JSON.stringify({ uid: probeUid, included, uidRanges })}`);

  const marker = `rays-vpn-${crypto.randomBytes(8).toString('hex')}-` + 'x'.repeat(20000);
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const tcpPass = await probeTcp(marker, tcpPort);
    if (!tcpPass) throw new Error(`Separate-UID TCP echo failed on request ${attempt + 1}`);
  }
  runAdb(['logcat', '-c']);
  const udpMarker = `rays-udp-${crypto.randomBytes(8).toString('hex')}`;
  const udpLaunch = runAdb(['shell', 'am', 'start', '-n', 'com.rays.qualification/.ProbeActivity',
    '--es', 'udp_host', targetHost, '--ei', 'udp_port', String(udpPort), '--es', 'udp_request', udpMarker, '--es', 'udp_expected', udpMarker,
    '--es', 'dns_host', dnsHost]);
  if (!udpLaunch.stdout.includes('Starting:')) throw new Error('Separate-UID UDP/DNS probe did not start');
  let probeLog = '';
  for (let i = 0; i < 40; i += 1) {
    await pause(250);
    probeLog = runAdb(['logcat', '-d', '-s', 'RaysQualProbe:I', '*:S']).stdout;
    if (probeLog.includes('probe suite complete')) break;
  }
  if (!/udp PASS/.test(probeLog) || !/dns PASS/.test(probeLog)) throw new Error('Separate-UID UDP or controlled DNS probe failed');
  if (!tcpObserved.includes(marker.slice(0, 28))) throw new Error('Owned echo listener did not receive the unique TCP marker');
  console.log(`packet_path=${JSON.stringify({ tcpConnections: tcpCount, tcpPayloadBytes: tcpBytes, udpDatagrams: udpCount, udpPayloadBytes: udpBytes, uniqueTcpMarker: true, controlledDns: true })}`);

  const initial = await request(base, '/api/v1/usage?limit=500&offset=0', 'GET', undefined, login.token);
  const initialRows = Array.isArray(initial) ? initial : initial.usage ?? initial.rows ?? [];
  const before = Number(initialRows.find(row => row.user_id === user.id)?.used_bytes ?? 0);
  await stopVpn('primary');
  await pause(5000);
  const usage = await request(base, '/api/v1/usage?limit=500&offset=0', 'GET', undefined, login.token);
  const rows = Array.isArray(usage) ? usage : usage.usage ?? usage.rows ?? [];
  const after = Number(rows.find(row => row.user_id === user.id)?.used_bytes ?? 0);
  console.log(`client_disconnect_usage=${JSON.stringify({ before, after, delta: after - before, echoTcpBytes: tcpBytes, echoUdpBytes: udpBytes })}`);

  await stopServerGracefully();
  apiChild = spawn(cli, ['server', '--allow-private-targets', '--listen', `127.0.0.1:${apiPort}`, '--state-dir', stateDir], {
    env: { ...process.env, RAYS_ADMIN_PASSWORD: adminPassword }, stdio: 'ignore',
  });
  await waitForApi(base);
  const stats = await request(base, '/api/v1/stats', 'GET', undefined, login.token);
  const persisted = Number(stats.consumed_quota_bytes ?? 0);
  const minimumExpectedTraffic = 2 * (tcpBytes + udpBytes);
  if (persisted < after || persisted < minimumExpectedTraffic || Number(stats.reserved_quota_bytes ?? -1) !== 0) {
    throw new Error(`Graceful same-DB restart did not settle expected session traffic (minimum=${minimumExpectedTraffic}, consumed=${persisted}, reserved=${stats.reserved_quota_bytes})`);
  }
  console.log(`graceful_sigint_restart=${JSON.stringify({ beforeRestart: after, afterRestart: persisted, reservedBytes: stats.reserved_quota_bytes })}`);

  for (let cycle = 2; cycle <= 3; cycle += 1) {
    const reconnect = await invoke('connect');
    if (!reconnect?.socksAddress) throw new Error(`Native reconnect failed in cycle ${cycle}`);
    await startVpn();
    const cycleMarker = `rays-cycle-${cycle}-${crypto.randomBytes(5).toString('hex')}`;
    if (!await probeTcp(cycleMarker, tcpPort)) throw new Error(`TCP marker failed during cycle ${cycle}`);
    await stopVpn(`cycle-${cycle}`);
    console.log(`rapid_start_stop_cycle_${cycle}=PASS`);
  }
  if (args['os-revoke'] === 'true') {
    const reconnect = await invoke('connect');
    if (!reconnect?.socksAddress) throw new Error('Native reconnect failed before OS-revoke test');
    await startVpn();
    runAdb(['shell', 'am', 'start', '-a', 'android.settings.VPN_SETTINGS']);
    let hierarchy = '';
    for (let attempt = 0; attempt < 20; attempt += 1) {
      await pause(250);
      hierarchy = settingsHierarchy();
      if (hierarchy.includes('text="Rays Connect"')) break;
    }
    const raysNode = hierarchy.match(/<node\b[^>]*text="Rays Connect"[^>]*\/>/)?.[0];
    if (!tapNodeBounds(raysNode)) throw new Error('Android VPN Settings did not show a clickable Rays Connect entry');
    let detail = '';
    for (let attempt = 0; attempt < 20; attempt += 1) {
      await pause(250);
      detail = settingsHierarchy();
      if (/text="(?:Disconnect|Disconnect VPN)"/.test(detail)) break;
    }
    const disconnectNode = detail.match(/<node\b[^>]*text="(?:Disconnect|Disconnect VPN)"[^>]*\/>/)?.[0];
    if (!tapNodeBounds(disconnectNode)) throw new Error('Android VPN Settings did not expose a Disconnect action for Rays Connect');
    await waitPluginState('stopped');
    await waitOsTeardown('os-revoke');
    await invoke('disconnect');
    console.log('android_settings_vpn_revoke=PASS');
  }
  console.log('server_owned_listener_pid=' + apiChild.pid);
  console.log('android_lifecycle_smoke=PASS');
} catch (error) {
  console.error(`android_lifecycle_smoke=FAIL (${error.message})`);
  process.exitCode = 1;
} finally {
  await cleanup();
}
