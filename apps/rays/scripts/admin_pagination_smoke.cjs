// Run from the repository root after building the CLI and frontend. Exercises the real loopback
// control API with disposable state; prints no credentials or user data.
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const { pathToFileURL } = require('node:url');
const { transform } = require(require.resolve('esbuild', { paths: [path.resolve('apps/rays')] }));

(async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rays-admin-pages-'));
  fs.chmodSync(stateDir, 0o700);
  const password = crypto.randomBytes(24).toString('hex');
  const probe = net.createServer();
  await new Promise(resolve => probe.listen(0, '127.0.0.1', resolve));
  const port = probe.address().port;
  await new Promise((resolve, reject) => probe.close(error => error ? reject(error) : resolve()));
  const base = `http://127.0.0.1:${port}`;
  const cli = process.env.RAYS_CLI_BINARY || './target/debug/rays-connect';
  const server = spawn(cli, ['server', '--listen', `127.0.0.1:${port}`, '--state-dir', stateDir], {
    env: { ...process.env, RAYS_ADMIN_PASSWORD: password },
    stdio: 'ignore',
  });
  try {
    let healthy = false;
    for (let i = 0; i < 100; i++) {
      try {
        healthy = (await fetch(`${base}/health`)).ok;
        if (healthy) break;
      } catch { }
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    if (!healthy) throw new Error('control API did not start');
    const owners = execFileSync('lsof', ['-nP', '-t', `-iTCP:${port}`, '-sTCP:LISTEN'], { encoding: 'utf8' }).trim().split(/\s+/);
    if (owners.length !== 1 || owners[0] !== String(server.pid))
      throw new Error('control listener does not belong to spawned Rays server');

    const login = await fetch(`${base}/api/v1/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    if (!login.ok) throw new Error(`login failed: ${login.status}`);
    const { token } = await login.json();
    const api = async (path, init = {}) => {
      const response = await fetch(`${base}/api/v1${path}`, {
        ...init,
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...init.headers },
      });
      if (!response.ok) throw new Error(`API request failed: ${response.status}`);
      return response.json();
    };

    for (let index = 0; index < 52; index++) {
      await api('/users', {
        method: 'POST',
        body: JSON.stringify({
          name: `Pagination fixture ${String(index).padStart(3, '0')}`,
          quota_bytes: 1024 * 1024,
          duration_seconds: null,
          expires_at: null,
          max_devices: 1,
        }),
      });
    }

    const source = fs.readFileSync('apps/rays/src/ui/logic.ts', 'utf8');
    const compiled = await transform(source, { loader: 'ts', format: 'esm' });
    const logic = await import(`data:text/javascript;base64,${Buffer.from(compiled.code).toString('base64')}`);
    const usersFirst = await api(logic.adminPagePath('users', 0));
    const usersSecond = await api(logic.adminPagePath('users', 1));
    const firstPage = logic.splitAdminPage(usersFirst);
    const secondPage = logic.splitAdminPage(usersSecond);
    if (firstPage.rows.length !== 50 || !firstPage.hasNext) throw new Error('first users page was not bounded at 50 with lookahead');
    if (secondPage.rows.length !== 2 || secondPage.hasNext) throw new Error('second users page did not return the remaining rows');
    const ids = new Set([...firstPage.rows, ...secondPage.rows].map(row => row.id));
    if (ids.size !== 52) throw new Error('user pages contained duplicate or missing records');

    const usageFirst = await api(logic.adminPagePath('usage', 0));
    const usageSecond = await api(logic.adminPagePath('usage', 1));
    if (usageFirst.length !== 51 || usageSecond.length !== 2) throw new Error('usage endpoint pagination did not match the users page contract');
    const devices = await api(logic.adminPagePath('devices', 0));
    if (!Array.isArray(devices) || devices.length > 51) throw new Error('device page exceeded its bounded request');
    const stats = await api('/stats');
    if (stats.total_users !== 52 || stats.total_devices !== 0 || stats.consumed_quota_bytes !== 0) {
      throw new Error('aggregate stats did not reflect the seeded API state');
    }
    console.log(JSON.stringify({ api: true, stats: true, usersPages: [firstPage.rows.length, secondPage.rows.length], usagePages: [usageFirst.length, usageSecond.length], devicesBounded: true }));
  } finally {
    server.kill('SIGTERM');
    await new Promise(resolve => {
      if (server.exitCode !== null || server.signalCode !== null) return resolve();
      const finish = () => { clearTimeout(timeout); resolve(); };
      const timeout = setTimeout(finish, 5000);
      server.once('exit', finish);
    });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
})().catch(error => { console.error(error.message); process.exitCode = 1; });
