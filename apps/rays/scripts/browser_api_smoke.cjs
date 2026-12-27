// Run from the repository root against built web and CLI artifacts.
// Uses disposable state and never prints administrator or enrollment credentials.
const { chromium } = require(process.env.RAYS_PLAYWRIGHT_MODULE || 'playwright');
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto'), { spawn, execFileSync } = require('child_process');
(async () => {
    const probe = require('net').createServer();
    await new Promise((resolve, reject) => { probe.once('error', reject); probe.listen(0, '127.0.0.1', resolve); });
    const port = probe.address().port;
    await new Promise((resolve, reject) => probe.close(error => error ? reject(error) : resolve()));
    const base = `http://127.0.0.1:${port}`;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rays-browser-'));
    fs.chmodSync(dir, 0o700);
    const password = crypto.randomBytes(24).toString('hex');
    const server = spawn((process.env.RAYS_CLI_BINARY || './target/debug/rays-connect'), ['server', '--listen', `127.0.0.1:${port}`, '--state-dir', dir, '--web-dir', path.resolve('apps/rays/dist')], { env: { ...process.env, RAYS_ADMIN_PASSWORD: password }, stdio: 'ignore' });
    let browser;
    try {
        let ready = false;
        for (let i = 0; i < 100; i++) {
            if (server.exitCode !== null || server.signalCode !== null)
                throw Error('Qualification server exited before startup');
            try {
                if ((await fetch(`${base}/health`)).ok) {
                    ready = true;
                    break;
                }
            }
            catch { }
            await new Promise(r => setTimeout(r, 100));
        }
        if (!ready) throw Error('Qualification server did not become healthy');
        const owners = execFileSync('lsof', ['-nP', '-t', `-iTCP:${port}`, '-sTCP:LISTEN'], { encoding: 'utf8' }).trim().split(/\s+/);
        if (owners.length !== 1 || owners[0] !== String(server.pid))
            throw Error('Qualification listener does not belong to spawned Rays server');
        browser = await chromium.launch({ executablePath: process.env.RAYS_CHROME_BIN || undefined, headless: true });
        const page = await browser.newPage();
        let errors = [];
        page.on('pageerror', e => errors.push(e.message));
        await page.goto(base);
        await page.getByLabel('Password', { exact: true }).fill(password);
        await page.getByRole('button', { name: 'Administrator sign in', exact: true }).click();
        await page.getByRole('button', { name: 'Users', exact: true }).first().click();
        await page.locator('.heading-actions .primary-button').click();
        await page.getByLabel('Name', { exact: true }).fill('Browser qualification');
        await page.getByRole('button', { name: 'Create user', exact: true }).click();
        await page.getByRole('cell', { name: 'Browser qualification', exact: true }).waitFor();
        await page.getByRole('button', { name: 'Issue enrollment', exact: true }).click();
        await page.getByRole('heading', { name: 'Device enrollment token' }).waitFor();
        const token = await page.locator('.modal textarea').inputValue();
        const info = await (await fetch(`${base}/api/v1/server-info`)).json();
        execFileSync((process.env.RAYS_CLI_BINARY || './target/debug/rays-connect'), ['enroll', '--base', base, '--server-public-key', info.server_public_key, '--output', path.join(dir, 'profile.json')], { env: { ...process.env, RAYS_ENROLLMENT_TOKEN: token }, stdio: 'ignore' });
        await page.locator('.modal-head .icon-button').click();
        await page.getByRole('button', { name: 'Devices', exact: true }).click();
        await page.getByRole('button', { name: 'Revoke', exact: true }).waitFor();
        page.once('dialog', d => d.accept());
        await page.getByRole('button', { name: 'Revoke', exact: true }).click();
        await page.getByText('Revoked', { exact: true }).waitFor();
        if (errors.length)
            throw Error(errors.join(';'));
        console.log(JSON.stringify({ login: true, createUser: true, issueEnrollment: true, enrollDevice: true, revokeDevice: true, pageErrors: errors.length }));
    }
    finally {
        if (browser)
            await browser.close();
        server.kill('SIGTERM');
        await new Promise(r => { server.once('exit', r); setTimeout(r, 5000); });
        fs.rmSync(dir, { recursive: true, force: true });
    }
})().catch(e => { console.error(e.message); process.exitCode = 1; });
