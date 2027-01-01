import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { transform } from 'esbuild';

const source = await readFile(new URL('../src/ui/App.tsx', import.meta.url), 'utf8');
const handler = source.slice(source.indexOf('    const pullStatus ='), source.indexOf('    const pullServerStatus ='));
const compiled = await transform(`export function setup(invoke) {
    const isTauri = () => true, androidClient = false;
    const stopped = { state: 'disconnected' };
    let status = { state: 'connected' };
    const setStatus = value => { status = value; };
    ${handler}
    return async () => { await pullStatus(); return status.state; };
}`, { loader: 'ts', format: 'esm' });
const { setup } = await import(`data:text/javascript;base64,${Buffer.from(compiled.code).toString('base64')}`);

test('a missed desktop status response keeps polling until native confirms the state', async () => {
    const replies = [null, { state: 'connected' }, { state: 'disconnected' }];
    const poll = setup(async command => {
        assert.equal(command, 'connection_status');
        const reply = replies.shift();
        if (!reply) throw new Error('temporary IPC error');
        return reply;
    });
    assert.equal(await poll(), 'checking');
    assert.equal(await poll(), 'connected');
    assert.equal(await poll(), 'disconnected');
});
