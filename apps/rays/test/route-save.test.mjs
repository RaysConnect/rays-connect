import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { transform } from 'esbuild';

const source = await readFile(new URL('../src/ui/App.tsx', import.meta.url), 'utf8');
const handlers = source.slice(source.indexOf('    const routingSavedNotice'), source.indexOf('    const applyPerAppProxy'))
    + source.slice(source.indexOf('    const addDirectRoute'), source.indexOf('    const removeDirectRoute'));
const compiled = await transform(`export function setup(invoke) {
    let busy = false, routeDraft = '.example.org', routeKind = 'domain_suffix';
    let routingRules = { bypass: [] }, notice = '';
    const lang = 'en', status = {state: 'ready'}, vpnStatus = {state: 'running', cleanupPending: true};
    const isTauri = () => true, t = key => key;
    const selectionRequiresStop = () => true;
    const setBusy = value => { busy = value; };
    const setRoutingRules = value => { routingRules = value; };
    const setNotice = value => { notice = value; };
    const setRouteDraft = value => { routeDraft = value; };
    ${handlers}
    return { submit: () => addDirectRoute({preventDefault(){}}),
        state: () => ({busy, routeDraft, routingRules, notice}) };
}`, { loader: 'ts', format: 'esm' });
const { setup } = await import(`data:text/javascript;base64,${Buffer.from(compiled.code).toString('base64')}`);

test('adding a route while connected persists the native response and clears input only on success', async () => {
    let request;
    const saved = { bypass: [{kind: 'domain_suffix', domain: 'example.org'}] };
    const form = setup(async (command, args) => { request = {command, args}; return {routingRules: saved}; });
    await form.submit();
    assert.deepEqual(request, {command: 'set_routing_rules', args: {rules: saved}});
    assert.deepEqual(form.state(), {busy: false, routeDraft: '', routingRules: saved,
        notice: 'Direct routes saved. Reconnect to apply them.'});
});

test('a rejected route save retains the draft and never reports success or inserts a row', async () => {
    const form = setup(async () => { throw new Error('Invalid direct-route rules'); });
    await form.submit();
    assert.deepEqual(form.state(), {busy: false, routeDraft: '.example.org', routingRules: {bypass: []}, notice: 'invalidRoute'});
});
