import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import QRCode from 'qrcode';
import jsQR from 'jsqr';

const bundle = await build({ entryPoints: ['src/ui/routing-transfer.ts'], bundle: true, write: false, format: 'esm', platform: 'node' });
const moduleUrl = 'data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].text).toString('base64');
const { encodeRoutingRules, decodeRoutingRules, validateRoutingRules, MAX_ROUTING_BYTES, MAX_ROUTING_RULES } = await import(moduleUrl);

test('routing rules round trip through transfer text and normalize the .ir suffix', () => {
    const rules = { bypass: [
        { kind: 'ip', address: '192.0.2.8' },
        { kind: 'cidr', network: '2001:db8:abcd::', prefix: 48 },
        { kind: 'domain_exact', domain: 'example.ir' },
        { kind: 'domain_suffix', domain: '.ir' },
    ] };
    const encoded = encodeRoutingRules(rules);
    assert.match(encoded, /^rays:\/\/routing\/1\//);
    assert.deepEqual(decodeRoutingRules(encoded), { bypass: [
        rules.bypass[0], rules.bypass[1], rules.bypass[2], { kind: 'domain_suffix', domain: 'ir' },
    ] });
    assert.deepEqual(decodeRoutingRules(JSON.stringify(rules)).bypass.at(-1), { kind: 'domain_suffix', domain: 'ir' });
});

test('routing transfers reject configs, profiles, malformed rules, and excessive bounds', () => {
    for (const input of [
        'rays://config/1/10/abc',
        'rays://routing/2/10/abc',
        JSON.stringify({ version: 1, device_private_key: 'secret' }),
        JSON.stringify({ bypass: [{ kind: 'domain_suffix', domain: '..ir' }] }),
        JSON.stringify({ bypass: [{ kind: 'cidr', network: '192.0.2.8', prefix: 24 }] }),
        JSON.stringify({ bypass: Array(MAX_ROUTING_RULES + 1).fill({ kind: 'ip', address: '127.0.0.1' }) }),
        'x'.repeat(MAX_ROUTING_BYTES + 1),
    ]) assert.throws(() => decodeRoutingRules(input));
    assert.throws(() => validateRoutingRules({ bypass: [{ kind: 'ip', address: '192.0.2.8', tunnel_token: 'x' }] }));
});

// Verify the actual pixels produced for QR export can be read by our camera decoder.
test('routing QR image scans into the same domain suffix rules', () => {
    const rules = { bypass: ['.ir', '.cn', '.example.com'].map(domain => ({ kind: 'domain_suffix', domain })) };
    const encoded = encodeRoutingRules(rules);
    const qr = QRCode.create(encoded, { errorCorrectionLevel: 'L' });
    const scale = 5, margin = 4, width = (qr.modules.size + margin * 2) * scale;
    const pixels = new Uint8ClampedArray(width * width * 4).fill(255);
    for (let y = 0; y < qr.modules.size; y++) for (let x = 0; x < qr.modules.size; x++) {
        if (!qr.modules.get(y, x)) continue;
        for (let sy = 0; sy < scale; sy++) for (let sx = 0; sx < scale; sx++) {
            const offset = (((y + margin) * scale + sy) * width + (x + margin) * scale + sx) * 4;
            pixels[offset] = pixels[offset + 1] = pixels[offset + 2] = 0;
        }
    }
    const scanned = jsQR(pixels, width, width);
    assert.ok(scanned);
    assert.deepEqual(decodeRoutingRules(scanned.data).bypass.map(rule => rule.domain), ['ir', 'cn', 'example.com']);
});
