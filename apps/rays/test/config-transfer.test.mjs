import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import QRCode from 'qrcode';
import jsQR from 'jsqr';

const bundle = await build({ entryPoints: ['src/ui/config-transfer.ts'], bundle: true, write: false, format: 'esm', platform: 'node' });
const { encodeConfig, decodeConfig, MAX_CONFIG_BYTES } = await import(`data:text/javascript;base64,${Buffer.from(bundle.outputFiles[0].text).toString('base64')}`);
const profile = { version: 1, name: 'پروفایل آزمون', server_public_key: 'public-test-key', device_private_key: 'private-test-key', tunnel_token: 'test-token', endpoints: [{ id: 'tls', url: 'tls://example.com:443', transport: 'tls', certificate_der: 'x'.repeat(3000) }] };

test('config survives clipboard and rendered QR decoding with Unicode and certificate data', () => {
    const shared = encodeConfig(JSON.stringify(profile));
    const qr = QRCode.create(shared, { errorCorrectionLevel: 'L' });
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
    assert.equal(scanned.data, shared);
    assert.deepEqual(JSON.parse(decodeConfig(scanned.data)), profile);
    assert.deepEqual(JSON.parse(decodeConfig(` \n${shared}\n `)), profile);
});

test('JSON profiles and catalogs stay compatible with import', () => {
    assert.deepEqual(JSON.parse(decodeConfig(JSON.stringify(profile))), profile);
    const catalog = { version: 1, servers: [{ id: 'a', profile }] };
    assert.deepEqual(JSON.parse(decodeConfig(encodeConfig(JSON.stringify(catalog)))), catalog);
});

test('invalid or oversized shared data is rejected before native import', () => {
    for (const input of ['rays://config/2/5/abc', `rays://config/1/${MAX_CONFIG_BYTES + 1}/abc`, 'rays://config/1/0/abc', 'rays://config/1/10/not!base64', 'rays://config/1/12/a', '{invalid', 'x'.repeat(MAX_CONFIG_BYTES + 1)]) {
        assert.throws(() => decodeConfig(input));
    }
});
