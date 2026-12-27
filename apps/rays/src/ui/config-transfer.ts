import { deflateSync, inflateSync, strFromU8, strToU8 } from 'fflate';

export const MAX_CONFIG_BYTES = 1024 * 1024;
const prefix = 'rays://config/1/';

export function encodeConfig(text: string): string {
    const compact = JSON.stringify(JSON.parse(text));
    const bytes = strToU8(compact);
    if (bytes.length > MAX_CONFIG_BYTES) throw new Error('Config is too large');
    const compressed: Uint8Array = deflateSync(bytes, { level: 9 });
    const base64 = btoa(Array.from(compressed, byte => String.fromCharCode(byte)).join(''));
    return `${prefix}${bytes.length}/${base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')}`;
}

export function decodeConfig(input: string): string {
    const text = input.trim();
    if (text.length > MAX_CONFIG_BYTES * 2) throw new Error('Config is too large');
    if (!text.startsWith('rays://')) {
        if (strToU8(text).length > MAX_CONFIG_BYTES) throw new Error('Config is too large');
        JSON.parse(text);
        return text;
    }
    if (!text.startsWith(prefix)) throw new Error('Unsupported config version');
    const [size, payload, extra] = text.slice(prefix.length).split('/');
    const length = Number(size);
    if (extra !== undefined || !/^\d+$/.test(size) || !Number.isSafeInteger(length) || length < 2 || length > MAX_CONFIG_BYTES || !payload || !/^[\w-]+$/.test(payload)) {
        throw new Error('Invalid shared config');
    }
    const compressed = Uint8Array.from(atob(payload.replace(/-/g, '+').replace(/_/g, '/')), ch => ch.charCodeAt(0));
    // Bound allocation even when an imported payload declares a huge output.
    const decoded = inflateSync(compressed, { out: new Uint8Array(length) });
    if (decoded.length !== length) throw new Error('Invalid shared config length');
    const result = strFromU8(decoded);
    JSON.parse(result);
    return result;
}
