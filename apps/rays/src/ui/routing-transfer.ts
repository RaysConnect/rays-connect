import { deflateSync, inflateSync, strFromU8, strToU8 } from 'fflate';

export const MAX_ROUTING_BYTES = 128 * 1024;
export const MAX_ROUTING_RULES = 256;
const prefix = 'rays://routing/1/';

export type RoutingRule =
    | { kind: 'ip'; address: string }
    | { kind: 'cidr'; network: string; prefix: number }
    | { kind: 'domain_exact'; domain: string }
    | { kind: 'domain_suffix'; domain: string };
export type RoutingRules = { bypass: RoutingRule[] };

function parseIpv4(address: string): number[] | undefined {
    const parts = address.split('.');
    if (parts.length !== 4) return undefined;
    const bytes = parts.map(part => Number(part));
    if (parts.some((part, index) => !/^\d{1,3}$/.test(part) || String(bytes[index]) !== part || bytes[index] > 255)) return undefined;
    return bytes;
}

function parseIp(address: string): { bytes: number[]; bits: number } | undefined {
    const ipv4 = parseIpv4(address);
    if (ipv4) return { bytes: ipv4, bits: 32 };
    if (!address.includes(':')) return undefined;
    let input = address;
    if (input.includes('.')) {
        const lastColon = input.lastIndexOf(':');
        const tail = parseIpv4(input.slice(lastColon + 1));
        if (!tail) return undefined;
        const high = ((tail[0] << 8) | tail[1]).toString(16);
        const low = ((tail[2] << 8) | tail[3]).toString(16);
        input = `${input.slice(0, lastColon)}:${high}:${low}`;
    }
    const compressed = input.split('::');
    if (compressed.length > 2) return undefined;
    const parseSide = (side: string) => side ? side.split(':') : [];
    const left = parseSide(compressed[0]);
    const right = compressed.length === 2 ? parseSide(compressed[1]) : [];
    const groups = [...left, ...right];
    if (groups.some(group => !/^[0-9a-fA-F]{1,4}$/.test(group))) return undefined;
    if (compressed.length === 2 ? groups.length >= 8 : groups.length !== 8) return undefined;
    const full = compressed.length === 2 ? [...left, ...Array(8 - groups.length).fill('0'), ...right] : groups;
    const bytes = full.flatMap(group => {
        const value = Number.parseInt(group, 16);
        return [value >> 8, value & 255];
    });
    return { bytes, bits: 128 };
}

function validNetwork(network: string, prefixLength: number): boolean {
    const parsed = parseIp(network);
    if (!parsed || !Number.isInteger(prefixLength) || prefixLength < 0 || prefixLength > parsed.bits) return false;
    for (let bit = prefixLength; bit < parsed.bits; bit++) {
        if ((parsed.bytes[Math.floor(bit / 8)] & (1 << (7 - (bit % 8)))) !== 0) return false;
    }
    return true;
}

function canonicalDomain(value: string, suffix: boolean): string | undefined {
    const domain = suffix && value.startsWith('.') ? value.slice(1) : value;
    if (!domain || domain.length > 253 || domain !== domain.toLowerCase() || domain.endsWith('.')) return undefined;
    if (domain.split('.').some(label => !label || label.length > 63 || label.startsWith('-') || label.endsWith('-') || !/^[a-z0-9-]+$/.test(label))) return undefined;
    return domain;
}

export function validateRoutingRules(value: unknown): RoutingRules {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid routing rules');
    const object = value as Record<string, unknown>;
    if (Object.keys(object).some(key => key !== 'bypass') || !Array.isArray(object.bypass) || object.bypass.length > MAX_ROUTING_RULES) {
        throw new Error('Invalid routing rules');
    }
    const bypass = object.bypass.map((raw): RoutingRule => {
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Invalid routing rule');
        const rule = raw as Record<string, unknown>;
        if (rule.kind === 'ip' && Object.keys(rule).length === 2 && typeof rule.address === 'string' && parseIp(rule.address)) {
            return { kind: 'ip', address: rule.address };
        }
        if (rule.kind === 'cidr' && Object.keys(rule).length === 3 && typeof rule.network === 'string' && typeof rule.prefix === 'number' && validNetwork(rule.network, rule.prefix)) {
            return { kind: 'cidr', network: rule.network, prefix: rule.prefix };
        }
        if ((rule.kind === 'domain_exact' || rule.kind === 'domain_suffix') && Object.keys(rule).length === 2 && typeof rule.domain === 'string') {
            const suffix = rule.kind === 'domain_suffix';
            const domain = canonicalDomain(rule.domain, suffix);
            if (domain) return { kind: rule.kind, domain };
        }
        throw new Error('Invalid routing rule');
    });
    return { bypass };
}

export function encodeRoutingRules(input: RoutingRules): string {
    const rules = validateRoutingRules(input);
    const bytes = strToU8(JSON.stringify(rules));
    if (bytes.length > MAX_ROUTING_BYTES) throw new Error('Routing rules are too large');
    const compressed = deflateSync(bytes, { level: 9 });
    const base64 = btoa([...compressed].map(byte => String.fromCharCode(byte)).join(''));
    return `${prefix}${bytes.length}/${base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')}`;
}

export function decodeRoutingRules(input: string): RoutingRules {
    const text = input.trim();
    if (strToU8(text).length > MAX_ROUTING_BYTES * 2) throw new Error('Routing rules are too large');
    let json = text;
    if (text.startsWith('rays://')) {
        if (!text.startsWith(prefix)) throw new Error('Unsupported routing transfer version');
        const [size, payload, extra] = text.slice(prefix.length).split('/');
        const length = Number(size);
        if (extra !== undefined || !/^\d+$/.test(size) || !Number.isSafeInteger(length) || length < 2 || length > MAX_ROUTING_BYTES || !payload || !/^[\w-]+$/.test(payload)) {
            throw new Error('Invalid routing transfer');
        }
        const compressed = Uint8Array.from(atob(payload.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0));
        json = strFromU8(inflateSync(compressed, { out: new Uint8Array(length) }));
        if (strToU8(json).length !== length) throw new Error('Invalid routing transfer length');
    }
    if (strToU8(json).length > MAX_ROUTING_BYTES) throw new Error('Routing rules are too large');
    return validateRoutingRules(JSON.parse(json));
}
