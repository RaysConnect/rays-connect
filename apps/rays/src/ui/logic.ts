export type ProxyState = 'disconnected' | 'ready' | 'connected' | 'connected_direct' | 'reconnecting';

export function isProxyReady(state: string): boolean {
  return state === 'ready' || state === 'connected' || state === 'reconnecting';
}

export type ProxyStatusLabel = 'checkingProxy' | 'connecting' | 'proxyReady' | 'connected' | 'directTraffic' | 'recoveringProxy' | 'disconnected';

export function proxyStatusLabel(state: string): ProxyStatusLabel {
  if (state === 'checking') return 'checkingProxy';
  if (state === 'measuring') return 'connecting';
  if (state === 'ready') return 'proxyReady';
  if (state === 'connected') return 'connected';
  if (state === 'connected_direct' || state === 'connected_udp') return 'directTraffic';
  if (state === 'reconnecting') return 'recoveringProxy';
  return 'disconnected';
}

export function shouldShowProxyFlowError(state: string, hasError: boolean): boolean {
  return hasError && !isProxyReady(state);
}

export function isProxyActive(state: string): boolean {
  return state === 'measuring' || state === 'connected_direct' || state === 'connected_udp' || isProxyReady(state);
}

export function vpnSupportsDirectRouteKinds(kinds: readonly string[]): boolean {
  return kinds.every(kind => ['ip', 'cidr', 'domain_exact', 'domain_suffix'].includes(kind));
}

export function canChangeProxySettings(state: string): boolean {
  return state === 'disconnected';
}

export function selectionRequiresStop(proxyState: string, vpnState: string, cleanupPending = false): boolean {
  return isProxyActive(proxyState) || isSystemVpnStopRequired(vpnState, cleanupPending);
}

export function isMacVpnReady(state: string, socksReady: boolean): boolean {
  return state === 'running' && socksReady;
}

export function macVpnNeedsStop(state: string, cleanupPending = false): boolean {
  return cleanupPending || state === 'starting' || state === 'running' || state === 'stopping' || state === 'cleanup_pending';
}

export function macVpnButtonActive(state: string, cleanupPending: boolean, _socksState: string): boolean {
  return macVpnNeedsStop(state, cleanupPending);
}

export function macVpnStopConfirmed(state: string, cleanupPending: boolean, socksReady: boolean): boolean {
  return state === 'stopped' && !cleanupPending && !socksReady;
}

export function windowsVpnCanStartWithRoutes(routeCount: number): boolean {
  return Number.isInteger(routeCount) && routeCount >= 0 && routeCount <= 256;
}

export function isSystemVpnActive(state: string): boolean {
  return state === 'starting' || state === 'running' || state === 'stopping';
}

export function isSystemVpnStopRequired(state: string, cleanupPending = false): boolean {
  return isSystemVpnActive(state) || cleanupPending;
}

export function localeDirection(lang: 'en' | 'fa'): 'ltr' | 'rtl' {
  return lang === 'fa' ? 'rtl' : 'ltr';
}

export function secureApiBase(raw: string): string {
  if (!raw.trim()) return '';
  const url = new URL(raw.trim());
  const hostname = url.hostname.toLowerCase();
  const loopback = hostname === 'localhost' || hostname === '[::1]' || /^127(?:\.\d{1,3}){3}$/.test(hostname);
  if (url.username || url.password || url.search || url.hash) throw new Error('API URL must not contain credentials, query, or fragment');
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) throw new Error('Remote API URLs must use HTTPS');
  return url.origin;
}

export function shouldUseLocalServerApiOrigin(configuredOrigin: string, environmentOrigin: string): boolean {
  return !configuredOrigin.trim() && !environmentOrigin.trim();
}

export function profileDocumentState(text: string): 'empty' | 'invalid_json' | 'missing_fields' | 'ready' {
  if (!text.trim()) return 'empty';
  let value: unknown;
  try { value = JSON.parse(text); } catch { return 'invalid_json'; }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return 'missing_fields';
  const profile = value as Record<string, unknown>;
  if (profile.version !== 1 || typeof profile.name !== 'string' ||
      typeof profile.server_public_key !== 'string' || typeof profile.device_private_key !== 'string' ||
      typeof profile.tunnel_token !== 'string' || !Array.isArray(profile.endpoints)) return 'missing_fields';
  return 'ready';
}

export function connectionDocumentKind(text: string): 'empty' | 'invalid_json' | 'profile' | 'catalog' | 'invalid' {
  if (!text.trim()) return 'empty';
  let value: unknown;
  try { value = JSON.parse(text); } catch { return 'invalid_json'; }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return 'invalid';
  if ('servers' in value && Array.isArray((value as { servers?: unknown }).servers)) return 'catalog';
  const profile = profileDocumentState(text);
  return profile === 'ready' ? 'profile' : 'invalid';
}

export class ApiError extends Error {
  constructor(readonly status: number, message: string, readonly code = '') { super(message); this.name = 'ApiError'; }
}

export async function apiRequest<T>(base: string, path: string, init: RequestInit = {}, token: string | null = null, fetcher: typeof fetch = fetch, onSessionExpired?: (token: string) => void): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (init.body) headers.set('Content-Type', 'application/json');
  if (token) headers.set('Authorization', `Bearer ${token}`);
  const response = await fetcher(`${base}/api/v1${path}`, { ...init, headers });
  if (!response.ok) {
    if (response.status === 401 && token) onSessionExpired?.(token);
    const detail = (await response.text()).slice(0, 4096);
    let code = '';
    if (response.status === 429 && /error code:\s*1027\b/i.test(detail)) code = 'cloudflare_daily_limit';
    else if (response.status === 400) {
      try {
        const message = JSON.parse(detail)?.error;
        if (message === 'quota cannot be lowered below used and pending bytes') code = 'quota_below_usage';
      } catch { /* Do not expose gateway HTML or arbitrary response bodies. */ }
    }
    throw new ApiError(response.status, `API ${response.status}`, code);
  }
  const body = await response.text();
  return (body ? JSON.parse(body) : {}) as T;
}

export async function healthCheck(base: string, fetcher: typeof fetch = fetch): Promise<boolean> {
  const response = await fetcher(`${base}/health`);
  if (!response.ok) throw new Error('Control API health check failed');
  const contentType = response.headers.get('content-type')?.toLowerCase() ?? '';
  if (contentType.includes('application/json')) {
    const body = await response.json() as { ok?: unknown };
    if (body?.ok === true) return true;
  } else if (contentType.startsWith('text/plain')) {
    if ((await response.text()).trim() === 'ok') return true;
  }
  throw new Error('Response is not a valid control API health result');
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const unit = 1024;
  const names = ['B', 'KB', 'MB', 'GB', 'TB'];
  const index = Math.min(names.length - 1, Math.floor(Math.log(n) / Math.log(unit)));
  return `${(n / Math.pow(unit, index)).toFixed(index ? 1 : 0)} ${names[index]}`;
}

export const ADMIN_PAGE_SIZE = 50;
const ADMIN_PAGE_LOOKAHEAD = ADMIN_PAGE_SIZE + 1;
const ADMIN_MAX_OFFSET = 100_000;
export const ADMIN_MAX_PAGE_INDEX = Math.floor(ADMIN_MAX_OFFSET / ADMIN_PAGE_SIZE);

export function adminPagePath(section: 'users' | 'devices' | 'usage', pageIndex: number): string {
  if (!Number.isSafeInteger(pageIndex) || pageIndex < 0) throw new RangeError('Invalid page index');
  const offset = pageIndex * ADMIN_PAGE_SIZE;
  if (!Number.isSafeInteger(offset) || offset > ADMIN_MAX_OFFSET) throw new RangeError('Page is beyond the API limit');
  return `/${section}?limit=${ADMIN_PAGE_LOOKAHEAD}&offset=${offset}`;
}

export function splitAdminPage<T>(rows: T[]): { rows: T[]; hasNext: boolean } {
  return { rows: rows.slice(0, ADMIN_PAGE_SIZE), hasNext: rows.length > ADMIN_PAGE_SIZE };
}

export function userSaveError(error: unknown, lang: 'en' | 'fa'): string {
  const text = (en: string, fa: string) => lang === 'fa' ? fa : en;
  if (error instanceof ApiError) {
    if (error.code === 'cloudflare_daily_limit') return text('Cloudflare’s daily request limit has been reached. This change was not saved. Restore server access and try again.', 'محدودیت روزانه درخواست‌های کلادفلر پر شده است. تغییر ذخیره نشد؛ پس از بازیابی دسترسی سرور دوباره تلاش کنید.');
    if (error.status === 401 || error.status === 403) return text('Administrator access has expired or was denied. Sign in again to save changes.', 'دسترسی مدیر منقضی یا رد شده است. دوباره وارد شوید.');
    if (error.status === 405) return text('The server gateway does not support user edits. Update its configuration and try again.', 'درگاه سرور ویرایش کاربر را پشتیبانی نمی‌کند. تنظیمات آن باید به‌روز شود.');
    if (error.status === 429) return text('The server is limiting requests. Try saving again later.', 'سرور درخواست‌ها را محدود کرده است. بعداً دوباره تلاش کنید.');
    if (error.code === 'quota_below_usage') return text('Traffic quota must cover usage and pending reservations. Increase it or enable unlimited traffic.', 'سهمیه باید مصرف و رزروهای جاری را پوشش دهد. سهمیه را افزایش دهید یا ترافیک نامحدود را فعال کنید.');
    if (error.status === 400 || error.status === 422) return text('The server rejected these settings. Check the name and limits, then try again.', 'سرور تنظیمات را نپذیرفت. نام و محدودیت‌ها را بررسی کنید.');
    return text('The server could not save this change. Try again when server access is restored.', 'سرور نتوانست تغییر را ذخیره کند. پس از بازیابی دسترسی دوباره تلاش کنید.');
  }
  if (error instanceof Error && error.message === 'invalid') return text('Enter valid traffic, time, and device limits.', 'محدودیت‌های معتبر ترافیک، زمان و دستگاه را وارد کنید.');
  return text('Could not confirm the save. Check your connection and refresh the user list before retrying.', 'ذخیره تأیید نشد. اتصال را بررسی و پیش از تلاش دوباره فهرست کاربران را تازه‌سازی کنید.');
}
