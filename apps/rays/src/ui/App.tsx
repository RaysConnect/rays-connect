import DialogFocus from './DialogFocus';
import { Signal } from './Signal';
import { version as appVersion } from '../../package.json';
import { useEffect, useMemo, useRef, useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import QRCode from 'qrcode';
import { readText, writeText } from '@tauri-apps/plugin-clipboard-manager';
import { scan, Format, checkPermissions, requestPermissions, cancel as cancelScan } from '@tauri-apps/plugin-barcode-scanner';
import { encodeConfig, decodeConfig } from './config-transfer';
import CameraImport from './CameraImport';
import StyledPicker from './StyledPicker';
import TransportProbe from './TransportProbe';
import RoutingTransfer from './RoutingTransfer';
import CloudflareAccounts from './CloudflareAccounts';
import CloudflareOverview from './CloudflareOverview';
import WarpRouting from './WarpRouting';
import {mergeUserUsage,selectedUsage,type UsagePeriod} from './user-usage';
import UserEditor, { type ManagedUser } from './UserEditor';
import { ADMIN_MAX_PAGE_INDEX, adminPagePath, apiRequest, connectionDocumentKind, formatBytes, healthCheck, canChangeProxySettings, isMacVpnReady, macVpnButtonActive as getMacVpnButtonActive, windowsVpnCanStartWithRoutes, macVpnNeedsStop, macVpnStopConfirmed, isProxyActive, isProxyReady, isSystemVpnActive, isSystemVpnStopRequired, selectionRequiresStop, localeDirection, proxyStatusLabel, shouldShowProxyFlowError, secureApiBase, shouldUseLocalServerApiOrigin, splitAdminPage } from './logic';
import { ChevronLeft, ChevronRight, Pencil, Trash2, QrCode, KeyRound, Settings, Camera, Share2, Activity, ArrowDownToLine, ArrowUpRight, Check, ChevronDown, CircleHelp, Copy, Globe2, LayoutDashboard, LockKeyhole, Moon, MoreHorizontal, PanelLeftClose, PanelLeftOpen, Plus, Power, RefreshCw, Search, Server, Shield, Sun, Users, Wifi, WifiOff, X } from 'lucide-react';
type Lang = 'en' | 'fa';
type Mode = 'settings' | 'client' | 'routing' | 'admin' | 'server' | 'cloudflare' | 'warp';
type StartupSettings = { startOnStartup: boolean; autoConnectOnStart: boolean; startMinimized: boolean; minimizeOnClose: boolean };
const startupDefaults: StartupSettings = { startOnStartup: false, autoConnectOnStart: false, startMinimized: false, minimizeOnClose: true };
type ConnectionMode = 'socks' | 'vpn';
type BypassRule = { kind: 'ip'; address: string } | { kind: 'cidr'; network: string; prefix: number } | { kind: 'domain_exact' | 'domain_suffix'; domain: string };
type RoutingRules = { bypass: BypassRule[] };
type ApplicationPolicy = 'all' | 'include' | 'exclude';
type ClientPreferences = { mode: ConnectionMode; routingRules: RoutingRules; applicationPolicy: ApplicationPolicy; applications: string[] };
type LocalServerStatus = {
    running: boolean;
    address?: string | null;
    serverPublicKey?: string | null;
};
type CloudflarePlan = {
    hostname: string;
    upstream: string;
    tunnelName: string;
    tunnelId?: string | null;
    connectorTokenReady: boolean;
};
type ConnectorStatus = {
    state: string;
    metricsAddress?: string | null;
};
type CloudflareStatus = {
    plan: CloudflarePlan | null;
    connector: ConnectorStatus;
};
type Tab = 'overview' | 'users' | 'devices';
type VpnStatus = {
    state: string;
    generation?: number;
    error?: string | null;
    cleanupPending?: boolean;
    socksReady?: boolean;
    interface?: string | null;
};
type Status = {
    state: string;
    endpoint?: string | null;
    activeFlows?: number;
    socksAddress?: string | null;
    error?: string | null;
    serverId?: string | null;
};
type SystemStats = {
    total_users: number;
    total_devices: number;
    active_devices: number;
    revoked_devices: number;
    consumed_quota_bytes: number;
    reserved_quota_bytes: number;
    active_leased_devices: number;
    pending_allowances: number;
    policy_version: number;
};
const stopped: Status = { state: 'disconnected' };
const vpnStopped: VpnStatus = { state: 'stopped', generation: 0, error: null };
const isAndroidApp = () => isTauri() && /android/i.test(navigator.userAgent);
const isMacApp = () => isTauri() && /macintosh|mac os/i.test(navigator.userAgent);
const isLinuxApp = () => isTauri() && /linux/i.test(navigator.userAgent) && !/android/i.test(navigator.userAgent);
const isWindowsApp = () => isTauri() && /windows/i.test(navigator.userAgent);
const copy = {
    en: { editUser: 'Edit user', deleteUser: 'Delete user', dismissNotification: 'Dismiss notification', shareRouting: 'Share routing QR', routingQrTooLarge: 'Too many rules for one QR code. Export a file instead.', routingTransferFailed: 'Could not transfer routing rules. Check the file or QR code.', routingShareHint: 'Scan this QR code to import these direct routes.', routingSharePrivacy: 'Only routing rules are shared. Connection credentials are not included.', exportRoutingFile: 'Export file', importRouting: 'Import routes', routingImportHint: 'Import a routing JSON file or scan a routing QR code to replace the current direct routes.', chooseRoutingFile: 'Choose file', scanRoutingQr: 'Scan QR code', routingCameraHint: 'Point the camera at a routing QR code.', savePassword: 'Save password', forgetPassword: 'Forget saved password', credentialError: 'Could not access secure password storage.', unlimited: 'Unlimited', unlimitedTraffic: 'Unlimited traffic', policyIngressUnavailable: 'Cannot reach the server. System VPN has not started.', startupTitle: 'Startup', startOnStartup: 'Start on system startup', autoConnectOnStart: 'Auto-connect when the app starts', startMinimized: 'Start minimized in the system tray', minimizeOnClose: 'Minimize on close', closeToTrayHint: 'Closing the window keeps Rays Connect running. Click its tray or Dock icon to reopen it. Choose Quit to exit.', desktopStartupOnly: 'System startup and tray options are available on desktop.', startupHint: 'Startup options apply on the next launch. Minimize on close applies immediately.', settingsSaved: 'Settings saved', settingsFailed: 'Could not save settings. Try again.', shareConfig: 'Share config', copyConfig: 'Copy config', importClipboard: 'Import from clipboard', importCamera: 'Import from camera', cameraHint: 'Point your camera at a Rays config QR code.', cameraFailed: 'Camera unavailable or permission denied. You can import from clipboard instead.', shareHint: 'Scan this code with Rays Connect on another device.', sharePrivate: 'This config grants access to your connection. Share it only with someone you trust.', qrTooLarge: 'This config is too large for one QR code. Use Copy config instead.', clipboardFailed: 'Could not access the clipboard.', configCopied: 'Config copied', transferFailed: 'Could not read this config.', overview: 'Overview', users: 'Users', devices: 'Devices', usage: 'Usage', workspace: 'WORKSPACE', account: 'ACCOUNT', settings: 'Settings', cancel: 'Cancel', help: 'Help center', admin: 'Admin console', client: 'Rays Connect', online: 'Control API reachable', offline: 'Control API unavailable', connect: 'Start proxy', disconnect: 'Stop proxy', vpnConnect: 'Start VPN', vpnDisconnect: 'Stop VPN', connectionTitle: 'Connection', connectionSubtitle: 'Select a profile, then tap to connect.', sessionEmpty: 'Start a connection to see activity.', sessionActivity: 'Session activity', changeProfile: 'Change', profileTransportHint: 'Add a profile from a file, QR code or clipboard.', reviewVpnSetup: 'Review VPN setup', vpnStarting: 'Starting system VPN…', vpnStopping: 'Stopping system VPN…', vpnRunning: 'VPN ready', vpnStopped: 'System VPN stopped', vpnFailed: 'System VPN failed', vpnStartError: 'Could not start the system VPN. Check adapter authorization and try again.', vpnStopError: 'Could not stop the system VPN. Verify route cleanup before retrying.', macVpnAwaiting: 'SOCKS is ready, but no administrator-authorized macOS VPN helper is running. System routes are not active.', macVpnPreparing: 'Start VPN checks the connection and installs the VPN helper. Approve the macOS prompt to continue.', macVpnHelperNeededShort: 'VPN helper required', macVpnConnectError: 'Could not reach the configured server through the local proxy. VPN routes were not changed.', macVpnSetupTitle: 'macOS VPN helper', macVpnSetupBody: 'Start VPN handles setup inside Rays Connect. macOS may ask for administrator approval to install or update the VPN helper. Your password stays in the system prompt.', macVpnCleanup: 'Restoring macOS routes. The SOCKS connection will stay open until cleanup is confirmed.', macVpnUnavailable: 'macOS VPN needs the packaged, administrator-authorized helper. This platform does not have a qualified helper.', macVpnSocksUnavailable: 'VPN helper is running, but the SOCKS client is not ready.', macVpnRouteBlocked: 'This route combination cannot be applied by the macOS VPN helper.', macVpnRetry: 'Set up VPN', vpnNote: 'Rays Connect itself is excluded so its transport stays reachable. Other apps follow your all/include/exclude selection. Bridge readiness does not verify end-to-end traffic.', vpnDnsResolver: 'Android VPN DNS resolver (IPv4)', vpnDnsNote: 'DNS is sent through the selected exit over TCP. Use a reachable IPv4 resolver; no physical-network DNS fallback is used.', invalidDnsResolver: 'Enter a valid unicast IPv4 DNS resolver before connecting.', androidProtected: 'System VPN mode routes other apps through Rays Connect. The Rays app itself bypasses the VPN to keep its encrypted transport reachable.', connected: 'Traffic flowing', disconnected: 'Proxy stopped', ready: 'Private traffic, your way', protected: 'Local SOCKS5 proxy. Configure apps to use it; system VPN mode is not enabled.', profile: 'Connection profile', protocolOverride: 'Transport endpoint', automaticEndpoint: 'Auto · choose the best endpoint', endpointAppliesNext: 'Selection applies to the next connection.', manualEndpointHint: 'Manual selection uses only this endpoint and does not fall back.', endpointSetError: 'Could not change the endpoint. Stop the proxy and try again.', import: 'Import profile', enrollDevice: 'Enroll this device', controlOrigin: 'Control server origin', saveOrigin: 'Save control origin', originHint: 'Use an HTTPS origin for remote servers. HTTP is allowed for loopback only. Changing the origin signs out the current administrator.', oneTimeToken: 'One-time enrollment token', policyPin: 'Policy public key pin (optional)', deviceName: 'Device name', enrollAction: 'Enroll and add profile', enrollSuccess: 'Device enrolled and profile added', enrollError: 'Enrollment failed. Check the server address, pins, token, and device name.', enrollSaveError: 'The enrollment succeeded, but the private profile could not be saved. It remains available until you close the app; retry saving it before exiting.', savedProfileError: 'The saved enrollment profile could not be read safely. Remove it and enroll this device again.', enrollStorage: 'The validated profile is saved in this app’s private data directory so it remains available after restart.', profileSaveWarning: 'The enrolled profile is available for this session but could not be saved privately. Retry saving it before you exit.', retrySaveProfile: 'Retry private save', profileSaveSuccess: 'The enrolled profile is now saved privately.', profileSaveRetryError: 'The profile is still available for this session, but private saving failed again. Keep the app open and retry.', drop: 'Paste a profile or server catalog JSON, or choose a file', choose: 'Choose file', connectHint: 'Import a profile or server catalog JSON to get started.', thisMonth: 'Current month', dataUsed: 'Data used', activeDevices: 'Active devices', registeredDevices: 'registered', session: 'Current session', noUsers: 'No users yet', noDevices: 'No devices yet', noUsage: 'Usage data is not available', usersDesc: 'Manage accounts, access limits, and traffic usage.', devicesDesc: 'Devices registered to user accounts will appear here.', usageDesc: 'Usage summaries will appear once the API provides them.', search: 'Search', searchPage: 'Search this page', searchShortcut: '⌘ / Ctrl K', collapseMenu: 'Collapse sidebar', expandMenu: 'Expand sidebar', pageLabel: 'Page {page}', previousPage: 'Previous', nextPage: 'Next', preview: 'Preview', reserved: 'Reserved', noMatchPage: 'No matches on this page', name: 'Name', email: 'Email', status: 'Status', joined: 'Joined', device: 'Device', lastSeen: 'Last seen', user: 'User', traffic: 'Traffic', period: 'Period', refresh: 'Refresh', language: 'Language', theme: 'Appearance', light: 'Light', dark: 'Dark', english: 'English', persian: 'فارسی', clientView: 'Connection', administrator: 'Administrator', server: 'Server', notConfigured: 'Not configured', signOut: 'Sign out', noProfiles: 'No profile loaded', importSuccess: 'Profile imported', connecting: 'Connecting…', loading: 'Loading…', retry: 'Try again', apiNote: 'Connect the Rays control API to manage your workspace.', overviewDescription: 'Live view of users, devices, and quota use on your control server.', importError: 'Could not read that profile.', profileTooLarge: 'Choose a profile or catalog file no larger than 1 MiB.', connectError: 'Could not connect. Check your profile and try again.', disconnectError: 'Could not disconnect.', empty: 'No data to display', updated: 'Current API state', monthly: 'Current period', all: 'All users', viewAll: 'View all', secure: 'End-to-end encrypted', latency: 'Latency', notMeasured: '—', profileHelp: 'Imported profiles stay in app memory. Enrolled profiles are saved in a private app-data file; credentials are not sent to the control API.', apiError: 'Could not load this section.', signIn: 'Administrator sign in', password: 'Password', signInHint: 'Sign in to manage this workspace.', signInError: 'Sign in failed. Check your password.', notAvailable: 'This section is not available from the API yet.', createUser: 'Create user', quotaGb: 'Quota (GB)', validDays: 'Valid for (days)', maxDevices: 'Maximum devices', quota: 'Quota', used: 'Used', expires: 'Expires', duration: 'Duration', pending: 'Ready to validate', desktopOnly: 'SOCKS profiles and proxy controls require the Rays Connect native desktop or mobile app.', proxyReady: 'SOCKS proxy ready', flows: 'active flows', validProfile: 'Validated by the desktop app before use.', loaded: 'Validated and ready', publicKey: 'Public key', userId: 'User ID', revoked: 'Revoked', issueEnrollment: 'Issue enrollment', revoke: 'Revoke', enrollmentTitle: 'Device enrollment token', enrollmentExpires: 'One time token • expires in 10 minutes', copyToken: 'Copy token', copySuccess: 'Token copied', confirmRevoke: 'Revoke this device? It will lose access immediately.', confirmTitle: 'Confirm action', confirmRevokeDescription: 'This device will no longer be able to connect.', selectionConfirmTitle: 'Change connection selection?', selectionConfirmDescription: 'This stops the active proxy or system VPN and closes current flows. The new selection is applied while disconnected; start the selected mode again when ready.', selectionStopApply: 'Stop & apply', active: 'Active', currentUsage: 'Current quota totals', total: 'Total', checkingProxy: 'Checking proxy state…', unsafeApiUrl: 'Remote control API must use HTTPS.', totp: 'Authenticator code (optional)', invalidProfileJson: 'The profile is not valid JSON.', invalidProfileFields: 'The profile is missing required fields.', flowError: 'A SOCKS request could not be sent through the tunnel.', recoveringProxy: 'Recovering tunnel…', serverTitle: 'Local Rays server', serverDesc: 'Run a private control API on this device. It only listens on loopback.', serverStart: 'Start local server', serverStop: 'Stop server', serverPassword: 'Admin password', serverTotp: 'TOTP seed (optional)', publicBase: 'Public HTTPS origin (optional)', egressSocks: 'Optional loopback SOCKS egress gateway', egressDirectNote: 'Without a gateway, destination servers see this controller’s public IP.', egressGatewayNote: 'Destinations use the configured SOCKS gateway. UDP is unavailable in this mode; gateway failures stop traffic.', invalidEgressSocks: 'Enter a loopback address and nonzero port, such as 127.0.0.1:1080.', serverRunning: 'Server running on this device', serverStopped: 'Server stopped', serverKey: 'Server public key', serverApiNotice: 'The local API will be used for administration while it is running.', serverDesktopOnly: 'The local server is available in the desktop app.', clearProfileError: 'Could not stop the proxy and clear its profile.', serverSelection: 'Server selection', automaticSelection: 'Automatic · lowest authenticated latency', connectedServer: 'Connected server', selectionAppliesNext: 'Selection applies to the next connection.', serverCatalogCount: '{count} server profiles', manualServerHint: 'Manual selection authenticates only that server and does not fall back.', provisionStatusError: 'Could not read saved Cloudflare provisioning status.', provisionError: 'Cloudflare inspection or provisioning failed. Check the token, IDs, permissions, and saved checkpoint.', provisionTitle: 'Cloudflare tunnel provisioning', provisionHint: 'Inspect makes read-only API requests. Apply creates or updates the tunnel and DNS record.', cloudflareToken: 'Cloudflare API token', accountId: 'Account ID', zoneId: 'Zone ID', hostname: 'Public hostname', upstream: 'Local server origin', inspectPlan: 'Inspect plan', applyPlan: 'Apply plan', planReview: 'Plan ready for review', tunnelName: 'Tunnel name', tunnelId: 'Tunnel ID', tokenSaved: 'Connector credential is saved in a private app file.', applyWarning: 'Applying this plan changes Cloudflare resources and may expose this hostname publicly. Configure Cloudflare Access separately if needed.', connectorTitle: 'cloudflared connector', connectorHint: 'Start the installed connector using its absolute binary path. The credential stays in a private app file and is never passed in command arguments.', cloudflaredPath: 'Absolute cloudflared binary path', connectorStart: 'Start connector', connectorStop: 'Stop connector', connectorReady: 'Connected to Cloudflare edge', connectorRunning: 'Starting', connectorStopped: 'Stopped', connectorFailed: 'Failed', connectorError: 'Could not start or stop cloudflared. Verify the binary path and saved connector credential.', connectorMetrics: 'Local metrics endpoint', mobileProvisioningUnavailable: 'Cloudflare provisioning and connector controls are available only in the native desktop app.', serverError: 'Could not start or stop the local server.', routingPage: 'Routing', manageRouting: 'Manage routing', backToClient: 'Back to client', routingCount: '{count} direct rules', routingSummary: 'Direct destinations are shared across SOCKS and supported VPN modes.', routingPageHint: 'Choose which destinations go directly from this device and which apps use the Android VPN.', connectionMode: 'Connection mode', socksMode: 'SOCKS proxy', vpnMode: 'System VPN', vpnUnsupported: 'A system VPN adapter is not installed and qualified for this platform yet.', vpnAppsNote: 'Per-app proxy selection is not available yet. Android VPN currently routes all apps except Rays Connect.', perAppProxy: 'Per-app proxy', routingRules: 'Direct routes', routingHint: 'Matched destinations connect directly from this device, outside Rays encryption and quota. Other traffic uses the tunnel and never falls back to direct if the tunnel fails.', addRoute: 'Add direct route', routeType: 'Destination type', routeIp: 'IP address', routeCidr: 'IP network (CIDR)', routeExactDomain: 'Exact domain', routeDomainSuffix: 'Domain and subdomains', routePlaceholderIp: '203.0.113.8', routePlaceholderCidr: '192.168.1.0/24', routePlaceholderDomain: 'example.org', removeRoute: 'Remove route', invalidRoute: 'Enter a valid IP, CIDR, or domain.', directRouteVpnDomainUnsupported: 'Domain routes cannot yet be matched inside VPN mode. Remove them or use SOCKS mode.', modeSaved: 'Connection mode saved.', routesSaved: 'Direct routes saved.', preferencesUnavailable: 'Connection settings could not be loaded safely.', appPolicy: 'VPN app routing', appAll: 'All apps', appInclude: 'Tunnel only these apps', appExclude: 'Send these apps direct', packageIds: 'Android package IDs', packageIdsHint: 'Enter one package ID per line, such as com.example.browser. Rays Connect always stays outside its own VPN.', appPolicySaved: 'VPN app routing saved.', invalidPackageIds: 'Enter up to 64 valid Android package IDs, one per line.', appSelectionUnavailable: 'Per-app routing is only available on Android.', socksModeHint: 'Only apps configured to use the proxy send traffic through it.', vpnModeHint: 'Use the system VPN with your routing rules.', vpnModeUnavailable: 'A system VPN adapter is not installed and qualified for this platform yet.', domainVpnWarning: 'Domain rules require names from the VPN DNS; apps using their own encrypted DNS may supply only IP addresses.', appsUnavailable: 'Per-app routing is available only in Android VPN mode.', saveApps: 'Save app routing', directTraffic: 'Direct-route traffic (not encrypted)', noDirectRoutes: 'No direct routes are configured.', routingDomainCaveat: 'Domain rules match names resolved through the VPN. Use .ir, .cn, or .example.com for an entire suffix. IP/CIDR rules match literal IP destinations.', macVpnDomainCaveat: 'Exact and suffix domain rules go direct using the physical network and its captured DNS. Unmatched names stay tunneled. CIDR rules match literal IP destinations only; they do not classify the IP behind a hostname. Active-session edits are staged until the next VPN reconnect.', routeAdded: 'Direct route added.', allAppsRequired: 'All apps mode does not take a package list.' },
    fa: { editUser: 'ویرایش کاربر', deleteUser: 'حذف کاربر', dismissNotification: 'بستن اعلان', shareRouting: 'اشتراک QR مسیرها', routingQrTooLarge: 'تعداد قواعد برای یک QR زیاد است. فایل صادر کنید.', routingTransferFailed: 'انتقال قواعد ممکن نشد. فایل یا QR را بررسی کنید.', routingShareHint: 'برای وارد کردن مسیرهای مستقیم این QR را اسکن کنید.', routingSharePrivacy: 'فقط قواعد مسیر به اشتراک گذاشته می‌شوند، نه اطلاعات اتصال.', exportRoutingFile: 'خروجی فایل', importRouting: 'ورود مسیرها', routingImportHint: 'با فایل JSON یا QR، مسیرهای مستقیم فعلی را جایگزین کنید.', chooseRoutingFile: 'انتخاب فایل', scanRoutingQr: 'اسکن QR', routingCameraHint: 'دوربین را به سمت QR مسیرها بگیرید.', savePassword: 'ذخیره گذرواژه', forgetPassword: 'حذف گذرواژه ذخیره‌شده', credentialError: 'دسترسی به محل امن گذرواژه ممکن نشد.', unlimited: 'نامحدود', unlimitedTraffic: 'ترافیک نامحدود', policyIngressUnavailable: 'دسترسی به سرور ممکن نیست. VPN سیستم راه‌اندازی نشده است.', minimizeOnClose: 'کوچک‌سازی هنگام بستن', closeToTrayHint: 'بستن پنجره برنامه را فعال نگه می‌دارد. برای باز کردن، روی آیکون برنامه کلیک کنید. برای خروج، گزینه خروج را انتخاب کنید.', startupTitle: 'راه‌اندازی', startOnStartup: 'اجرا هنگام شروع سیستم', autoConnectOnStart: 'اتصال خودکار هنگام اجرای برنامه', startMinimized: 'شروع کوچک‌شده در سینی سیستم', desktopStartupOnly: 'شروع سیستم و سینی سیستم فقط در نسخه دسکتاپ در دسترس هستند.', startupHint: 'تنظیمات راه‌اندازی در اجرای بعدی اعمال می‌شوند. کوچک‌سازی هنگام بستن بلافاصله اعمال می‌شود.', settingsSaved: 'تنظیمات ذخیره شد', settingsFailed: 'ذخیره تنظیمات انجام نشد.', shareConfig: 'اشتراک پیکربندی', copyConfig: 'کپی پیکربندی', importClipboard: 'ورود از کلیپ‌بورد', importCamera: 'ورود از دوربین', cameraHint: 'دوربین را روی کد QR پیکربندی Rays بگیرید.', cameraFailed: 'دوربین در دسترس نیست یا مجوز داده نشده است.', shareHint: 'این کد را با Rays Connect در دستگاه دیگر اسکن کنید.', sharePrivate: 'پیکربندی فقط با فرد مورد اعتماد به اشتراک گذاشته شود.', qrTooLarge: 'پیکربندی برای یک کد QR بزرگ است. از کپی استفاده کنید.', clipboardFailed: 'دسترسی به کلیپ‌بورد انجام نشد.', configCopied: 'پیکربندی کپی شد', transferFailed: 'خواندن پیکربندی انجام نشد.', overview: 'نمای کلی', users: 'کاربران', devices: 'دستگاه‌ها', usage: 'مصرف', workspace: 'فضای کاری', account: 'حساب', settings: 'تنظیمات', cancel: 'لغو', help: 'راهنما', admin: 'مدیریت', client: 'Rays Connect', online: 'رابط کنترل در دسترس است', offline: 'رابط کنترل در دسترس نیست', connect: 'شروع پروکسی', disconnect: 'توقف پروکسی', vpnConnect: 'شروع VPN', vpnDisconnect: 'توقف VPN', connectionTitle: 'اتصال', connectionSubtitle: 'پروفایل را انتخاب کنید و برای اتصال دکمه را بزنید.', sessionEmpty: 'برای دیدن فعالیت، اتصال را شروع کنید.', sessionActivity: 'فعالیت اتصال', changeProfile: 'تغییر', profileTransportHint: 'پروفایل را از فایل، کد QR یا کلیپ‌بورد اضافه کنید.', reviewVpnSetup: 'بررسی راه‌اندازی VPN', vpnStarting: 'در حال شروع VPN سیستمی…', vpnStopping: 'در حال توقف VPN سیستمی…', vpnRunning: 'VPN آماده است', vpnStopped: 'VPN سیستمی متوقف است', vpnFailed: 'VPN سیستمی با خطا روبه‌رو شد', vpnStartError: 'شروع VPN سیستمی ممکن نشد. مجوز آداپتور را بررسی و دوباره تلاش کنید.', vpnStopError: 'توقف VPN سیستمی ممکن نشد. پیش از تلاش دوباره، پاک‌سازی مسیر را بررسی کنید.', macVpnAwaiting: 'پروکسی SOCKS آماده است، اما راهبر VPN مک با مجوز مدیر اجرا نشده است. مسیرهای سیستمی فعال نیستند.', macVpnPreparing: 'شروع VPN اتصال را بررسی می‌کند و راهبر VPN را نصب می‌کند. برای ادامه، درخواست macOS را تأیید کنید.', macVpnHelperNeededShort: 'راهبر VPN لازم است', macVpnConnectError: 'اتصال به سرور از مسیر پروکسی محلی ممکن نشد. مسیرهای VPN تغییری نکردند.', macVpnSetupTitle: 'راهبر VPN مک', macVpnSetupBody: 'راه‌اندازی VPN داخل Rays Connect انجام می‌شود. macOS ممکن است برای نصب یا به‌روزرسانی راهبر مجوز مدیر بخواهد. رمز شما فقط در درخواست سیستم وارد می‌شود.', macVpnCleanup: 'مسیرهای مک در حال بازگردانی هستند. اتصال SOCKS تا تأیید پاک‌سازی باز می‌ماند.', macVpnUnavailable: 'VPN مک به راهبر بسته‌بندی‌شده و مجازشده توسط مدیر نیاز دارد. برای این سکو راهبر ارزیابی‌شده‌ای موجود نیست.', macVpnSocksUnavailable: 'راهبر VPN اجرا است، اما پروکسی SOCKS آماده نیست.', macVpnRouteBlocked: 'برای جلوگیری از حلقهٔ مسیریابی، VPN مک به فهرست خالی مسیرهای مستقیم نیاز دارد. مسیرها را حذف کنید یا حالت SOCKS را به‌کار ببرید.', macVpnRetry: 'راه‌اندازی VPN', vpnNote: 'خود Rays Connect برای دسترسی به ارتباط مستثنا است. برنامه‌های دیگر از انتخاب همه/فهرست‌شده پیروی می‌کنند؛ آماده‌بودن پل عبور کامل ترافیک را تأیید نمی‌کند.', vpnDnsResolver: 'حل‌کننده DNS برای VPN اندروید (IPv4)', vpnDnsNote: 'درخواست‌های DNS از مسیر انتخاب‌شده و با TCP عبور می‌کنند. یک حل‌کننده IPv4 در دسترس وارد کنید؛ از DNS شبکه فیزیکی جایگزین استفاده نمی‌شود.', invalidDnsResolver: 'پیش از اتصال، نشانی IPv4 معتبر و تک‌پخشی برای DNS وارد کنید.', androidProtected: 'حالت VPN سیستمی ترافیک برنامه‌های دیگر را از Rays Connect عبور می‌دهد. خود برنامه برای دسترسی به ارتباط رمزگذاری‌شده از VPN عبور نمی‌کند.', connected: 'ترافیک در حال عبور', disconnected: 'پروکسی متوقف است', ready: 'مسیر خصوصی برای ترافیک شما', protected: 'پروکسی محلی SOCKS5؛ برنامه‌ها را برای استفاده از آن پیکربندی کنید. حالت VPN سیستمی فعال نیست.', profile: 'پروفایل اتصال', protocolOverride: 'مسیر انتقال', automaticEndpoint: 'خودکار · انتخاب بهترین مسیر', endpointAppliesNext: 'انتخاب برای اتصال بعدی اعمال می‌شود.', manualEndpointHint: 'انتخاب دستی فقط از همین مسیر استفاده می‌کند و جایگزین ندارد.', endpointSetError: 'تغییر مسیر ممکن نشد. پروکسی را متوقف و دوباره تلاش کنید.', import: 'افزودن پروفایل', enrollDevice: 'ثبت این دستگاه', controlOrigin: 'نشانی سرور کنترل', saveOrigin: 'ذخیره نشانی کنترل', originHint: 'برای سرور راه‌دور از HTTPS استفاده کنید. HTTP فقط برای نشانی محلی مجاز است. با تغییر نشانی، مدیر فعلی خارج می‌شود.', oneTimeToken: 'کد یک‌بارمصرف ثبت', policyPin: 'اثر انگشت کلید عمومی سیاست (اختیاری)', deviceName: 'نام دستگاه', enrollAction: 'ثبت و افزودن پروفایل', enrollSuccess: 'دستگاه ثبت و پروفایل افزوده شد', enrollError: 'ثبت ناموفق بود. نشانی سرور، کلیدها، کد و نام دستگاه را بررسی کنید.', enrollSaveError: 'ثبت دستگاه موفق بود، اما ذخیره خصوصی پروفایل انجام نشد. پروفایل تا زمان بستن برنامه در دسترس است؛ پیش از خروج دوباره ذخیره را امتحان کنید.', savedProfileError: 'خواندن امن پروفایل ثبت‌شده ممکن نشد. آن را حذف و دستگاه را دوباره ثبت کنید.', enrollStorage: 'پروفایل اعتبارسنجی‌شده در پوشه خصوصی برنامه ذخیره می‌شود تا پس از راه‌اندازی دوباره در دسترس باشد.', profileSaveWarning: 'پروفایل ثبت‌شده در این نشست در دسترس است اما به‌صورت خصوصی ذخیره نشد. پیش از خروج دوباره ذخیره را امتحان کنید.', retrySaveProfile: 'تلاش دوباره برای ذخیره خصوصی', profileSaveSuccess: 'پروفایل ثبت‌شده اکنون به‌صورت خصوصی ذخیره شد.', profileSaveRetryError: 'پروفایل در این نشست در دسترس است اما ذخیره خصوصی دوباره ناموفق بود. برنامه را باز نگه دارید و دوباره تلاش کنید.', drop: 'پروفایل یا کاتالوگ سرور را جای‌گذاری یا انتخاب کنید', choose: 'انتخاب فایل', connectHint: 'برای شروع، پروفایل اتصال یا کاتالوگ سرور وارد کنید.', thisMonth: 'ماه جاری', dataUsed: 'داده مصرف‌شده', activeDevices: 'دستگاه‌های فعال', registeredDevices: 'ثبت‌شده', session: 'نشست جاری', noUsers: 'هنوز کاربری وجود ندارد', noDevices: 'هنوز دستگاهی وجود ندارد', noUsage: 'داده مصرف در دسترس نیست', usersDesc: 'حساب‌های فضای کاری اینجا نمایش داده می‌شوند.', devicesDesc: 'دستگاه‌های ثبت‌شده اینجا نمایش داده می‌شوند.', usageDesc: 'پس از ارائه داده توسط رابط برنامه، خلاصه مصرف نمایش داده می‌شود.', search: 'جستجو', searchPage: 'جستجو در این صفحه', searchShortcut: '⌘ / Ctrl K', collapseMenu: 'جمع‌کردن نوار کناری', expandMenu: 'بازکردن نوار کناری', pageLabel: 'صفحه {page}', previousPage: 'قبلی', nextPage: 'بعدی', preview: 'پیش‌نمایش', reserved: 'رزروشده', noMatchPage: 'در این صفحه نتیجه‌ای نیست', name: 'نام', email: 'ایمیل', status: 'وضعیت', joined: 'تاریخ عضویت', device: 'دستگاه', lastSeen: 'آخرین بازدید', user: 'کاربر', traffic: 'ترافیک', period: 'دوره', refresh: 'بروزرسانی', language: 'زبان', theme: 'نمایش', light: 'روشن', dark: 'تیره', english: 'English', persian: 'فارسی', clientView: 'اتصال', administrator: 'مدیر', server: 'سرور', notConfigured: 'تنظیم نشده', signOut: 'خروج', noProfiles: 'پروفایلی بارگذاری نشده', importSuccess: 'پروفایل وارد شد', connecting: 'در حال اتصال…', loading: 'در حال بارگذاری…', retry: 'تلاش دوباره', importError: 'خواندن پروفایل ممکن نشد.', profileTooLarge: 'حجم فایل پروفایل یا فهرست سرورها باید حداکثر ۱ مگابایت باشد.', connectError: 'اتصال برقرار نشد. پروفایل را بررسی کنید.', disconnectError: 'قطع اتصال انجام نشد.', empty: 'داده‌ای برای نمایش نیست', updated: 'وضعیت فعلی رابط برنامه', monthly: 'دوره جاری', all: 'همه کاربران', viewAll: 'مشاهده همه', secure: 'رمزگذاری سرتاسری', latency: 'تأخیر', notMeasured: '—', profileHelp: 'پروفایل واردشده فقط در حافظه برنامه می‌ماند. پروفایل ثبت‌شده در فایل خصوصی برنامه ذخیره می‌شود؛ اعتبارنامه‌ها به رابط کنترل فرستاده نمی‌شوند.', apiNote: 'برای مدیریت فضای کاری، رابط کنترل Rays را متصل کنید.', overviewDescription: 'نمای زنده کاربران، دستگاه‌ها و مصرف سهمیه در سرور کنترل شما.', apiError: 'بارگیری این بخش ممکن نشد.', signIn: 'ورود مدیر', password: 'گذرواژه', signInHint: 'برای مدیریت این فضا وارد شوید.', signInError: 'ورود ناموفق بود. گذرواژه را بررسی کنید.', notAvailable: 'این بخش هنوز از طریق API ارائه نشده است.', createUser: 'ایجاد کاربر', quotaGb: 'سهمیه (گیگابایت)', validDays: 'اعتبار (روز)', maxDevices: 'حداکثر دستگاه', quota: 'سهمیه', used: 'مصرف‌شده', expires: 'انقضا', duration: 'مدت', pending: 'آماده اعتبارسنجی', desktopOnly: 'پروفایل‌های SOCKS و کنترل پروکسی به برنامه بومی Rays Connect روی دسکتاپ یا موبایل نیاز دارند.', proxyReady: 'پروکسی SOCKS آماده است', flows: 'جریان فعال', validProfile: 'برنامه دسکتاپ پیش از استفاده پروفایل را اعتبارسنجی می‌کند.', loaded: 'اعتبارسنجی شد', publicKey: 'کلید عمومی', userId: 'شناسه کاربر', revoked: 'لغو شده', issueEnrollment: 'صدور کد ثبت', revoke: 'لغو دسترسی', enrollmentTitle: 'کد ثبت دستگاه', enrollmentExpires: 'کد یک‌بارمصرف • انقضا تا ۱۰ دقیقه', copyToken: 'کپی کد', copySuccess: 'کد کپی شد', confirmRevoke: 'دسترسی این دستگاه فوراً لغو شود؟', confirmTitle: 'تأیید عملیات', confirmRevokeDescription: 'این دستگاه دیگر نمی‌تواند متصل شود.', selectionConfirmTitle: 'تنظیم اتصال تغییر کند؟', selectionConfirmDescription: 'پروکسی SOCKS و VPN اندروید متوقف می‌شوند و جریان‌های فعلی بسته خواهند شد. انتخاب تازه در حالت قطع اتصال اعمال می‌شود؛ سپس در صورت نیاز دوباره وصل شوید.', selectionStopApply: 'توقف و اعمال', active: 'فعال', currentUsage: 'مجموع سهمیه فعلی', total: 'کل', checkingProxy: 'در حال بررسی وضعیت پروکسی…', unsafeApiUrl: 'رابط کنترل راه‌دور باید از HTTPS استفاده کند.', totp: 'کد برنامه احراز هویت (اختیاری)', invalidProfileJson: 'ساختار JSON پروفایل معتبر نیست.', invalidProfileFields: 'فیلدهای ضروری پروفایل موجود نیست.', flowError: 'ارسال درخواست SOCKS از تونل ممکن نشد.', recoveringProxy: 'بازیابی تونل…', serverTitle: 'سرور Rays محلی', serverDesc: 'رابط کنترل خصوصی را روی این دستگاه اجرا کنید. فقط روی loopback گوش می‌دهد.', serverStart: 'راه‌اندازی سرور محلی', serverStop: 'توقف سرور', serverPassword: 'گذرواژه مدیر', serverTotp: 'کلید TOTP (اختیاری)', publicBase: 'نشانی HTTPS عمومی (اختیاری)', egressSocks: 'درگاه خروجی SOCKS روی loopback (اختیاری)', egressDirectNote: 'بدون درگاه، سرورهای مقصد نشانی عمومی IP کنترل‌کننده را می‌بینند.', egressGatewayNote: 'اتصال مقصدها از درگاه SOCKS تنظیم‌شده عبور می‌کند. در این حالت UDP در دسترس نیست و با قطع درگاه، ترافیک متوقف می‌شود.', invalidEgressSocks: 'نشانی loopback و درگاه غیرصفر وارد کنید؛ مانند 127.0.0.1:1080.', serverRunning: 'سرور روی این دستگاه فعال است', serverStopped: 'سرور متوقف است', serverKey: 'کلید عمومی سرور', serverApiNotice: 'تا زمانی که سرور فعال است، رابط محلی برای مدیریت استفاده می‌شود.', serverDesktopOnly: 'سرور محلی در برنامه دسکتاپ در دسترس است.', clearProfileError: 'توقف پروکسی و پاک‌کردن پروفایل ممکن نشد.', serverSelection: 'انتخاب سرور', automaticSelection: 'خودکار · کمترین تأخیر احراز‌شده', connectedServer: 'سرور متصل', selectionAppliesNext: 'انتخاب برای اتصال بعدی اعمال می‌شود.', serverCatalogCount: '{count} پروفایل سرور', manualServerHint: 'انتخاب دستی فقط همان سرور را احراز می‌کند و جایگزین خودکار ندارد.', provisionStatusError: 'خواندن وضعیت ذخیره‌شده Cloudflare ممکن نشد.', provisionError: 'بررسی یا پیکربندی Cloudflare ناموفق بود. توکن، شناسه‌ها، دسترسی‌ها و وضعیت ذخیره‌شده را بررسی کنید.', provisionTitle: 'راه‌اندازی تونل Cloudflare', provisionHint: 'بررسی فقط درخواست خواندنی می‌فرستد. اعمال، تونل و رکورد DNS را ایجاد یا به‌روزرسانی می‌کند.', cloudflareToken: 'توکن API کلادفلر', accountId: 'شناسه حساب', zoneId: 'شناسه ناحیه', hostname: 'نام میزبان عمومی', upstream: 'نشانی سرور محلی', inspectPlan: 'بررسی طرح', applyPlan: 'اعمال طرح', planReview: 'طرح برای بررسی آماده است', tunnelName: 'نام تونل', tunnelId: 'شناسه تونل', tokenSaved: 'اعتبار اتصال در فایل خصوصی برنامه ذخیره شده است.', applyWarning: 'اعمال این طرح منابع کلادفلر را تغییر می‌دهد و ممکن است این نام میزبان را عمومی کند. در صورت نیاز Cloudflare Access را جداگانه پیکربندی کنید.', connectorTitle: 'اتصال cloudflared', connectorHint: 'نسخه نصب‌شده را با مسیر مطلق اجرا کنید. اعتبارنامه در فایل خصوصی برنامه می‌ماند و به‌عنوان آرگومان فرمان فرستاده نمی‌شود.', cloudflaredPath: 'مسیر مطلق فایل اجرایی cloudflared', connectorStart: 'شروع اتصال', connectorStop: 'توقف اتصال', connectorReady: 'به لبه Cloudflare متصل است', connectorRunning: 'در حال شروع', connectorStopped: 'متوقف', connectorFailed: 'ناموفق', connectorError: 'شروع یا توقف cloudflared ممکن نشد. مسیر فایل و اعتبار ذخیره‌شده را بررسی کنید.', connectorMetrics: 'نشانی معیارهای محلی', mobileProvisioningUnavailable: 'راه‌اندازی Cloudflare و اتصال آن فقط در برنامه بومی دسکتاپ در دسترس است.', serverError: 'راه‌اندازی یا توقف سرور محلی ممکن نشد.', routingPage: 'مسیریابی', manageRouting: 'مدیریت مسیریابی', backToClient: 'بازگشت به کاربر', routingCount: '{count} مسیر مستقیم', routingSummary: 'مقصدهای مستقیم بین SOCKS و حالت‌های پشتیبانی‌شدهٔ VPN مشترک‌اند.', routingPageHint: 'مقصدهایی را که مستقیم از این دستگاه می‌روند و برنامه‌هایی را که از VPN اندروید استفاده می‌کنند انتخاب کنید.', connectionMode: 'حالت اتصال', socksMode: 'پروکسی SOCKS', vpnMode: 'VPN سیستمی', vpnUnsupported: 'آداپتور VPN سیستمی برای این سکو هنوز نصب و ارزیابی نشده است.', vpnAppsNote: 'انتخاب پروکسی برای هر برنامه هنوز در دسترس نیست. VPN اندروید فعلاً همهٔ برنامه‌ها به‌جز Rays Connect را مسیریابی می‌کند.', perAppProxy: 'پروکسی برای هر برنامه', routingRules: 'مسیرهای مستقیم', routingHint: 'مقصدهای منطبق مستقیماً از این دستگاه و بیرون از رمزگذاری و سهمیهٔ Rays وصل می‌شوند. ترافیک دیگر از تونل عبور می‌کند و هنگام خرابی تونل مستقیم نمی‌شود.', addRoute: 'افزودن مسیر مستقیم', routeType: 'نوع مقصد', routeIp: 'نشانی IP', routeCidr: 'شبکهٔ IP (CIDR)', routeExactDomain: 'دامنهٔ دقیق', routeDomainSuffix: 'دامنه و زیردامنه‌ها', routePlaceholderIp: '203.0.113.8', routePlaceholderCidr: '192.168.1.0/24', routePlaceholderDomain: 'example.org', removeRoute: 'حذف مسیر', invalidRoute: 'یک IP، CIDR یا دامنهٔ معتبر وارد کنید.', directRouteVpnDomainUnsupported: 'هنوز تطبیق مسیر دامنه در حالت VPN پشتیبانی نمی‌شود. آن‌ها را حذف کنید یا حالت SOCKS را به‌کار ببرید.', modeSaved: 'حالت اتصال ذخیره شد.', routesSaved: 'مسیرهای مستقیم ذخیره شدند.', preferencesUnavailable: 'تنظیمات اتصال به‌شکل امن بارگیری نشد.', appPolicy: 'مسیریابی برنامه‌ها در VPN', appAll: 'همهٔ برنامه‌ها', appInclude: 'فقط این برنامه‌ها از تونل', appExclude: 'ارسال مستقیم این برنامه‌ها', packageIds: 'شناسهٔ بسته‌های اندروید', packageIdsHint: 'در هر خط یک شناسهٔ بسته وارد کنید؛ برای نمونه com.example.browser. برنامهٔ Rays Connect همیشه از VPN خودش خارج است.', appPolicySaved: 'مسیریابی برنامه‌ها ذخیره شد.', invalidPackageIds: 'حداکثر ۶۴ شناسهٔ بستهٔ معتبر اندروید، هرکدام در یک خط، وارد کنید.', appSelectionUnavailable: 'مسیریابی برای هر برنامه فقط در اندروید در دسترس است.', socksModeHint: 'فقط برنامه‌هایی که برای استفاده از پروکسی تنظیم شده‌اند از آن عبور می‌کنند.', vpnModeHint: 'از VPN سیستم با قواعد مسیریابی خود استفاده کنید.', vpnModeUnavailable: 'آداپتور VPN سیستمی برای این سکو هنوز نصب و ارزیابی نشده است.', domainVpnWarning: 'قواعد دامنه به نام‌های DNS داخلی VPN نیاز دارند؛ برنامه‌هایی با DNS رمزگذاری‌شدهٔ مستقل ممکن است فقط IP ارسال کنند.', appsUnavailable: 'مسیریابی برای هر برنامه فقط در حالت VPN اندروید در دسترس است.', saveApps: 'ذخیره مسیریابی برنامه‌ها', directTraffic: 'ترافیک مسیر مستقیم (رمزگذاری‌نشده)', noDirectRoutes: 'مسیر مستقیمی پیکربندی نشده است.', routingDomainCaveat: 'قواعد دامنه نام‌های حل‌شده از طریق VPN را تطبیق می‌دهند. برای همهٔ زیردامنه‌ها پسوندی مثل .ir یا .cn یا .example.com وارد کنید. قواعد IP/CIDR مقصدهای IP مستقیم را تطبیق می‌دهند.', macVpnDomainCaveat: 'قواعد دقیق و پسوند دامنه با DNS ذخیره‌شدهٔ شبکهٔ فیزیکی از همان شبکه خارج می‌شوند. نام‌های بدون تطبیق از تونل عبور می‌کنند. CIDR فقط مقصد IP مستقیم را تطبیق می‌دهد و IP پشت نام دامنه را بررسی نمی‌کند. تغییرات هنگام اتصال پس از اتصال دوبارهٔ VPN اعمال می‌شوند.', routeAdded: 'مسیر مستقیم افزوده شد.', allAppsRequired: 'در حالت همهٔ برنامه‌ها، فهرست شناسه وارد نکنید.' }
};
const environmentApiBase = (import.meta as any).env?.VITE_API_BASE_URL || '';
const savedApiBase = localStorage.getItem('rays-control-origin') || '';
const rawApiBase = savedApiBase || environmentApiBase;
let apiBase = '';
let apiBaseInvalid = false;
let apiBaseOverride = !shouldUseLocalServerApiOrigin(savedApiBase, environmentApiBase);
try {
    apiBase = secureApiBase(rawApiBase);
}
catch {
    apiBaseInvalid = true;
}
let adminToken: string | null = null;
const isDesktopApp = () => isTauri() && !/android|iphone|ipad|ipod/i.test(navigator.userAgent);
const controlFetch: typeof fetch = async (input, init = {}) => {
    if (!isTauri()) return fetch(input, init);
    const url = new URL(String(input));
    const headers = new Headers(init.headers);
    const authorization = headers.get('Authorization');
    const result = await invoke<{status: number; body: string; contentType: string}>('control_http_request', {
        base: url.origin, path: url.pathname + url.search, method: init.method || 'GET',
        body: typeof init.body === 'string' ? init.body : null,
        token: authorization?.startsWith('Bearer ') ? authorization.slice(7) : null,
    });
    return new Response(result.status === 204 ? null : result.body, {status: result.status, headers: {'Content-Type': result.contentType}});
};
async function api<T>(path: string, init: RequestInit = {}): Promise<T> { if (apiBaseInvalid)
    throw new Error('Unsafe API base URL'); return apiRequest<T>(apiBase, path, init, adminToken, controlFetch, rejectedToken => {
        // A late response from an old session must not clear a newer login.
        if (adminToken !== rejectedToken) return;
        adminToken = null;
        window.dispatchEvent(new Event('rays-admin-session-expired'));
    }); }
async function health() { if (apiBaseInvalid)
    throw new Error('Unsafe API base URL'); return healthCheck(apiBase, controlFetch); }
function useTranslation(lang: Lang) { return (key: keyof typeof copy.en) => copy[lang][key]; }
function App() {
    const androidClient = isAndroidApp();
    const macosClient = isMacApp();
    const windowsClient = isWindowsApp();
    const linuxClient = isLinuxApp();
    const [lang, setLang] = useState<Lang>(() => localStorage.getItem('rays-lang') === 'fa' ? 'fa' : 'en');
    const [dark, setDark] = useState(() => localStorage.getItem('rays-theme') !== 'light');
    const [tab, setTab] = useState<Tab>('overview');
    const [usagePeriod,setUsagePeriod] = useState<UsagePeriod>('total');
    const [mode, setMode] = useState<Mode>('client');
    const [manageServer, setManageServer] = useState(() => { const saved = localStorage.getItem('rays-manage-server'); return saved === null ? Boolean(savedApiBase) : saved === 'true'; });
    const [profileSecret, setProfileSecret] = useState(false);
    const [importSecret, setImportSecret] = useState(false);
    const [apiUp, setApiUp] = useState(false);
    const [apiOrigin, setApiOrigin] = useState(apiBase);
    const [startupSettings, setStartupSettings] = useState<StartupSettings>(startupDefaults);
    const [startupLoaded, setStartupLoaded] = useState(false);
    const [preferencesLoaded, setPreferencesLoaded] = useState(false);
    const [profileLoaded, setProfileLoaded] = useState(false);
    const [settingsBusy, setSettingsBusy] = useState(false);
    const [share, setShare] = useState<{ config: string; qr: string | null } | null>(null);
    const [cameraOpen, setCameraOpen] = useState(false);
    const [scanBusy, setScanBusy] = useState(false);
    const [nativeScanOpen, setNativeScanOpen] = useState(false);
    const nativeScanCancel = useRef<(() => void) | null>(null);
    const autoConnectAttempted = useRef(false);
    const startupWasTouched = useRef(false);
    const [controlOriginDraft, setControlOriginDraft] = useState(rawApiBase || apiBase);
    const [settingsError, setSettingsError] = useState('');
    const [adminAuthed, setAdminAuthed] = useState(false);
    const [adminPassword, setAdminPassword] = useState('');
    const [loginBusy, setLoginBusy] = useState(false);
    const [managementBusy, setManagementBusy] = useState(false);
    const adminAuthEpoch = useRef(0);
    const [loginError, setLoginError] = useState(false);
    const [rememberAdminPassword, setRememberAdminPassword] = useState(false);
    const [savedAdminPassword, setSavedAdminPassword] = useState(false);
    const [credentialStorageAvailable, setCredentialStorageAvailable] = useState(false);
    const [totpCode, setTotpCode] = useState('');
    const [createUser, setCreateUser] = useState(false);
    const [editingUser, setEditingUser] = useState<ManagedUser | null>(null);
    const [deletingUser, setDeletingUser] = useState<ManagedUser | null>(null);
    const [deleteBusy, setDeleteBusy] = useState(false);
    const [profileUser, setProfileUser] = useState<ManagedUser | null>(null);
    const [adminProfile, setAdminProfile] = useState<{config: string; qr: string | null} | null>(null);
    const [profileGenerating, setProfileGenerating] = useState(false);
    const [adminProfileError, setAdminProfileError] = useState('');
    const [status, setStatus] = useState<Status>(() => isTauri() ? { state: 'checking' } : stopped);
    const [vpnStatus, setVpnStatus] = useState<VpnStatus>(() => androidClient ? { state: 'checking', generation: 0, error: null } : vpnStopped);
    const [macVpnSetupOpen, setMacVpnSetupOpen] = useState(false);
    const [dnsResolver] = useState(() => localStorage.getItem('rays-dns-resolver') || '1.1.1.1');
    const [connectionMode, setConnectionMode] = useState<ConnectionMode>('socks');
    const [routingRules, setRoutingRules] = useState<RoutingRules>({ bypass: [] });
    const [applicationPolicy, setApplicationPolicy] = useState<ApplicationPolicy>('all');
    const [applicationPolicyDraft, setApplicationPolicyDraft] = useState<ApplicationPolicy>('all');
    const [applications, setApplications] = useState<string[]>([]);
    const [applicationsDraft, setApplicationsDraft] = useState('');
    const [routeKind, setRouteKind] = useState<BypassRule['kind']>('domain_suffix');
    const [routeDraft, setRouteDraft] = useState('');
    const [preferencesError, setPreferencesError] = useState('');
    const [enrollControlBase, setEnrollControlBase] = useState('');
    const [enrollToken, setEnrollToken] = useState('');
    const [enrollServerKey, setEnrollServerKey] = useState('');
    const [enrollPolicyKey, setEnrollPolicyKey] = useState('');
    const [enrollName, setEnrollName] = useState('Rays device');
    const [enrollBusy, setEnrollBusy] = useState(false);
    const vpnOperation = useRef(0);
    const [profile, setProfile] = useState('');
    const [profileFile, setProfileFile] = useState<File | null>(null);
    const [profileName, setProfileName] = useState('');
    const [profileImported, setProfileImported] = useState(false);
    const [profileSavePending, setProfileSavePending] = useState(false);
    const [profileEndpoints, setProfileEndpoints] = useState<Array<{
        id: string;
        transport: string;
        label?: string;
    }>>([]);
    const [manualEndpointId, setManualEndpointId] = useState<string | null>(null);
    const [catalogServers, setCatalogServers] = useState<Array<{
        id: string;
        name: string;
    }>>([]);
    const [manualServerId, setManualServerId] = useState<string | null>(null);
    const [serverStatus, setServerStatus] = useState<LocalServerStatus>({ running: false });
    const [serverPassword, setServerPassword] = useState('');
    const [serverTotpSeed, setServerTotpSeed] = useState('');
    const [serverPublicBase, setServerPublicBase] = useState('');
    const [serverEgressSocks, setServerEgressSocks] = useState('');
    const [serverBusy, setServerBusy] = useState(false);
    const [serverError, setServerError] = useState('');
    const [cloudflareStatus, setCloudflareStatus] = useState<CloudflareStatus>({ plan: null, connector: { state: 'stopped' } });
    const [cloudflareToken, setCloudflareToken] = useState('');
    const [cloudflareAccountId, setCloudflareAccountId] = useState('');
    const [cloudflareZoneId, setCloudflareZoneId] = useState('');
    const [cloudflareHostname, setCloudflareHostname] = useState('');
    const [cloudflareUpstream, setCloudflareUpstream] = useState('http://127.0.0.1:8765');
    const [cloudflaredPath, setCloudflaredPath] = useState('');
    const [cloudflareBusy, setCloudflareBusy] = useState(false);
    const [cloudflareError, setCloudflareError] = useState('');
    const [busy, setBusy] = useState(false);
    const [connectionAction, setConnectionAction] = useState<'start' | 'stop' | null>(null);
    const [notice, setNoticeText] = useState('');
    const [noticeIsError, setNoticeIsError] = useState(false);
    const [noticeSerial, setNoticeSerial] = useState(0);
    const setNotice = (message: string) => { setNoticeText(message); setNoticeIsError(false); setNoticeSerial(value => value + 1); };
    useEffect(() => {
        if (!notice || noticeIsError) return;
        const timer = window.setTimeout(() => setNoticeText(''), 4500);
        return () => window.clearTimeout(timer);
    }, [notice, noticeSerial, noticeIsError]);
    const [dialog, setDialog] = useState(false);
    useEffect(() => {
        if (!dialog) {
            setProfile('');
            setProfileFile(null);
            setImportSecret(false);
        }
    }, [dialog]);
    const [confirmAction, setConfirmAction] = useState<null | { kind: 'revoke'; row: any } | { kind: 'selection'; selectionKind: 'server' | 'endpoint'; value: string | null } | { kind: 'mode'; value: ConnectionMode } | { kind: 'routes'; value: RoutingRules } | { kind: 'apps'; applicationPolicy: ApplicationPolicy; applications: string[] }>(null);
    const [confirmBusy, setConfirmBusy] = useState(false);
    const [data, setData] = useState<any[]>([]);
    const [systemStats, setSystemStats] = useState<SystemStats | null>(null);
    const [enrollmentToken, setEnrollmentToken] = useState('');
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState(false);
    const [filter, setFilter] = useState('');
    const [page, setPage] = useState(0);
    const [hasNextPage, setHasNextPage] = useState(false);
    const [refreshKey, setRefreshKey] = useState(0);
    const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
    const searchInputRef = useRef<HTMLInputElement>(null);
    const pageScrollRef = useRef<HTMLDivElement>(null);
    const t = useTranslation(lang);
    const nativeVpnNeedsStop = androidClient || windowsClient || linuxClient ? isSystemVpnStopRequired(vpnStatus.state, vpnStatus.cleanupPending) : macosClient && connectionMode === 'vpn' ? macVpnNeedsStop(vpnStatus.state, vpnStatus.cleanupPending) : false;
    const nativeVpnActive = androidClient || windowsClient || linuxClient ? isSystemVpnActive(vpnStatus.state) : macosClient && connectionMode === 'vpn' && macVpnNeedsStop(vpnStatus.state, vpnStatus.cleanupPending);
    useEffect(() => { pageScrollRef.current?.scrollTo({ top: 0 }); }, [mode, tab]);
    useEffect(() => {
        if (!isTauri()) return;
        let current = true;
        invoke<ClientPreferences>('get_client_preferences').then(preferences => {
            if (!current) return;
            setConnectionMode(preferences.mode);
            setRoutingRules(preferences.routingRules);
            setApplicationPolicy(preferences.applicationPolicy);
            setApplicationPolicyDraft(preferences.applicationPolicy);
            setApplications(preferences.applications);
            setApplicationsDraft(preferences.applications.join('\n'));
            setPreferencesLoaded(true);
        }).catch(() => current && setPreferencesError(t('preferencesUnavailable')));
        return () => { current = false; };
    }, []);

    const rtl = lang === 'fa';
    const saveControlOrigin = (event: React.FormEvent) => {
        event.preventDefault();
        if (managementBusy) return;
        setSettingsError('');
        try {
            const entered = controlOriginDraft.trim();
            const normalizedEntered = secureApiBase(entered);
            const nextRaw = normalizedEntered || environmentApiBase;
            const next = secureApiBase(nextRaw);
            if (normalizedEntered) localStorage.setItem('rays-control-origin', normalizedEntered);
            else localStorage.removeItem('rays-control-origin');
            const changed = next !== apiBase || apiBaseInvalid;
            apiBase = next;
            apiBaseInvalid = false;
            apiBaseOverride = !shouldUseLocalServerApiOrigin(normalizedEntered, environmentApiBase);
            setApiOrigin(next);
            if (normalizedEntered) setManageServer(true);
            if (changed) {
                setSavedAdminPassword(false);
                setRememberAdminPassword(false);
                adminToken = null;
                setAdminAuthed(false);
                setAdminPassword('');
                setTotpCode('');
                setLoginError(false);
                setData([]);
                setSystemStats(null);
                setError(false);
                setRefreshKey(value => value + 1);
            }
            setApiUp(false);
            setNotice(t('settingsSaved'));
            void health().then(() => setApiUp(true)).catch(() => setApiUp(false));
        } catch {
            setSettingsError(t('unsafeApiUrl'));
        }
    };
    useEffect(() => { localStorage.setItem('rays-lang', lang); document.documentElement.lang = lang; document.documentElement.dir = localeDirection(lang); }, [lang, rtl]);
    useEffect(() => {
        if (!isTauri()) return;
        let active = true;
        invoke<{ name: string; endpoints: Array<{ id: string; transport: string; label?: string }>; manualEndpoint: string | null; secret?: boolean; profileSaved?: boolean } | null>('load_enrolled_profile').then(result => {
            if (!active || !result) return;
            setProfileName(result.name);
            setProfileSecret(Boolean(result.secret));
            setProfileEndpoints(result.endpoints);
            setManualEndpointId(result.manualEndpoint);
            setCatalogServers([]);
            setManualServerId(null);
            setProfileImported(true);
            setProfileSavePending(result.profileSaved === false);
            // Keep the saved profile usable immediately while signed policy
            // discovery fills in Worker endpoints without restarting the tunnel.
            void invoke<{ endpoints: Array<{ id: string; transport: string; label?: string }>; manualEndpoint: string | null } | null>('refresh_profile_endpoints').then(refreshed => {
                if (!active || !refreshed) return;
                setProfileEndpoints(refreshed.endpoints);
                setManualEndpointId(refreshed.manualEndpoint);
            }).catch(() => { /* Retain saved endpoints when policy discovery is offline. */ });
        }).catch(() => { if (active) setNotice(t('savedProfileError')); }).finally(() => { if (active) setProfileLoaded(true); });
        return () => { active = false; };
    }, []);
    useEffect(() => { localStorage.setItem('rays-theme', dark ? 'dark' : 'light'); document.documentElement.dataset.theme = dark ? 'dark' : 'light'; }, [dark]);
    useEffect(() => {
        const focusSearch = (event: KeyboardEvent) => {
            if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k' && mode === 'admin' && adminAuthed && tab !== 'overview') {
                event.preventDefault();
                searchInputRef.current?.focus();
            }
        };
        window.addEventListener('keydown', focusSearch);
        return () => window.removeEventListener('keydown', focusSearch);
    }, [mode, adminAuthed, tab]);
    const pullStatus = async () => { if (!isTauri()) {
        setStatus(stopped);
        return;
    } try {
        if (androidClient) { const next = await invoke<VpnStatus & { proxy?: Status }>('plugin:rays-vpn|status'); setVpnStatus(next); setStatus(next.proxy || stopped); }
        else setStatus(await invoke<Status>('connection_status'));
    }
    catch {
        // A failed status read says nothing about the native listener.
        // Checking keeps polling active until a confirmed response arrives.
        setStatus({ state: 'checking' });
    } };
    const pullServerStatus = async () => { if (!isDesktopApp())
        return; try {
        const next = await invoke<LocalServerStatus>('local_server_status');
        setServerStatus(next);
        if (!apiBaseOverride) {
            apiBase = next.running && next.address ? `http://${next.address}` : '';
            apiBaseInvalid = false;
            setApiOrigin(apiBase);
        }
    }
    catch {
        setServerStatus({ running: false });
    } };
    useEffect(() => {
        let alive = true; let running = false; let timer: ReturnType<typeof setTimeout>;
        const refresh = async () => {
            if (!alive || running) return;
            clearTimeout(timer);
            if (document.hidden) return;
            running = true;
            let delay = 60000;
            try {
                await pullServerStatus();
                if (manageServer || serverStatus.running) {
                    await health();
                    if (alive) setApiUp(true);
                }
            } catch { if (alive) setApiUp(false); delay = 15000; }
            finally { running = false; if (alive) timer = setTimeout(refresh,delay); }
        };
        const visible = () => { if (!document.hidden) void refresh(); };
        void pullStatus(); void refresh();
        document.addEventListener('visibilitychange',visible);
        window.addEventListener('online',visible);
        return () => { alive=false;clearTimeout(timer);document.removeEventListener('visibilitychange',visible);window.removeEventListener('online',visible); };
    }, [apiOrigin,manageServer]);
    useEffect(() => {
        if (!isTauri() || (!isProxyActive(status.state) && status.state !== 'checking'))
            return;
        let active = true;
        let polling = false;
        const poll = async () => {
            if (!active || polling || (androidClient && document.hidden))
                return;
            polling = true;
            try {
                await pullStatus();
            }
            finally {
                polling = false;
            }
        };
        const fastPolling = busy || ['checking', 'measuring', 'reconnecting'].includes(status.state);
        const id = setInterval(poll, fastPolling ? 250 : 3000);
        if (androidClient) document.addEventListener('visibilitychange', poll);
        return () => {
            active = false;
            clearInterval(id);
            if (androidClient) document.removeEventListener('visibilitychange', poll);
        };
    }, [status.state, busy, androidClient]);
    useEffect(() => {
        if (!androidClient) return;
        let active = true;
        let polling = false;
        const poll = async () => {
            if (!active || polling || document.hidden) return;
            polling = true;
            try {
                const next = await invoke<VpnStatus>('plugin:rays-vpn|status');
                if (active) { setVpnStatus(next); await pullStatus(); }
            } catch {
                if (active) setVpnStatus({ state: 'failed', generation: vpnOperation.current, error: 'status_unavailable' });
            } finally { polling = false; }
        };
        void poll();
        const fast = ['checking', 'starting', 'stopping'].includes(vpnStatus.state) || vpnStatus.cleanupPending === true;
        const id = window.setInterval(poll, fast ? 250 : 3000);
        document.addEventListener('visibilitychange', poll);
        return () => { active = false; window.clearInterval(id); document.removeEventListener('visibilitychange', poll); };
    }, [androidClient, vpnStatus.state]);
    useEffect(() => {
        if (!macosClient) return;
        let active = true;
        let polling = false;
        const poll = async () => {
            if (!active || polling) return;
            polling = true;
            try {
                const next = await invoke<VpnStatus>('macos_vpn_status');
                if (active) setVpnStatus(next);
            } catch {
                if (active) setVpnStatus(previous => ({
                    ...previous,
                    state: previous.state === 'running' || previous.cleanupPending ? 'cleanup_pending' : 'failed',
                    cleanupPending: previous.state === 'running' || previous.cleanupPending === true,
                    error: 'status_unavailable',
                }));
            } finally { polling = false; }
        };
        void poll();
        const fast = ['starting', 'stopping', 'cleanup_pending'].includes(vpnStatus.state) || vpnStatus.cleanupPending === true;
        const id = window.setInterval(poll, fast ? 300 : 3000);
        return () => { active = false; window.clearInterval(id); };
    }, [macosClient, vpnStatus.state, vpnStatus.cleanupPending]);
    useEffect(() => {
        if (!windowsClient && !linuxClient) return;
        let active = true;
        const poll = async () => {
            try { const next = await invoke<VpnStatus>(linuxClient ? 'linux_vpn_status' : 'windows_vpn_status'); if (active) setVpnStatus(previous => next.state === 'stopped' && previous.state === 'starting' ? previous : next); }
            catch { if (active) setVpnStatus(previous => ({ ...previous, state: previous.cleanupPending ? 'cleanup_pending' : 'failed', error: 'status_unavailable' })); }
        };
        void poll();
        const timer = window.setInterval(poll, 2000);
        return () => { active = false; window.clearInterval(timer); };
    }, [windowsClient, linuxClient]);
    useEffect(() => { if (mode !== 'server' || !isDesktopApp())
        return; let active = true; const refresh = async () => { try {
        const status = await invoke<CloudflareStatus>('cloudflare_provisioning_status');
        if (active)
            setCloudflareStatus(status);
    }
    catch {
        if (active)
            setCloudflareError(t('provisionStatusError'));
    } }; refresh(); const timer = setInterval(refresh, 5000); return () => { active = false; clearInterval(timer); }; }, [mode]);
    useEffect(() => { if (mode !== 'admin' || !adminAuthed)
        return; let active = true; setLoading(true); setError(false); const load = tab === 'overview' ? Promise.all([api<SystemStats>('/stats'), api<any[]>('/users?limit=3&offset=0')]).then(([stats, users]) => { if (active) {
        setSystemStats(stats);
        setData(users);
        setHasNextPage(false);
    } }) : (tab === 'users' ? Promise.all([api<any[]>(adminPagePath('users',page)),api<any[]>(adminPagePath('usage',page))]).then(([users,usage])=>mergeUserUsage(users,usage)) : api<any[]>(adminPagePath(tab,page))).then(rows => { if (active) {
        const result = splitAdminPage(rows);
        setData(result.rows);
        setHasNextPage(result.hasNext);
    } }); load.catch(() => active && setError(true)).finally(() => active && setLoading(false)); return () => { active = false; }; }, [mode, tab, adminAuthed, page, refreshKey]);
    const adminCredential = <T,>(command: string, origin: string, password?: string) => invoke<T>(
        androidClient ? `plugin:rays-vpn|${command}` : command,
        { origin, ...(password === undefined ? {} : { password }) },
    );
    useEffect(() => {
        const expired = () => {
            adminAuthEpoch.current += 1;
            setAdminAuthed(false);
            setData([]);
            setSystemStats(null);
        };
        window.addEventListener('rays-admin-session-expired', expired);
        return () => window.removeEventListener('rays-admin-session-expired', expired);
    }, []);
    useEffect(() => {
        let active = true;
        if (!isTauri() || apiBaseInvalid || !apiOrigin || !(manageServer || serverStatus.running)) return;
        const origin = apiOrigin;
        const epoch = adminAuthEpoch.current;
        void (async () => {
            try {
                const supported = androidClient || await invoke<boolean>('admin_password_storage_available');
                if (!active) return;
                setCredentialStorageAvailable(supported);
                if (!supported || adminAuthed) return;
                const password = await adminCredential<string | null>('load_admin_password', origin);
                if (!active || epoch !== adminAuthEpoch.current || origin !== apiBase) return;
                setSavedAdminPassword(Boolean(password));
                setRememberAdminPassword(Boolean(password));
                if (!password) return;
                setLoginBusy(true);
                const auth = await apiRequest<{ token: string }>(origin, '/login', { method: 'POST', body: JSON.stringify({ password }) }, null, controlFetch);
                if (!active || epoch !== adminAuthEpoch.current || origin !== apiBase) return;
                adminToken = auth.token;
                setAdminAuthed(true);
                setLoginError(false);
                setAdminPassword('');
            } catch {
                // Keep interactive login available after a network failure or a password/TOTP change.
                if (active) setLoginError(true);
            } finally { if (active) setLoginBusy(false); }
        })();
        return () => { active = false; };
    }, [apiOrigin, manageServer, serverStatus.running, apiUp, adminAuthed]);
    const changeServerManagement = async (enabled: boolean) => {
        if (managementBusy || loginBusy || serverStatus.running) return;
        if (enabled) { setManageServer(true); return; }
        setManagementBusy(true);
        adminAuthEpoch.current += 1;
        try {
            const supported = isTauri() && (androidClient || await invoke<boolean>('admin_password_storage_available'));
            if (supported && apiOrigin && !apiBaseInvalid) {
                await adminCredential('clear_admin_password', apiOrigin);
            }
            adminToken = null;
            setAdminAuthed(false);
            setAdminPassword('');
            setTotpCode('');
            setSavedAdminPassword(false);
            setRememberAdminPassword(false);
            setLoginError(false);
            setData([]);
            setSystemStats(null);
            setEnrollmentToken('');
            setCreateUser(false);
            setEditingUser(null); setDeletingUser(null); setProfileUser(null); setAdminProfile(null);
            setManageServer(false);
        } catch (error) {
            setNotice(`${t('credentialError')} ${String(error)}`);
            setNoticeIsError(true);
        } finally { setManagementBusy(false); }
    };
    const forgetAdminPassword = async () => {
        try {
            await adminCredential('clear_admin_password', apiOrigin);
            setSavedAdminPassword(false);
            setRememberAdminPassword(false);
        } catch { setNotice(t('credentialError')); setNoticeIsError(true); }
    };
    const signInAdmin = async () => {
        const origin = apiOrigin;
        const password = adminPassword;
        setLoginBusy(true); setLoginError(false);
        try {
            const auth = await apiRequest<{ token: string }>(origin, '/login', { method: 'POST', body: JSON.stringify({ password, ...(totpCode ? { totp_code: totpCode } : {}) }) }, null, controlFetch);
            if (origin !== apiBase) return;
            if (credentialStorageAvailable) {
                try {
                    await adminCredential(rememberAdminPassword ? 'save_admin_password' : 'clear_admin_password', origin, rememberAdminPassword ? password : undefined);
                    setSavedAdminPassword(rememberAdminPassword);
                } catch { setNotice(t('credentialError')); setNoticeIsError(true); }
            }
            adminToken = auth.token;
            setAdminAuthed(true);
            setAdminPassword(''); setTotpCode('');
        } catch { if (origin === apiBase) setLoginError(true); }
        finally { setLoginBusy(false); }
    };
    const filtered = useMemo(() => data.filter(row => JSON.stringify(row).toLowerCase().includes(filter.toLowerCase())), [data, filter]);
    const openAdminTab = (next: Tab) => { setMode('admin'); setTab(next); setPage(0); setFilter(''); };
    const handleAdminAction = async (row: any, actionTab: Tab, action?: string) => { try {
        if (action === 'edit') { setEditingUser(row); return; }
        if (action === 'delete') { setDeletingUser(row); return; }
        if (action === 'profile') {
            setProfileUser(row); setAdminProfile(null); setAdminProfileError(''); setProfileGenerating(true);
            try {
                const config = isTauri() ? await invoke<string | null>('load_transfer_profile', {controlBase:apiOrigin,userId:row.id}) : null;
                if (config) { let qr: string | null = null; try { qr = await QRCode.toDataURL(encodeConfig(config), {width:360,margin:2,errorCorrectionLevel:'M'}); } catch {} setAdminProfile({config,qr}); }
            } catch { setAdminProfileError(t('apiError')); }
            finally { setProfileGenerating(false); }
            return;
        }
        if (actionTab === 'users') {
            const result = await api<{
                token: string;
            }>(`/users/${encodeURIComponent(row.id)}/enrollment`, { method: 'POST', body: JSON.stringify({ ttl_seconds: 600 }) });
            setEnrollmentToken(result.token);
        }
        else if (actionTab === 'devices' && !row.revoked) {
            setConfirmAction({ kind: 'revoke', row });
            return;
            setRefreshKey(value => value + 1);
        }
    }
    catch {
        setNotice(t('apiError'));
    } };
    const startServer = async (e: React.FormEvent) => { e.preventDefault(); if (!isDesktopApp()) {
        setServerError(t('serverDesktopOnly'));
        return;
    } setServerBusy(true); setServerError(''); try {
        const next = await invoke<LocalServerStatus>('start_local_server', { adminPassword: serverPassword, totpSeed: serverTotpSeed || null, publicBase: serverPublicBase || null, egressSocks: serverEgressSocks.trim() || null });
        setServerStatus(next);
        if (!apiBaseOverride) {
            apiBase = next.address ? `http://${next.address}` : '';
            apiBaseInvalid = false;
            setApiOrigin(apiBase);
        }
        setServerPassword('');
        setServerTotpSeed('');
        setAdminAuthed(false);
        adminToken = null;
        try {
            await health();
            setApiUp(true);
        }
        catch {
            setApiUp(false);
        }
    }
    catch {
        setServerError(t('serverError'));
    }
    finally {
        setServerBusy(false);
    } };
    const stopServer = async () => { setServerBusy(true); setServerError(''); try {
        await invoke('stop_local_server');
        setServerStatus({ running: false });
        if (!apiBaseOverride) {
            apiBase = '';
            setApiOrigin('');
        }
        setAdminAuthed(false);
        adminToken = null;
        setApiUp(false);
    }
    catch {
        setServerError(t('serverError'));
    }
    finally {
        setServerBusy(false);
    } };
    const inspectCloudflare = async (e: React.FormEvent) => { e.preventDefault(); if (!cloudflareToken.trim())
        return; setCloudflareBusy(true); setCloudflareError(''); try {
        const plan = await invoke<CloudflarePlan>('inspect_cloudflare', { cloudflareToken, accountId: cloudflareAccountId.trim(), zoneId: cloudflareZoneId.trim(), hostname: cloudflareHostname.trim(), upstream: cloudflareUpstream.trim() });
        setCloudflareStatus(current => ({ ...current, plan }));
    }
    catch {
        setCloudflareError(t('provisionError'));
    }
    finally {
        setCloudflareBusy(false);
    } };
    const applyCloudflare = async () => { if (!cloudflareToken.trim())
        return; setCloudflareBusy(true); setCloudflareError(''); try {
        const plan = await invoke<CloudflarePlan>('apply_cloudflare_plan', { cloudflareToken, accountId: cloudflareAccountId.trim(), zoneId: cloudflareZoneId.trim() });
        setCloudflareToken('');
        setCloudflareStatus(current => ({ ...current, plan }));
    }
    catch {
        setCloudflareError(t('provisionError'));
    }
    finally {
        setCloudflareBusy(false);
    } };
    const startCloudflared = async (e: React.FormEvent) => { e.preventDefault(); setCloudflareBusy(true); setCloudflareError(''); try {
        const connector = await invoke<ConnectorStatus>('start_cloudflared_connector', { binaryPath: cloudflaredPath.trim() });
        setCloudflareStatus(current => ({ ...current, connector }));
    }
    catch {
        setCloudflareError(t('connectorError'));
    }
    finally {
        setCloudflareBusy(false);
    } };
    const stopCloudflared = async () => { setCloudflareBusy(true); setCloudflareError(''); try {
        const connector = await invoke<ConnectorStatus>('stop_cloudflared_connector');
        setCloudflareStatus(current => ({ ...current, connector }));
    }
    catch {
        setCloudflareError(t('connectorError'));
    }
    finally {
        setCloudflareBusy(false);
    } };
    const removeProfile = async () => { if (!isTauri()) {
        setProfile('');
        setProfileName('');
        setProfileSecret(false);
        setShare(null);
        setProfileImported(false);
        setProfileSavePending(false);
        setProfileEndpoints([]);
        setManualEndpointId(null);
        setCatalogServers([]);
        setManualServerId(null);
        return;
    } setBusy(true); try {
        await invoke('clear_profile');
        setProfile('');
        setProfileName('');
        setProfileSecret(false);
        setShare(null);
        setProfileImported(false);
        setProfileSavePending(false);
        setProfileEndpoints([]);
        setManualEndpointId(null);
        setCatalogServers([]);
        setManualServerId(null);
        await pullStatus();
    }
    catch {
        setNotice(t('clearProfileError'));
    }
    finally {
        setBusy(false);
    } };
    const handleFile = (file?: File) => {
        if (!file) return;
        if (!isTauri()) { setNotice(t('desktopOnly')); return; }
        if (file.size > 1024 * 1024) { setNotice(t('profileTooLarge')); return; }
        // Keep private file contents out of the editable text box.
        setProfile('');
        setProfileFile(file);
    };
    const importProfile = async (input?: string) => {
        let document: string;
        try {
            document = decodeConfig(input ?? (profileFile ? await profileFile.text() : profile));
        } catch { setNotice(t('transferFailed')); return; }
        const kind = connectionDocumentKind(document); if (kind === 'empty')
        return; if (kind === 'invalid_json') {
        setNotice(t('invalidProfileJson'));
        return;
    } if (kind === 'invalid') {
        setNotice(t('invalidProfileFields'));
        return;
    } if (!isTauri()) {
        setNotice(t('desktopOnly'));
        setDialog(false);
        return;
    } setBusy(true); try {
        if (kind === 'catalog') {
            const result = await invoke<{
                servers: Array<{
                    id: string;
                    name: string;
                }>;
                manualServer: string | null;
                secret?: boolean;
            }>('import_catalog', { catalogText: document, secret: importSecret });
            setCatalogServers(result.servers);
            setProfileSecret(Boolean(result.secret));
            setManualServerId(result.manualServer);
            setProfileEndpoints([]);
            setManualEndpointId(null);
            setProfileName(t('serverCatalogCount').replace('{count}', String(result.servers.length)));
        }
        else {
            const result = await invoke<any>('import_profile', { profileText: document, secret: importSecret });
            setCatalogServers([]);
            setManualServerId(null);
            setProfileEndpoints(result.endpoints || []);
            setManualEndpointId(result.manualEndpoint || null);
            setProfileName(result?.name || 'Imported profile');
            setProfileSecret(Boolean(result.secret));
        }
        setProfileImported(true);
        setProfile('');
        setShare(null);
        setImportSecret(false);
        setProfileSavePending(false);
        await pullStatus();
        setDialog(false);
        setNotice(t('importSuccess'));
    }
    catch {
        setNotice(t('importError'));
    }
    finally {
        setBusy(false);
    } };
    const chooseCatalogServer = async (serverId: string) => {
        const next = serverId || null;
        if (busy) return;
        if (selectionRequiresStop(status.state, vpnStatus.state, vpnStatus.cleanupPending)) {
            setConfirmAction({ kind: 'selection', selectionKind: 'server', value: next });
            return;
        }
        try { await invoke('select_catalog_server', { serverId: next }); setManualServerId(next); }
        catch { setNotice(t('importError')); }
    };
    const chooseProfileEndpoint = async (endpointId: string) => {
        const next = endpointId || null;
        if (busy) return;
        if (selectionRequiresStop(status.state, vpnStatus.state, vpnStatus.cleanupPending)) {
            setConfirmAction({ kind: 'selection', selectionKind: 'endpoint', value: next });
            return;
        }
        try { await invoke('select_profile_endpoint', { endpointId: next }); setManualEndpointId(next); }
        catch { setNotice(t('endpointSetError')); }
    };
    const confirmPendingAction = async () => {
        if (!confirmAction || confirmBusy) return;
        setConfirmBusy(true);
        if (confirmAction.kind !== 'revoke') setBusy(true);
        try {
            if (confirmAction.kind === 'revoke') {
                await api(`/devices/${encodeURIComponent(confirmAction.row.id)}/revoke`, { method: 'POST' });
                setRefreshKey(value => value + 1);
            } else {
                let macSocksStopped = false;
                if (macosClient && connectionMode === 'vpn' && macVpnNeedsStop(vpnStatus.state, vpnStatus.cleanupPending)) {
                    const next = await invoke<VpnStatus>('stop_macos_vpn');
                    setVpnStatus(next);
                    if (!macVpnStopConfirmed(next.state, next.cleanupPending === true, next.socksReady === true)) {
                        throw new Error('macOS VPN cleanup is not confirmed');
                    }
                    macSocksStopped = true;
                    setStatus(stopped);
                }
                if (androidClient && nativeVpnNeedsStop) {
                    await invoke('plugin:rays-vpn|stop', { payload: { generation: vpnStatus.generation } });
                    let stoppedVpn = false;
                    for (let attempt = 0; attempt < 40; attempt++) {
                        const next = await invoke<VpnStatus>('plugin:rays-vpn|status');
                        setVpnStatus(next);
                        if (next.state === 'stopped' || (next.state === 'failed' && !next.cleanupPending)) { stoppedVpn = true; break; }
                        await new Promise(resolve => window.setTimeout(resolve, 250));
                    }
                    if (!stoppedVpn) throw new Error('VPN stop timed out');
                }
                if (!macSocksStopped && isProxyActive(status.state)) { await invoke('disconnect'); setStatus(stopped); }
                if (confirmAction.kind === 'selection') {
                    if (confirmAction.selectionKind === 'server') {
                        await invoke('select_catalog_server', { serverId: confirmAction.value });
                        setManualServerId(confirmAction.value);
                    } else {
                        await invoke('select_profile_endpoint', { endpointId: confirmAction.value });
                        setManualEndpointId(confirmAction.value);
                    }
                } else if (confirmAction.kind === 'mode') {
                    await invoke('set_connection_mode', { mode: confirmAction.value });
                    setConnectionMode(confirmAction.value);
                    setNotice(t('modeSaved'));
                } else if (confirmAction.kind === 'routes') {
                    await invoke('set_routing_rules', { rules: confirmAction.value });
                    setRoutingRules(confirmAction.value);
                    setNotice(t('routesSaved'));
                } else {
                    await invoke('set_per_app_proxy', { applicationPolicy: confirmAction.applicationPolicy, applications: confirmAction.applications });
                    setApplicationPolicy(confirmAction.applicationPolicy);
                    setApplications(confirmAction.applications);
                    setApplicationPolicyDraft(confirmAction.applicationPolicy);
                    setApplicationsDraft(confirmAction.applications.join('\n'));
                    setNotice(t('appPolicySaved'));
                }
            }
            setConfirmAction(null);
        } catch {
            setNotice(confirmAction.kind === 'revoke' ? t('apiError') : t('endpointSetError'));
        } finally { setConfirmBusy(false); setBusy(false); }
    };
    const retrySaveProfile = async () => {
        setBusy(true);
        try {
            await invoke('retry_save_enrolled_profile');
            setProfileSavePending(false);
            setNotice(t('profileSaveSuccess'));
        } catch {
            setNotice(t('profileSaveRetryError'));
        } finally { setBusy(false); }
    };
    const enrollDevice = async (event: React.FormEvent) => {
        event.preventDefault();
        if (!isTauri()) { setNotice(t('desktopOnly')); return; }
        setEnrollBusy(true);
        try {
            const result = await invoke<{ name: string; endpoints: Array<{ id: string; transport: string; label?: string }>; manualEndpoint: string | null; secret?: boolean; profileSaved?: boolean }>('enroll_device', {
                secret: importSecret, controlBase: enrollControlBase.trim(), oneTimeToken: enrollToken.trim(), serverPublicKey: enrollServerKey.trim(),
                policyPublicKey: enrollPolicyKey.trim() || null, name: enrollName.trim(),
            });
            setProfile('');
            setProfileName(result.name);
            setProfileSecret(Boolean(result.secret));
            setProfileEndpoints(result.endpoints);
            setManualEndpointId(result.manualEndpoint);
            setCatalogServers([]);
            setManualServerId(null);
            setProfileImported(true);
            setProfileSavePending(result.profileSaved === false);
            setEnrollToken('');
            await pullStatus();
            setDialog(false);
            setNotice(result.profileSaved === false ? t('profileSaveWarning') : t('enrollSuccess'));
        } catch {
            setNotice(t('enrollError'));
        } finally { setEnrollToken(''); setEnrollBusy(false); }
    };
    const toggleConnection = async () => {
        let startingMacVpn = false;
        if (busy) return;
        if (!isTauri()) { setNotice(t('desktopOnly')); return; }
        if (connectionMode === 'vpn' && !androidClient && !macosClient && !windowsClient && !linuxClient) { setNotice(t('vpnUnsupported')); return; }
        if (connectionMode === 'vpn' && windowsClient && !windowsVpnCanStartWithRoutes(routingRules.bypass.length)) { setNotice(lang === 'fa' ? 'قواعد مسیر مستقیم نامعتبر است.' : 'Invalid direct-route rules.'); return; }
        let stoppingVpn = false;
        const stopping = connectionMode === 'vpn' || androidClient ? nativeVpnNeedsStop : isProxyActive(status.state);
        setConnectionAction(stopping ? 'stop' : 'start');
        setBusy(true);
        try {
            if (androidClient) {
                stoppingVpn = nativeVpnNeedsStop;
                if (stoppingVpn) {
                    await invoke('plugin:rays-vpn|stop', { payload: { generation: vpnStatus.generation } });
                    setVpnStatus(previous => ({ ...previous, state: 'stopping' }));
                } else {
                    if (!profileImported) { startupWasTouched.current = true; setDialog(true); return; }
                    const resolver = await invoke<string>('validate_dns_resolver', { resolver: dnsResolver.trim() });
                    const next = await invoke<VpnStatus>('plugin:rays-vpn|start', { payload: {
                        socksAddr: '127.0.0.1:1080', dnsResolver: resolver, ipv6Enabled: false, mtu: 1500,
                        applicationPolicy, applications,
                    } });
                    setVpnStatus(next);
                }
                await pullStatus();
                return;
            }
            if ((windowsClient || linuxClient) && connectionMode === 'vpn') {
                stoppingVpn = nativeVpnNeedsStop;
                if (!stoppingVpn && !profileImported) { startupWasTouched.current = true; setDialog(true); return; }
                setVpnStatus(previous => ({ ...previous, state: stoppingVpn ? 'stopping' : 'starting' }));
                const next = await invoke<VpnStatus>(linuxClient ? (stoppingVpn ? 'stop_linux_vpn' : 'start_linux_vpn') : (stoppingVpn ? 'stop_windows_vpn' : 'start_windows_vpn'));
                setVpnStatus(next);
                await pullStatus();
                if (next.error) { setNotice(next.error); setNoticeIsError(true); }
                return;
            }
            if (macosClient && connectionMode === 'vpn') {
                if (macVpnNeedsStop(vpnStatus.state, vpnStatus.cleanupPending)) {
                    stoppingVpn = true;
                    const next = await invoke<VpnStatus>('stop_macos_vpn');
                    setVpnStatus(next);
                    if (!macVpnStopConfirmed(next.state, next.cleanupPending === true, next.socksReady === true)) {
                        throw new Error('macOS VPN route cleanup is still pending');
                    }
                    setStatus(stopped);
                    return;
                }
                if (!profileImported) { startupWasTouched.current = true; setDialog(true); return; }
                startingMacVpn = true;
                const next = await invoke<VpnStatus>('start_macos_vpn');
                setVpnStatus(next);
                if (next.socksReady) await pullStatus();
                if (next.state === 'awaiting_helper') setMacVpnSetupOpen(true);
                return;
            }
            if (isProxyActive(status.state) && connectionMode !== 'vpn') {
                await invoke('disconnect');
                setStatus(stopped);
                return;
            }
            if (!profileImported) { startupWasTouched.current = true; setDialog(true); return; }
            setStatus({ state: 'measuring' });
            const next = await invoke<Status>('connect');
            setStatus(next.state === 'ready' && !next.endpoint ? { ...next, state: 'measuring' } : next);
        } catch (error) {
            if ((windowsClient || linuxClient) && connectionMode === 'vpn') {
                setNotice(typeof error === 'string' ? error : t(stoppingVpn ? 'vpnStopError' : 'vpnStartError'));
                try { setVpnStatus(await invoke<VpnStatus>(linuxClient ? 'linux_vpn_status' : 'windows_vpn_status')); await pullStatus(); } catch { /* retain setup error */ }
            } else if (macosClient && connectionMode === 'vpn' && typeof error === 'string') {
                setNotice(error.includes('no signed policy ingress is reachable') ? t('policyIngressUnavailable') : error);
                try { setVpnStatus(await invoke<VpnStatus>('macos_vpn_status')); await pullStatus(); } catch { /* keep the setup error visible */ }
            } else setNotice(stoppingVpn ? (macosClient ? t('macVpnCleanup') : t('vpnStopError')) : macosClient && connectionMode === 'vpn' ? (startingMacVpn ? t('macVpnConnectError') : macVpnNeedsStop(vpnStatus.state, vpnStatus.cleanupPending) ? t('macVpnCleanup') : t('macVpnUnavailable')) : androidClient && connectionMode === 'vpn' ? t('vpnStartError') : isProxyActive(status.state) ? t('disconnectError') : t('connectError'));
            setNoticeIsError(true);
        } finally { setConnectionAction(null); setBusy(false); }
    };
    const requestConnectionMode = async (next: ConnectionMode) => {
        if (busy || next === connectionMode) return;
        if (next === 'vpn' && !androidClient && !macosClient && !windowsClient && !linuxClient) { setNotice(t('vpnUnsupported')); return; }
        if (next === 'vpn' && windowsClient && !windowsVpnCanStartWithRoutes(routingRules.bypass.length)) { setNotice(lang === 'fa' ? 'قواعد مسیر مستقیم نامعتبر است.' : 'Invalid direct-route rules.'); return; }
        if (!isTauri()) { setNotice(t('desktopOnly')); return; }
        if (selectionRequiresStop(status.state, vpnStatus.state, vpnStatus.cleanupPending)) {
            setConfirmAction({ kind: 'mode', value: next });
            return;
        }
        setBusy(true);
        try { await invoke('set_connection_mode', { mode: next }); setConnectionMode(next); setNotice(t('modeSaved')); }
        catch { setNotice(next === 'vpn' && !androidClient && !macosClient && !windowsClient && !linuxClient ? t('vpnUnsupported') : t('preferencesUnavailable')); }
        finally { setBusy(false); }
    };
    const routingSavedNotice = () => selectionRequiresStop(status.state, vpnStatus.state, vpnStatus.cleanupPending)
        ? (lang === 'fa' ? 'قواعد ذخیره شد و پس از اتصال دوباره اعمال می‌شوند.' : 'Direct routes saved. Reconnect to apply them.')
        : t('routesSaved');
    const applyRoutingRules = async (next: RoutingRules): Promise<boolean> => {
        if (busy) return false;
        if (!isTauri()) { setNotice(t('desktopOnly')); return false; }
        setBusy(true);
        try {
            const saved = await invoke<{ routingRules: RoutingRules }>('set_routing_rules', { rules: next });
            setRoutingRules(saved.routingRules);
            setNotice(routingSavedNotice());
            return true;
        }
        catch { setNotice(t('invalidRoute')); return false; }
        finally { setBusy(false); }
    };
    const applyPerAppProxy = async () => {
        if (!androidClient) { setNotice(t('appSelectionUnavailable')); return; }
        const packageList = [...new Set(applicationsDraft.split(/[\n,]/).map(item => item.trim()).filter(Boolean))];
        if (packageList.length > 64 || packageList.some(value => !/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/.test(value) || value === 'com.rays.connect')) { setNotice(t('invalidPackageIds')); return; }
        if (applicationPolicyDraft === 'all' && packageList.length) { setNotice(applicationPolicyDraft === 'all' ? t('allAppsRequired') : t('invalidPackageIds')); return; }
        if (!isTauri()) { setNotice(t('desktopOnly')); return; }
        if (selectionRequiresStop(status.state, vpnStatus.state, vpnStatus.cleanupPending)) {
            setConfirmAction({ kind: 'apps', applicationPolicy: applicationPolicyDraft, applications: packageList });
            return;
        }
        setBusy(true);
        try {
            await invoke('set_per_app_proxy', { applicationPolicy: applicationPolicyDraft, applications: packageList });
            setApplicationPolicy(applicationPolicyDraft);
            setApplications(packageList);
            setApplicationsDraft(packageList.join('\n'));
            setNotice(t('appPolicySaved'));
        } catch { setNotice(t('appSelectionUnavailable')); }
        finally { setBusy(false); }
    };
    const addDirectRoute = async (event: React.FormEvent) => {
        event.preventDefault();
        const value = routeDraft.trim();
        let rule: BypassRule;
        if (routeKind === 'ip') rule = { kind: 'ip', address: value };
        else if (routeKind === 'cidr') {
            const [network, prefixText, extra] = value.split('/');
            if (!network || !prefixText || extra !== undefined || !/^\d+$/.test(prefixText)) { setNotice(t('invalidRoute')); return; }
            rule = { kind: 'cidr', network, prefix: Number(prefixText) };
        } else rule = { kind: routeKind, domain: routeKind === 'domain_suffix' ? value.replace(/^\./, '').toLowerCase() : value.toLowerCase() };
        if (await applyRoutingRules({ bypass: [...routingRules.bypass, rule] })) setRouteDraft('');
    };
    const removeDirectRoute = (index: number) => applyRoutingRules({ bypass: routingRules.bypass.filter((_, item) => item !== index) });

    useEffect(() => {
        if (!isTauri()) return;
        let active = true;
        invoke<StartupSettings>('get_startup_settings').then(value => {
            if (active) { setStartupSettings(value); setStartupLoaded(true); }
        }).catch(() => { if (active) setNotice(t('settingsFailed')); });
        return () => { active = false; };
    }, []);
    useEffect(() => {
        if (!startupLoaded || !preferencesLoaded || !profileLoaded || status.state === 'checking' || vpnStatus.state === 'checking' || autoConnectAttempted.current) return;
        autoConnectAttempted.current = true;
        if (startupSettings.autoConnectOnStart && !startupWasTouched.current && profileImported && !busy && !isProxyActive(status.state) && !nativeVpnNeedsStop) void toggleConnection();
    }, [startupLoaded, preferencesLoaded, profileLoaded, status.state, vpnStatus.state, profileImported, busy]);
    const saveStartupSettings = async (next: StartupSettings) => {
        startupWasTouched.current = true;
        setSettingsBusy(true);
        try { setStartupSettings(await invoke<StartupSettings>('set_startup_settings', { settings: next })); setNotice(t('settingsSaved')); }
        catch { setNotice(t('settingsFailed')); }
        finally { setSettingsBusy(false); }
    };
    const copyConfig = async (config?: string) => {
        if (profileSecret) return;
        try { await writeText(config ?? encodeConfig(await invoke<string>('export_connection_config'))); setNotice(t('configCopied')); }
        catch { setNotice(t('clipboardFailed')); }
    };
    const shareConfig = async () => {
        if (profileSecret) return;
        try {
            const config = encodeConfig(await invoke<string>('export_connection_config'));
            let qr: string | null = null;
            try { qr = await QRCode.toDataURL(config, { errorCorrectionLevel: 'L', margin: 4, width: 640 }); } catch { /* Clipboard remains available for large catalogs. */ }
            setShare({ config, qr });
        } catch { setNotice(t('transferFailed')); }
    };
    const importClipboard = async () => {
        try { const text = await readText(); if (!text) throw new Error('Empty clipboard'); await importProfile(text); }
        catch { setNotice(t('clipboardFailed')); }
    };
    const acceptCameraConfig = (text: string) => { setCameraOpen(false); startupWasTouched.current = true; setDialog(true); void importProfile(text); };
    const importCamera = async () => {
        if (androidClient || (isTauri() && /iphone|ipad/i.test(navigator.userAgent))) {
            setScanBusy(true);
            let opened = false;
            try {
                let permission = await checkPermissions();
                if (permission !== 'granted') permission = await requestPermissions();
                if (permission !== 'granted') throw new Error('Camera permission denied');
                opened = true;
                setNativeScanOpen(true);
                const result = await Promise.race([
                    scan({ formats: [Format.QRCode], windowed: true }),
                    new Promise<never>((_, reject) => { nativeScanCancel.current = () => reject(new Error('cancelled')); }),
                ]);
                await importProfile(result.content);
            } catch (error) { if (!(error instanceof Error && error.message === 'cancelled')) setNotice(t('cameraFailed')); }
            finally {
                nativeScanCancel.current = null;
                if (opened) { try { await cancelScan(); } catch { /* The camera may already be closed. */ } }
                setNativeScanOpen(false);
                setScanBusy(false);
            }
        } else { setDialog(false); setCameraOpen(true); }
    };
    useEffect(() => {
        if (!nativeScanOpen) return;
        document.documentElement.dataset.nativeScan = 'true';
        const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') nativeScanCancel.current?.(); };
        window.addEventListener('keydown', escape);
        return () => { delete document.documentElement.dataset.nativeScan; window.removeEventListener('keydown', escape); nativeScanCancel.current?.(); void cancelScan().catch(() => {}); };
    }, [nativeScanOpen]);
    const macVpnButtonActive = macosClient && connectionMode === 'vpn' && getMacVpnButtonActive(vpnStatus.state, vpnStatus.cleanupPending === true, status.state);
    const vpnButtonActive = (androidClient || windowsClient || linuxClient) && connectionMode === 'vpn' ? nativeVpnNeedsStop : macosClient && connectionMode === 'vpn' ? macVpnButtonActive : isProxyActive(status.state);
    const connectionReady = connectionMode === 'vpn' && (androidClient || macosClient || windowsClient || linuxClient) ? vpnStatus.state === 'running' && (!macosClient || isMacVpnReady(vpnStatus.state, vpnStatus.socksReady === true)) : isProxyReady(status.state);
    const serverManagement = manageServer || serverStatus.running;
    useEffect(() => { if (!dialog && !scanBusy && !cameraOpen) setImportSecret(false); }, [dialog, scanBusy, cameraOpen]);
    useEffect(() => { localStorage.setItem('rays-manage-server', String(manageServer)); }, [manageServer]);
    useEffect(() => { if (!serverManagement && (mode === 'admin' || mode === 'server' || mode === 'cloudflare' || mode === 'warp')) setMode('client'); }, [serverManagement, mode]);
    const title = mode === 'warp' ? 'WARP' : mode === 'cloudflare' ? (lang === 'fa' ? 'حساب‌های کلادفلر' : 'Cloudflare accounts') : mode === 'settings' ? t('settings') : mode === 'client' ? t('client') : mode === 'routing' ? t('routingPage') : mode === 'server' ? t('server') : t(tab);
    const recovering = status.state === 'reconnecting';
    const connectionPending = connectionAction !== null || status.state === 'checking' || status.state === 'measuring' || recovering ||
        (connectionMode === 'vpn' && ['checking', 'starting', 'stopping'].includes(vpnStatus.state));
    const showLiveStatus = connectionReady && !connectionPending && !shouldShowProxyFlowError(status.state, Boolean(status.error));
    const pendingLabel = connectionAction === 'stop'
        ? connectionMode === 'vpn' ? t('vpnStopping') : rtl ? 'توقف پروکسی…' : 'Stopping proxy…'
        : t('connecting');
    const navigationLabel = rtl ? 'ناوبری اصلی' : 'Main navigation';
    return <div className={`shell ${sidebarCollapsed ? 'sidebar-collapsed' : ''} ${androidClient ? 'android-app' : ''}`}><aside className="sidebar"><div className="brand"><img className="brand-mark" src="/rays-connect-mark.png" alt="" aria-hidden="true"/><div className="brand-copy"><strong dir="ltr">Rays Connect</strong></div><button className="icon-button side-toggle" aria-label={t(sidebarCollapsed ? 'expandMenu' : 'collapseMenu')} title={t(sidebarCollapsed ? 'expandMenu' : 'collapseMenu')} aria-expanded={!sidebarCollapsed} onClick={() => setSidebarCollapsed(value => !value)}>{sidebarCollapsed ? <PanelLeftOpen size={17}/> : <PanelLeftClose size={17}/>}</button></div><nav className="side-scroll" aria-label={navigationLabel}><div className="side-label">{t('workspace')}</div><button className={`nav-item ${mode === 'client' ? 'active' : ''}`} aria-current={mode === 'client' ? 'page' : undefined} aria-label={t('clientView')} title={t('clientView')} onClick={() => setMode('client')}><Wifi size={17}/><span>{t('clientView')}</span></button><button className={`nav-item ${mode === 'routing' ? 'active' : ''}`} aria-current={mode === 'routing' ? 'page' : undefined} aria-label={t('routingPage')} title={t('routingPage')} onClick={() => setMode('routing')}><Globe2 size={17}/><span>{t('routingPage')}</span></button>{serverManagement && <><button className={`nav-item ${mode === 'server' ? 'active' : ''}`} aria-current={mode === 'server' ? 'page' : undefined} aria-label={t('server')} title={t('server')} onClick={() => setMode('server')}><Server size={17}/><span>{t('server')}</span></button></>}<button className={`nav-item ${mode === 'settings' ? 'active' : ''}`} aria-current={mode === 'settings' ? 'page' : undefined} aria-label={t('settings')} title={t('settings')} onClick={() => { setControlOriginDraft(apiBaseInvalid ? rawApiBase : apiBaseOverride ? apiBase : ''); setSettingsError(''); setMode('settings'); }}><Settings size={17}/><span>{t('settings')}</span></button>{serverManagement && <><div className="side-label extra-label">{t('administrator')}</div>{(['overview', 'users', 'devices'] as Tab[]).map((item, i) => <button key={item} className={`nav-item ${mode === 'admin' && tab === item ? 'active' : ''}`} aria-current={mode === 'admin' && tab === item ? 'page' : undefined} aria-label={t(item)} title={t(item)} onClick={() => openAdminTab(item)}>{i === 0 ? <LayoutDashboard size={17}/> : i === 1 ? <Users size={17}/> : <Server size={17}/>}<span>{t(item)}</span></button>)}<button className={`nav-item ${mode === 'cloudflare' ? 'active' : ''}`} aria-current={mode === 'cloudflare' ? 'page' : undefined} aria-label="Cloudflare" title="Cloudflare" onClick={() => setMode('cloudflare')}><Globe2 size={17}/><span>Cloudflare</span></button><button className={`nav-item ${mode === 'warp' ? 'active' : ''}`} aria-current={mode === 'warp' ? 'page' : undefined} aria-label="WARP" title="WARP" onClick={() => setMode('warp')}><Globe2 size={17}/><span>WARP</span></button></>}</nav>
        <div className="sidebar-bottom"><span dir="ltr">v{appVersion}</span></div>
    </aside>
    <main className="main">
        <header className="topbar">
            <div className="crumb">
                <img src="/rays-connect-mark.png" width="32" height="32" alt=""/>
                {mode === 'client' ? <><h1>{t('connectionTitle')}</h1><strong dir="ltr">Rays Connect</strong></> : <span>{title}</span>}
            </div>
            <div className="top-actions">{serverManagement && <div className={`api-indicator ${apiUp ? 'healthy' : ''}`}><i />{apiBaseInvalid ? t('unsafeApiUrl') : apiUp ? t('online') : t('offline')}</div>}<button className="icon-button" aria-label={t('theme')} onClick={() => setDark(!dark)}>{dark ? <Sun size={18}/> : <Moon size={18}/>}</button><div className="divider"/><button className="lang-button" aria-label={rtl ? "English" : "فارسی"} title={rtl ? "English" : "فارسی"} onClick={() => setLang(rtl ? 'en' : 'fa')}><Globe2 size={16}/><span>{rtl ? 'English' : 'فارسی'}</span></button></div></header>
 <div className="page-scroller" ref={pageScrollRef}>{(mode === 'admin' || mode === 'cloudflare' || mode === 'warp') && <nav className="mobile-admin-tabs" aria-label={t('admin')}>{(['overview','users','devices'] as Tab[]).map(item => <button key={item} className={mode === 'admin' && tab === item ? 'selected' : ''} onClick={() => openAdminTab(item)}>{t(item)}</button>)}<button className={mode === 'cloudflare' ? 'selected' : ''} onClick={() => setMode('cloudflare')}>Cloudflare</button><button className={mode === 'warp' ? 'selected' : ''} onClick={() => setMode('warp')}>WARP</button></nav>}{mode === 'settings' ? <section key="settings" className="settings-page"><div className="client-intro"><div><h1>{t('settings')}</h1></div></div><div className="panel startup-panel"><h2>{t('startupTitle')}</h2>{(['startOnStartup', 'autoConnectOnStart', 'startMinimized', 'minimizeOnClose'] as const).filter(key => !androidClient || key === 'autoConnectOnStart').map(key => <label className="settings-toggle" key={key}><span>{t(key)}</span><input type="checkbox" role="switch" checked={startupSettings[key]} disabled={!startupLoaded || settingsBusy || (!isDesktopApp() && key !== 'autoConnectOnStart')} onChange={event => void saveStartupSettings({ ...startupSettings, [key]: event.target.checked })}/></label>)}</div>{androidClient && <div className="panel"><h2>{lang === 'fa' ? 'اتصال در پس‌زمینه' : 'Background connection'}</h2><p>{lang === 'fa' ? 'اتصال با بستن پنجره ادامه دارد. از کاشی تنظیمات سریع یا اعلان برای قطع و وصل استفاده کنید.' : 'Your connection stays active when the app window is closed. Use Quick Settings or the notification to control it.'}</p><button type="button" className="soft-button" onClick={async () => { try { const added = await invoke<boolean>('plugin:rays-vpn|add_quick_settings_tile'); if (!added) setNotice(lang === 'fa' ? 'پنل تنظیمات سریع اندروید را ویرایش و Rays Connect را اضافه کنید.' : 'Edit the Android Quick Settings panel and add Rays Connect.'); } catch { setNotice(lang === 'fa' ? 'پنل تنظیمات سریع اندروید را ویرایش و Rays Connect را اضافه کنید.' : 'Edit the Android Quick Settings panel and add Rays Connect.'); } }}><Plus size={16}/>{lang === 'fa' ? 'افزودن به تنظیمات سریع' : 'Add Quick Settings button'}</button></div>}<div className="panel server-management-settings"><h2>{lang === 'fa' ? 'مدیریت سرور' : 'Server management'}</h2><label className="settings-toggle"><span>{lang === 'fa' ? 'افزودن یا فعال‌سازی سرور' : 'Add or activate a server'}</span><input type="checkbox" role="switch" checked={serverManagement} disabled={serverStatus.running || managementBusy || loginBusy} onChange={event => void changeServerManagement(event.target.checked)}/></label>{serverManagement && <button className="soft-button" onClick={() => setMode('cloudflare')}><Globe2 size={16}/>{lang === 'fa' ? 'پیوندهای API کلادفلر' : 'Cloudflare API links'}</button>}{serverManagement && isDesktopApp() && <button className="soft-button" onClick={() => setMode('server')}><Server size={16}/>{lang === 'fa' ? 'اجرای سرور روی این دستگاه' : 'Run a server on this device'}</button>}</div>{serverManagement && <form className="panel settings-origin" onSubmit={saveControlOrigin}><h2>{t('controlOrigin')}</h2><label className="origin-field">{t('controlOrigin')}<input dir="ltr" value={controlOriginDraft} onChange={event => setControlOriginDraft(event.target.value)} placeholder="https://rays.example.com"/></label>{settingsError && <p role="alert" className="server-error">{settingsError}</p>}<button className="primary-button" type="submit">{t('saveOrigin')}</button>{savedAdminPassword && <button className="soft-button" type="button" onClick={() => void forgetAdminPassword()}>{t('forgetPassword')}</button>}</form>}<small className="app-version" dir="ltr">Rays Connect v{appVersion}</small></section> : mode === 'client' ? <section key="connection" className="client-page dashboard">
        <div className={`connect-panel connection-hero ${showLiveStatus ? 'connection-active' : ''} ${connectionPending ? 'connection-pending' : ''} ${!isTauri() ? 'web-connect-panel' : ''}`}>{!isTauri() && <div className="desktop-required-note">{t('desktopOnly')}</div>}<div className="connect-main-row"><div id="connection-status" role="status" aria-live="polite" className={`connect-state ${shouldShowProxyFlowError(status.state, Boolean(status.error)) || (connectionMode === 'vpn' && vpnStatus.state === 'failed') ? 'state-error' : ''}`}>{connectionMode === 'vpn' && (androidClient || macosClient || windowsClient || linuxClient) ? <><i className={`state-indicator ${vpnStatus.state === 'running' && (!macosClient || isMacVpnReady(vpnStatus.state, vpnStatus.socksReady === true)) ? 'live' : nativeVpnActive || vpnStatus.state === 'awaiting_helper' ? 'starting' : ''}`}/>{macosClient ? vpnStatus.state === 'awaiting_helper' ? t('macVpnHelperNeededShort') : vpnStatus.state === 'cleanup_pending' || (vpnStatus.cleanupPending && !['running','starting','failed'].includes(vpnStatus.state)) ? t('vpnStopping') : vpnStatus.state === 'running' ? (isMacVpnReady(vpnStatus.state, vpnStatus.socksReady === true) ? t('vpnRunning') : t('macVpnSocksUnavailable')) : vpnStatus.state === 'starting' || vpnStatus.state === 'stopping' ? t(vpnStatus.state === 'starting' ? 'vpnStarting' : 'vpnStopping') : vpnStatus.state === 'unsupported' ? t('macVpnUnavailable') : vpnStatus.state === 'failed' ? t('vpnFailed') : t('vpnStopped') : vpnStatus.state === 'running' ? t('vpnRunning') : vpnStatus.state === 'starting' || vpnStatus.state === 'checking' ? t('vpnStarting') : vpnStatus.state === 'stopping' ? t('vpnStopping') : vpnStatus.state === 'failed' ? t('vpnFailed') : t('vpnStopped')}</> : shouldShowProxyFlowError(status.state, Boolean(status.error)) ? t('flowError') : status.state === 'checking' ? <><i className="state-indicator starting"/>{t('checkingProxy')}</> : isProxyActive(status.state) ? <><i className={`state-indicator ${recovering ? 'starting' : isProxyReady(status.state) ? 'live' : (status.state === 'connected_direct' || status.state === 'connected_udp') ? 'direct' : 'starting'}`}/>{status.state === 'measuring' ? t('connecting') : status.state === 'connected' ? t('connected') : (status.state === 'connected_direct' || status.state === 'connected_udp') ? t('directTraffic') : status.state === 'reconnecting' ? t('recoveringProxy') : t('proxyReady')}</> : <><i className="state-indicator"/>{t('disconnected')}</>}</div><div className="connect-actions-row"><div className="connect-mode-control"><div className="mode-choice connect-mode-choice" data-mode={connectionMode} role="group" aria-label={t('connectionMode')}><button type="button" className={connectionMode === 'socks' ? 'mode-option selected' : 'mode-option'} aria-pressed={connectionMode === 'socks'} disabled={busy || nativeVpnNeedsStop} onClick={() => requestConnectionMode('socks')}><Wifi size={15}/>{t('socksMode')}</button><button type="button" className={connectionMode === 'vpn' ? 'mode-option selected' : 'mode-option'} aria-pressed={connectionMode === 'vpn'} disabled={busy || (!androidClient && !macosClient && !windowsClient && !linuxClient)} title={!androidClient && !macosClient && !windowsClient && !linuxClient ? t('vpnModeUnavailable') : undefined} onClick={() => requestConnectionMode('vpn')}><Shield size={15}/>{t('vpnMode')}</button></div></div><div className="power-stage"><Signal/></div><button aria-busy={connectionAction !== null} aria-describedby="connection-status" className={`connect-button ${vpnButtonActive ? 'is-connected' : ''}`} onClick={toggleConnection} disabled={busy || status.state === 'checking' || ((androidClient || macosClient || windowsClient || linuxClient) && connectionMode === 'vpn' && vpnStatus.state === 'checking') || !isTauri()}>{connectionAction ? <RefreshCw className="spin" size={40} aria-hidden="true"/> : <Power size={44} strokeWidth={1.6} aria-hidden="true"/>}<span>{connectionAction ? pendingLabel : (androidClient || macosClient || windowsClient || linuxClient) && connectionMode === 'vpn' ? (macosClient && vpnStatus.state === 'awaiting_helper' && isProxyActive(status.state) ? t('disconnect') : vpnButtonActive ? t('vpnDisconnect') : t('vpnConnect')) : (isProxyActive(status.state) ? t('disconnect') : t('connect'))}</span></button></div></div><div className="connect-guidance">{androidClient && vpnStatus.state === 'failed' ? (vpnStatus.error || t('connectError')) : windowsClient && connectionMode === 'vpn' ? (vpnStatus.cleanupPending && vpnStatus.state !== 'running' ? (lang === 'fa' ? 'در حال بازیابی تنظیمات شبکه ویندوز…' : 'Restoring Windows network settings…') : (lang === 'fa' ? 'راه‌اندازی خودکار انجام می‌شود. پنجره دسترسی مدیر ویندوز را تأیید کنید.' : 'Setup is automatic. Approve the Windows administrator prompt when it appears.')) : macosClient && connectionMode === 'vpn' && vpnStatus.state === 'awaiting_helper' ? t(vpnStatus.socksReady ? 'macVpnAwaiting' : 'macVpnPreparing') : macosClient && connectionMode === 'vpn' && (vpnStatus.state === 'cleanup_pending' || vpnStatus.state === 'stopping') ? t('macVpnCleanup') : preferencesError ? preferencesError : (!androidClient && !macosClient && !windowsClient && !linuxClient && connectionMode === 'vpn') ? t('vpnModeUnavailable') : null}</div>
            <p className="mode-hint">{t(connectionMode === 'vpn' ? 'vpnModeHint' : 'socksModeHint')}</p>
        </div>
        <div className="client-bottom-grid">
            {profileSavePending && <div className="warning-note enrollment-save-warning" role="alert">{t('profileSaveWarning')}<button className="soft-button" onClick={retrySaveProfile} disabled={busy}>{busy ? <RefreshCw className="spin" size={14}/> : null}{t('retrySaveProfile')}</button></div>}
            <div className="info-card profile-card" data-empty={!profileName}>
                <div className="card-heading">
                    <div className="card-icon cyan"><LockKeyhole size={19}/></div>
                    <div><h3>{t('profile')}</h3></div>
                </div>
                {profileName ? <div className="profile-file">
                    <div className="file-icon"><Shield size={17}/></div>
                    <div className="file-info"><strong dir="auto" title={profileName}>{profileName}</strong>
                        <span>{profileImported ? t('loaded') : t('pending')}</span>
                    </div>
                    <button className="icon-button" onClick={removeProfile} disabled={busy} aria-label={rtl ? 'حذف پروفایل' : 'Remove profile'}>
                        {busy ? <RefreshCw className="spin" size={15}/> : <X size={16}/>}
                    </button>
                </div> : <p className="profile-hint">{t('profileTransportHint')}</p>}
                <div className="profile-config-actions">
                    <button className={profileName ? 'soft-button' : 'primary-button drop-area'} onClick={() => { startupWasTouched.current = true; setDialog(true); }} disabled={busy}>
                        <Plus size={17}/>{t(profileName ? 'changeProfile' : 'import')}
                    </button>
                    {!profileSecret && profileImported && <>
                        <button className="soft-button" aria-label={t('shareConfig')} disabled={busy} onClick={() => void shareConfig()}><Share2 size={15}/>{rtl ? 'اشتراک' : 'Share'}</button>
                        <button className="soft-button" aria-label={t('copyConfig')} disabled={busy} onClick={() => void copyConfig()}><Copy size={15}/>{rtl ? 'کپی' : 'Copy'}</button>
                    </>}
                    {profileSecret && <span className="secret-profile-badge"><LockKeyhole size={14}/>{rtl ? 'پروفایل محرمانه' : 'Secret profile'}</span>}
                </div>
                {catalogServers.length > 0 && <label className="catalog-select">{t('serverSelection')}<StyledPicker label={t('serverSelection')} value={manualServerId || ''} options={[{value:'',label:t('automaticSelection')}, ...catalogServers.map(server => ({value:server.id,label:server.name}))]} disabled={busy} onChange={chooseCatalogServer}/><small>{status.serverId ? t('connectedServer') + ': ' + (catalogServers.find(server => server.id === status.serverId)?.name || status.serverId) : t('selectionAppliesNext')}</small>{manualServerId && <small>{t('manualServerHint')}</small>}</label>}{profileEndpoints.length > 0 && catalogServers.length === 0 && <label className="catalog-select">{t('protocolOverride')}<StyledPicker label={t('protocolOverride')} value={manualEndpointId || ''} options={[{value:'',label:t('automaticEndpoint')}, ...profileEndpoints.map(endpoint => ({value:endpoint.id,label:endpoint.label || `${endpoint.transport} · ${endpoint.id}`}))]} disabled={busy} onChange={chooseProfileEndpoint}/><small>{t('endpointAppliesNext')}</small>{manualEndpointId && <small>{t('manualEndpointHint')}</small>}</label>}
            {profileEndpoints.length > 0 && catalogServers.length === 0 && isTauri() && <details className="transport-options">
                <summary><Activity size={16}/>{rtl ? 'آزمایش مسیرهای انتقال' : 'Transport tests'}<ChevronDown size={16}/></summary>
                <TransportProbe
                lang={lang} busy={busy} setBusy={setBusy} endpoints={profileEndpoints}
                connected={selectionRequiresStop(status.state, vpnStatus.state, vpnStatus.cleanupPending)}
                manual={manualEndpointId} choose={chooseProfileEndpoint}
                onProfile={profile => {
                    setProfileEndpoints(profile.endpoints);
                    setManualEndpointId(profile.manualEndpoint);
                }}
                />
            </details>}
            </div>
            <div className="info-card session-card">
                <div className="card-heading">
                    <div className="card-icon violet"><Activity size={19}/></div>
                    <div><h3>{t('sessionActivity')}</h3></div>
                </div>
                {isProxyActive(status.state) ? <div className="session-active">
                    <span>{t(proxyStatusLabel(status.state))}</span>
                    <strong className="session-flow-count">{status.activeFlows ?? 0} {status.activeFlows === 1 && !rtl ? 'active flow' : t('flows')}</strong>
                    {status.socksAddress && <code dir="ltr">{status.socksAddress}</code>}
                </div> : <p className="session-empty">{t('sessionEmpty')}</p>}
            </div>
            <div className="routing-summary-strip">
                <button type="button" className="route-link" onClick={() => setMode('routing')} aria-label={t('manageRouting')}>
                    <span className="card-icon"><Globe2 size={19}/></span>
                    <span><strong>{t('routingPage')}</strong><small>{routingRules.bypass.length === 1 && !rtl ? '1 direct rule' : t('routingCount').replace('{count}', String(routingRules.bypass.length))}</small></span>
                    {rtl ? <ChevronLeft size={18}/> : <ChevronRight size={18}/>}
                </button>
            </div>
        </div>
    </section> : mode === 'routing' ? <section key="routing" className="routing-page client-page"><div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line"/>{t('client')}</div><h1>{t('routingPage')}</h1><p>{androidClient ? t('routingPageHint') : rtl ? 'مقصدهایی را که بدون تونل به آن‌ها متصل می‌شوید انتخاب کنید.' : 'Choose which destinations bypass the tunnel.'}</p></div><button type="button" className="soft-button" onClick={() => setMode('client')}><Wifi size={15}/>{t('backToClient')}</button></div>{androidClient && <details className="network-options info-card"><summary>{lang === 'fa' ? 'تنظیمات شبکه' : 'Network options'}<ChevronDown size={16}/></summary><p className="field-note">{t('vpnNote')}</p></details>}<RoutingTransfer currentRoutingRules={routingRules} lang={lang} t={key => t(key as keyof typeof copy.en)} disabled={busy || (Boolean(vpnStatus.cleanupPending) && vpnStatus.state !== 'running')} onImport={async rules => {
        if (!await applyRoutingRules(rules)) throw new Error('Could not save routing rules');
    }}/><div className="routing-layout"><div className="info-card route-editor-card"><div className="card-heading"><div className="card-icon violet"><Globe2 size={17}/></div><div><h3>{t('routingRules')}</h3><p>{t('routingHint')}</p></div></div><small className="field-note">{macosClient && connectionMode === 'vpn' ? t('macVpnDomainCaveat') : t('routingDomainCaveat')}</small>{windowsClient && <p className="warning-note">{lang === 'fa' ? 'مسیرهای مستقیم در حالت VPN و SOCKS ویندوز پشتیبانی می‌شوند. برای اعمال قواعد ذخیره‌شده، دوباره متصل شوید.' : 'Direct routes work in Windows VPN and SOCKS modes. Reconnect to apply saved changes.'}</p>}<form className="direct-route-form" onSubmit={addDirectRoute}><label>{t('routeType')}<StyledPicker label={t('routeType')} value={routeKind} options={[{value:'ip',label:t('routeIp')},{value:'cidr',label:t('routeCidr')},{value:'domain_exact',label:t('routeExactDomain')},{value:'domain_suffix',label:t('routeDomainSuffix')}]} disabled={busy} onChange={value => setRouteKind(value as BypassRule['kind'])}/></label><label>{t(routeKind === 'ip' ? 'routeIp' : routeKind === 'cidr' ? 'routeCidr' : routeKind === 'domain_exact' ? 'routeExactDomain' : 'routeDomainSuffix')}<input dir="ltr" value={routeDraft} onChange={event => setRouteDraft(event.target.value)} placeholder={t(routeKind === 'ip' ? 'routePlaceholderIp' : routeKind === 'cidr' ? 'routePlaceholderCidr' : 'routePlaceholderDomain')} disabled={busy}/></label><button className="soft-button" disabled={busy || !routeDraft.trim()}><Plus size={15}/>{t('addRoute')}</button></form><div className="route-list">{routingRules.bypass.length ? routingRules.bypass.map((rule,index) => <div className="route-row" key={`${rule.kind}-${index}`}><code dir="ltr">{rule.kind === 'ip' ? rule.address : rule.kind === 'cidr' ? `${rule.network}/${rule.prefix}` : `${rule.kind === 'domain_suffix' ? '*.' : ''}${rule.domain}`}</code><span>{t(rule.kind === 'ip' ? 'routeIp' : rule.kind === 'cidr' ? 'routeCidr' : rule.kind === 'domain_exact' ? 'routeExactDomain' : 'routeDomainSuffix')}</span><button type="button" className="icon-button" aria-label={t('removeRoute')} disabled={busy} onClick={() => removeDirectRoute(index)}><X size={15}/></button></div>) : <p className="route-empty">{t('noDirectRoutes')}</p>}</div></div>{androidClient && <div className="info-card app-routing-card"><div className="card-heading"><div className="card-icon violet"><LayoutDashboard size={17}/></div><div><h3>{t('perAppProxy')}</h3><p>{t('appPolicy')}</p></div></div>{connectionMode === 'vpn' ? <><label>{t('appPolicy')}<StyledPicker label={t('appPolicy')} value={applicationPolicyDraft} options={[{value:'all',label:t('appAll')},{value:'include',label:t('appInclude')},{value:'exclude',label:t('appExclude')}]} disabled={busy} onChange={value => setApplicationPolicyDraft(value as ApplicationPolicy)}/></label>{applicationPolicyDraft !== 'all' && <label>{t('packageIds')}<textarea dir="ltr" value={applicationsDraft} onChange={event => setApplicationsDraft(event.target.value)} placeholder="com.example.browser
org.example.app" rows={4} maxLength={64 * 256}/><small>{t('packageIdsHint')}</small></label>}<button type="button" className="soft-button" onClick={applyPerAppProxy} disabled={busy}>{t('saveApps')}</button></> : <p className="field-note">{t('appsUnavailable')}</p>}</div>}</div></section> : mode === 'server' ? <section className="admin-page server-page"><div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line"/>{t('server')}</div><h1>{t('serverTitle')}</h1><p>{t('serverDesc')}</p></div></div>{!isDesktopApp() && <EmptyState message={t('serverDesktopOnly')}/>}{isDesktopApp() && <div className="panel local-server-panel"><div className="panel-title"><div><h2>{serverStatus.running ? t('serverRunning') : t('serverStopped')}</h2><p>{serverStatus.running ? t('serverApiNotice') : t('serverDesc')}</p></div><span className={`small-status ${serverStatus.running ? 'online' : ''}`}><i />{serverStatus.running ? t('active') : t('disconnected')}</span></div>{serverError && <div className="server-error" role="alert">{serverError}</div>}{serverStatus.running ? <div className="local-server-details"><label>{t('server')}<input readOnly value={serverStatus.address || ''}/></label><label>{t('serverKey')}<textarea dir="ltr" readOnly value={serverStatus.serverPublicKey || ''} rows={3}/></label><button className="primary-button danger-action" onClick={stopServer} disabled={serverBusy}>{serverBusy ? <RefreshCw className="spin" size={15}/> : <WifiOff size={15}/>} {t('serverStop')}</button></div> : <form className="local-server-form" onSubmit={startServer}><label>{t('serverPassword')}<input type="password" autoComplete="new-password" minLength={12} maxLength={128} required value={serverPassword} onChange={e => setServerPassword(e.target.value)}/></label><label>{t('serverTotp')}<input type="password" autoComplete="off" value={serverTotpSeed} onChange={e => setServerTotpSeed(e.target.value)}/></label><label>{t('publicBase')}<input dir="ltr" type="url" placeholder="https://connect.example.com" value={serverPublicBase} onChange={e => setServerPublicBase(e.target.value)}/></label><label>{t('egressSocks')}<input dir="ltr" placeholder="127.0.0.1:1080" value={serverEgressSocks} onChange={e => setServerEgressSocks(e.target.value)}/><small>{t(serverEgressSocks.trim() ? 'egressGatewayNote' : 'egressDirectNote')}</small></label><button className="primary-button" disabled={serverBusy || serverPassword.length < 12}>{serverBusy ? <RefreshCw className="spin" size={15}/> : <Server size={15}/>} {t('serverStart')}</button></form>}</div>}{isDesktopApp() && <div className="panel cloudflare-panel"><div className="panel-title"><div><h2>{t('provisionTitle')}</h2><p>{t('provisionHint')}</p></div></div>{cloudflareError && <div className="server-error" role="alert">{cloudflareError}</div>}<form className="cloudflare-form" onSubmit={inspectCloudflare}><label>{t('cloudflareToken')}<input type="password" autoComplete="off" value={cloudflareToken} onChange={e => setCloudflareToken(e.target.value)} required/></label><label>{t('accountId')}<input dir="ltr" value={cloudflareAccountId} onChange={e => setCloudflareAccountId(e.target.value)} required/></label><label>{t('zoneId')}<input dir="ltr" value={cloudflareZoneId} onChange={e => setCloudflareZoneId(e.target.value)} required/></label><label>{t('hostname')}<input type="text" dir="ltr" placeholder="connect.example.com" value={cloudflareHostname} onChange={e => setCloudflareHostname(e.target.value)} required/></label><label>{t('upstream')}<input dir="ltr" type="url" value={cloudflareUpstream} onChange={e => setCloudflareUpstream(e.target.value)} required/></label><button className="primary-button" disabled={cloudflareBusy || !cloudflareToken.trim()}>{cloudflareBusy ? <RefreshCw className="spin" size={15}/> : <Search size={15}/>} {t('inspectPlan')}</button></form>{cloudflareStatus.plan && <div className="cloudflare-plan"><h3>{t('planReview')}</h3><dl><div><dt>{t('hostname')}</dt><dd dir="ltr">{cloudflareStatus.plan.hostname}</dd></div><div><dt>{t('upstream')}</dt><dd dir="ltr">{cloudflareStatus.plan.upstream}</dd></div><div><dt>{t('tunnelName')}</dt><dd dir="ltr">{cloudflareStatus.plan.tunnelName}</dd></div>{cloudflareStatus.plan.tunnelId && <div><dt>{t('tunnelId')}</dt><dd dir="ltr">{cloudflareStatus.plan.tunnelId}</dd></div>}</dl>{cloudflareStatus.plan.connectorTokenReady && <p>{t('tokenSaved')}</p>}<p className="warning-note">{t('applyWarning')}</p><button className="primary-button" onClick={applyCloudflare} disabled={cloudflareBusy || !cloudflareToken.trim()}>{cloudflareBusy ? <RefreshCw className="spin" size={15}/> : <Check size={15}/>} {t('applyPlan')}</button></div>}<div className="connector-panel"><div className="panel-title"><div><h3>{t('connectorTitle')}</h3><p>{t('connectorHint')}</p></div><span className={`small-status ${cloudflareStatus.connector.state === 'ready' ? 'online' : ''}`}><i />{t(cloudflareStatus.connector.state === 'ready' ? 'connectorReady' : cloudflareStatus.connector.state === 'running' ? 'connectorRunning' : cloudflareStatus.connector.state === 'failed' ? 'connectorFailed' : 'connectorStopped')}</span></div><form className="connector-form" onSubmit={startCloudflared}><label>{t('cloudflaredPath')}<input dir="ltr" type="text" placeholder="/usr/local/bin/cloudflared" value={cloudflaredPath} onChange={e => setCloudflaredPath(e.target.value)} required/></label>{cloudflareStatus.connector.metricsAddress && <p>{t('connectorMetrics')}: {cloudflareStatus.connector.metricsAddress}</p>}<button className="primary-button" disabled={cloudflareBusy || !cloudflareStatus.plan?.connectorTokenReady || !cloudflaredPath.startsWith('/')}>{cloudflareBusy ? <RefreshCw className="spin" size={15}/> : <Server size={15}/>} {t('connectorStart')}</button>{cloudflareStatus.connector.state !== 'stopped' && <button type="button" className="primary-button danger-action" onClick={stopCloudflared} disabled={cloudflareBusy}><WifiOff size={15}/> {t('connectorStop')}</button>}</form></div></div>}{!isDesktopApp() && <EmptyState message={t('mobileProvisioningUnavailable')}/>}</section> : (mode === 'cloudflare' || mode === 'warp') ? (adminAuthed ? (mode === 'warp' ? <section className="admin-page warp-page"><div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line"/>{t('admin')}</div><h1>WARP</h1><p>{lang === 'fa' ? 'مدیریت خروجی WARP و مسیرهای سرور.' : 'Manage server WARP egress and destination routes.'}</p></div></div><WarpRouting request={api} lang={lang}/></section> : <CloudflareAccounts request={api} lang={lang}/>) : <section className="admin-page"><LoginPanel t={t} busy={loginBusy} error={loginError} password={adminPassword} setPassword={setAdminPassword} totpCode={totpCode} setTotpCode={setTotpCode} remember={rememberAdminPassword} storageAvailable={credentialStorageAvailable} setRemember={value => { if (!value && savedAdminPassword) void forgetAdminPassword(); else setRememberAdminPassword(value); }} onSubmit={() => void signInAdmin()}/></section>) : <section className="admin-page">{!adminAuthed ? <LoginPanel t={t} busy={loginBusy} error={loginError} password={adminPassword} setPassword={setAdminPassword} totpCode={totpCode} setTotpCode={setTotpCode} remember={rememberAdminPassword} storageAvailable={credentialStorageAvailable} setRemember={value => { if (!value && savedAdminPassword) void forgetAdminPassword(); else setRememberAdminPassword(value); }} onSubmit={() => void signInAdmin()}/> : <><div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line"/>{t('admin')}</div><h1>{title}</h1><p>{tab === 'users' ? t('usersDesc') : tab === 'devices' ? t('devicesDesc') : tab === 'overview' ? t('overviewDescription') : t('apiNote')}</p></div><div className="heading-actions"><button className="soft-button" onClick={() => setRefreshKey(value => value + 1)}><RefreshCw size={15}/>{t('refresh')}</button>{tab === 'users' && <button className="primary-button" onClick={() => setCreateUser(true)}><Plus size={16}/>{lang === 'fa' ? 'افزودن کاربر' : 'Add user'}</button>}</div></div>{tab === 'overview' ? (
loading ? <div className="panel"><div className="table-state"><RefreshCw className="spin" size={18}/>{t('loading')}</div></div> : error || !systemStats ? <EmptyState message={!apiUp ? t('offline') : t('apiError')}/> : <>
<div className="stat-grid">
<Stat icon={<Users size={18}/>} label={t('users')} value={String(systemStats.total_users)} hint={t('total')}/>
<Stat icon={<Server size={18}/>} label={t('activeDevices')} value={String(systemStats.active_devices)} hint={`${systemStats.total_devices} ${t('registeredDevices')}`}/>
<Stat icon={<Activity size={18}/>} label={t('dataUsed')} value={formatBytes(systemStats.consumed_quota_bytes)} hint={`${formatBytes(systemStats.reserved_quota_bytes)} ${t('reserved')}`}/>
</div>
<div className="panel overview-panel">
<div className="panel-title"><div><h2>{t('usage')}</h2><p>{t('currentUsage')}</p></div><span className="range-chip">{t('total')}</span></div>
<div className="overview-usage"><div><span>{t('used')}</span><strong>{formatBytes(systemStats.consumed_quota_bytes)}</strong></div><div><span>{t('reserved')}</span><strong>{formatBytes(systemStats.reserved_quota_bytes)}</strong></div></div>
</div>
<CloudflareOverview request={api} lang={lang} refreshKey={refreshKey} onManage={()=>setMode('cloudflare')}/>
<div className="panel overview-panel quick-users">
<div className="panel-title"><div><h2>{t('users')}</h2><p>{t('preview')}</p></div><button className="inline-action" onClick={() => openAdminTab('users')}>{t('viewAll')}<ArrowUpRight size={14}/></button></div>
{data.length ? <DataTable tab="users" rows={data} t={t} onAction={handleAdminAction}/> : <EmptyState message={t('noUsers')}/>}
</div></>
) : <div className="panel data-panel">
{tab==='users'&&<div className="user-usage-toolbar"><div><strong>{lang==='fa'?'مصرف ترافیک':'Traffic usage'}</strong><small>{usagePeriod==='total'?(lang==='fa'?'کل مصرف ثبت‌شده':'Lifetime accounted traffic'):(lang==='fa'?'دورهٔ تقویمی جاری · UTC · مصرف تسویه‌شده':'Current calendar period · UTC · settled traffic')}</small></div><div className="usage-periods" role="group" aria-label={lang==='fa'?'بازهٔ مصرف':'Usage period'}>{(['day','month','total'] as UsagePeriod[]).map(period=><button type="button" key={period} aria-pressed={usagePeriod===period} className={usagePeriod===period?'selected':''} onClick={()=>setUsagePeriod(period)}>{lang==='fa'?({day:'روز',month:'ماه',total:'کل'}[period]):({day:'Day',month:'Month',total:'Total'}[period])}</button>)}</div></div>}
{tab==='users'&&usagePeriod!=='total'&&data[0]?.tracking_since&&<p className="usage-tracking-note">{lang==='fa'?'ثبت مصرف دوره‌ای از':'Period recording started'} {new Date(data[0].tracking_since*1000).toLocaleString(lang==='fa'?'fa-IR':'en-US')}. {lang==='fa'?'مصرف قدیمی فقط در کل موجود است.':'Earlier traffic is available in Total only.'}</p>}

<div className="panel-title"><div><h2>{title}</h2><p>{t('updated')}</p></div><label className="search-box"><Search size={15}/><input ref={searchInputRef} aria-label={t('searchPage')} placeholder={t('searchPage')} value={filter} onChange={e => setFilter(e.target.value)}/><kbd>{t('searchShortcut')}</kbd></label></div>
{loading ? <div className="table-state"><RefreshCw className="spin" size={18}/>{t('loading')}</div> : error ? <EmptyState message={t('apiError')} action={t('retry')} onAction={() => setRefreshKey(value => value + 1)}/> : filtered.length === 0 ? <EmptyState message={!apiUp ? t('offline') : filter ? t('noMatchPage') : tab === 'users' ? t('noUsers') : tab === 'devices' ? t('noDevices') : t('noUsage')}/> : <DataTable tab={tab} rows={filtered} t={t} usagePeriod={usagePeriod} onAction={handleAdminAction}/>}
{!loading && !error && <div className="pagination-controls"><button type="button" className="soft-button" disabled={page === 0} title={t('previousPage')} aria-label={t('previousPage')} onClick={() => setPage(value => Math.max(0, value - 1))}><ChevronLeft size={16}/></button><span>{t('pageLabel').replace('{page}', String(page + 1))}</span><button type="button" className="soft-button" disabled={!hasNextPage || page >= ADMIN_MAX_PAGE_INDEX} title={t('nextPage')} aria-label={t('nextPage')} onClick={() => setPage(value => value + 1)}><ChevronRight size={16}/></button></div>}
</div>}</>}</section>}
 </div><nav className="mobile-bottom-nav" aria-label={navigationLabel}><button className={mode === 'client' ? 'selected' : ''} aria-current={mode === 'client' ? 'page' : undefined} onClick={() => setMode('client')}><Wifi size={21}/><span>{t('clientView')}</span></button><button className={mode === 'routing' ? 'selected' : ''} aria-current={mode === 'routing' ? 'page' : undefined} onClick={() => setMode('routing')}><Globe2 size={21}/><span>{t('routingPage')}</span></button>{serverManagement && <>{isDesktopApp() && <button className={mode === 'server' ? 'selected' : ''} aria-current={mode === 'server' ? 'page' : undefined} onClick={() => setMode('server')}><Server size={21}/><span>{t('server')}</span></button>}<button className={['admin','cloudflare','warp'].includes(mode) ? 'selected' : ''} aria-current={['admin','cloudflare','warp'].includes(mode) ? 'page' : undefined} onClick={() => openAdminTab('overview')}><LayoutDashboard size={21}/><span>{lang === 'fa' ? 'مدیریت' : 'Admin'}</span></button></>}<button className={mode === 'settings' ? 'selected' : ''} aria-current={mode === 'settings' ? 'page' : undefined} onClick={() => { setControlOriginDraft(apiBaseInvalid ? rawApiBase : apiBaseOverride ? apiBase : ''); setSettingsError(''); setMode('settings'); }}><Settings size={21}/><span>{t('settings')}</span></button></nav></main>

 {nativeScanOpen && <div className="native-scan-overlay" role="dialog" aria-modal="true" aria-label={t('importCamera')}><div className="native-scan-header"><h2>{t('importCamera')}</h2><p>{t('cameraHint')}</p><button className="primary-button" onClick={() => nativeScanCancel.current?.()}><X size={16}/>{t('cancel')}</button></div><div className="native-scan-frame" aria-hidden="true"/></div>}
 {share && !profileSecret && <div className="modal-backdrop" onClick={() => setShare(null)}><div className="modal config-share-modal" role="dialog" aria-modal="true" aria-label={t('shareConfig')} onClick={event => event.stopPropagation()}><DialogFocus onDismiss={() => setShare(null)}/><div className="modal-head"><h2>{t('shareConfig')}</h2><button className="icon-button" aria-label={t('cancel')} onClick={() => setShare(null)}><X size={18}/></button></div><p>{t('shareHint')}</p>{share.qr ? <img className="config-qr" src={share.qr} alt={t('shareConfig')}/> : <p role="status">{t('qrTooLarge')}</p>}<p className="modal-note">{t('sharePrivate')}</p><button className="primary-button" onClick={() => void copyConfig(share.config)}><Copy size={15}/>{t('copyConfig')}</button></div></div>}
 {cameraOpen && <CameraImport title={t('importCamera')} hint={t('cameraHint')} failure={t('cameraFailed')} closeLabel={t('cancel')} onRead={acceptCameraConfig} onClose={() => { setCameraOpen(false); startupWasTouched.current = true; setDialog(true); }}/>}
 {macVpnSetupOpen && <div className="modal-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) setMacVpnSetupOpen(false); }}><section className="modal confirm-modal" role="dialog" aria-modal="true" aria-labelledby="mac-vpn-setup-title"><DialogFocus onDismiss={() => setMacVpnSetupOpen(false)}/><div className="modal-head"><div><div className="eyebrow"><span className="eyebrow-line"/>{t('vpnMode')}</div><h2 id="mac-vpn-setup-title">{t('macVpnSetupTitle')}</h2></div><button type="button" className="icon-button" aria-label={t('cancel')} onClick={() => setMacVpnSetupOpen(false)}><X size={18}/></button></div><p className="modal-copy">{t('macVpnSetupBody')}</p><div className="warning-note" role="status">{t('macVpnAwaiting')}</div><div className="modal-actions"><button type="button" className="soft-button" onClick={() => setMacVpnSetupOpen(false)}>{t('cancel')}</button><button type="button" className="primary-button" onClick={async () => { try { const next = await invoke<VpnStatus>('start_macos_vpn'); setVpnStatus(next); if (next.state === 'running' && next.socksReady) setMacVpnSetupOpen(false); else if (next.state !== 'awaiting_helper') setNotice(next.error || t('macVpnUnavailable')); } catch (error) { setNotice(typeof error === 'string' ? error : t('macVpnUnavailable')); } }}>{t('macVpnRetry')}</button></div></section></div>}
 {confirmAction && <div className="modal-backdrop" onMouseDown={event => { if (event.target === event.currentTarget && !confirmBusy) setConfirmAction(null); }}><section className="modal confirm-modal" role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-description"><DialogFocus onDismiss={() => !confirmBusy && setConfirmAction(null)}/><div className="modal-head"><div><div className="eyebrow"><span className="eyebrow-line"/>{t('confirmTitle')}</div><h2 id="confirm-title">{confirmAction.kind === 'revoke' ? t('confirmRevoke') : t('selectionConfirmTitle')}</h2></div><button type="button" className="icon-button" aria-label={t('cancel')} onClick={() => setConfirmAction(null)} disabled={confirmBusy}><X size={18}/></button></div><p id="confirm-description" className="modal-copy">{confirmAction.kind === 'revoke' ? t('confirmRevokeDescription') : t('selectionConfirmDescription')}</p><div className="modal-actions"><button type="button" className="soft-button" onClick={() => setConfirmAction(null)} disabled={confirmBusy}>{t('cancel')}</button><button type="button" className="primary-button danger-action" onClick={confirmPendingAction} disabled={confirmBusy}>{confirmBusy ? <RefreshCw className="spin" size={15}/> : null}{confirmAction.kind === 'revoke' ? t('revoke') : t('selectionStopApply')}</button></div></section></div>}
 {notice && <div className={`toast ${noticeIsError ? 'toast-error' : ''}`} role={noticeIsError ? 'alert' : 'status'}>{noticeIsError ? <CircleHelp size={16}/> : <Check size={16}/>}<span className="toast-message">{notice}</span><button type="button" aria-label={t('dismissNotification')} onClick={() => setNotice('')}><X size={16}/></button></div>}
 {enrollmentToken && <div className="modal-backdrop" onClick={() => setEnrollmentToken('')}><div className="modal" role="dialog" aria-modal="true" aria-label={t('enrollmentTitle')} onClick={e => e.stopPropagation()}><DialogFocus onDismiss={() => setEnrollmentToken('')}/><div className="modal-head"><div><div className="eyebrow"><span className="eyebrow-line"/>{t('admin')}</div><h2>{t('enrollmentTitle')}</h2></div><button className="icon-button" aria-label={t('cancel')} onClick={() => setEnrollmentToken('')}><X size={18}/></button></div><p className="modal-copy">{t('enrollmentExpires')}</p><textarea dir="ltr" readOnly value={enrollmentToken} rows={4}/><div className="modal-actions"><button className="primary-button" onClick={async () => { if (isTauri()) await writeText(enrollmentToken); else await navigator.clipboard.writeText(enrollmentToken); setNotice(t('copySuccess')); setEnrollmentToken(''); }}><Copy size={15}/>{t('copyToken')}</button></div></div></div>}
 {(createUser || editingUser) && <UserEditor user={editingUser} lang={lang} onClose={() => { setCreateUser(false); setEditingUser(null); }} onSave={async body => {
    await api(editingUser ? `/users/${encodeURIComponent(editingUser.id)}` : '/users', { method: editingUser ? 'PUT' : 'POST', body: JSON.stringify(body) });
    setPage(0); setRefreshKey(value => value + 1);
 }}/>}
 {deletingUser && <div className="modal-backdrop"><section className="modal confirm-modal" role="alertdialog" aria-modal="true" aria-labelledby="delete-user-title"><DialogFocus onDismiss={() => !deleteBusy && setDeletingUser(null)}/><div className="modal-head"><h2 id="delete-user-title">{lang === 'fa' ? 'حذف کاربر' : 'Delete user'}</h2><button className="icon-button" disabled={deleteBusy} aria-label={t('cancel')} onClick={() => setDeletingUser(null)}><X size={18}/></button></div><p>{lang === 'fa' ? 'کاربر و تمام دستگاه‌های او حذف می‌شوند:' : 'Delete this user and all their devices? Their profiles will stop working.'} <strong>{deletingUser.name}</strong></p><div className="modal-actions"><button className="soft-button" disabled={deleteBusy} onClick={() => setDeletingUser(null)}>{t('cancel')}</button><button className="primary-button danger-action" disabled={deleteBusy} onClick={async () => { setDeleteBusy(true); try { await api(`/users/${encodeURIComponent(deletingUser.id)}`, {method:'DELETE'}); if (isTauri()) await invoke('forget_transfer_profile', {controlBase:apiOrigin,userId:deletingUser.id}).catch(() => {}); setDeletingUser(null); setPage(0); setRefreshKey(v => v + 1); } catch { setNotice(t('apiError')); setNoticeIsError(true); } finally { setDeleteBusy(false); } }}><Trash2 size={16}/>{lang === 'fa' ? 'حذف کاربر' : 'Delete user'}</button></div></section></div>}
 {profileUser && <div className="modal-backdrop"><section className="modal config-share-modal" role="dialog" aria-modal="true" aria-labelledby="admin-profile-title"><DialogFocus onDismiss={() => { if (!profileGenerating) { setProfileUser(null); setAdminProfile(null); } }}/><div className="modal-head"><h2 id="admin-profile-title">{t('profile')} · {profileUser.name}</h2><button className="icon-button" aria-label={t('cancel')} disabled={profileGenerating} onClick={() => { setProfileUser(null); setAdminProfile(null); }}><X size={18}/></button></div>{adminProfile ? <>{adminProfile.qr ? <img className="config-qr" src={adminProfile.qr} alt={t('shareConfig')}/> : <p>{t('qrTooLarge')}</p>}<p className="modal-note">{t('sharePrivate')}</p><button className="primary-button" onClick={async () => { try { if (isTauri()) await writeText(adminProfile.config); else await navigator.clipboard.writeText(adminProfile.config); setNotice(t('configCopied')); } catch { setNotice(t('clipboardFailed')); setNoticeIsError(true); } }}><Copy size={16}/>{t('copyConfig')}</button></> : <><p className="modal-copy">{lang === 'fa' ? 'یک پروفایل جدید برای این کاربر بسازید و با QR یا کپی منتقل کنید. این کار یک جایگاه دستگاه مصرف می‌کند.' : 'Create a profile for this user, then scan its QR code or copy it into another Rays app. This registers one device and uses a device slot.'}</p><button className="primary-button" disabled={profileGenerating || !isTauri()} onClick={async () => { setProfileGenerating(true); setAdminProfileError(''); try {
    const info = await api<{server_public_key:string; policy_public_key?:string}>('/server-info');
    const enrollment = await api<{token:string}>(`/users/${encodeURIComponent(profileUser.id)}/enrollment`, {method:'POST',body:JSON.stringify({ttl_seconds:600})});
    const result = await invoke<{config:string;saved:boolean}>('create_transfer_profile', {controlBase:apiOrigin,userId:profileUser.id,oneTimeToken:enrollment.token,serverPublicKey:info.server_public_key,policyPublicKey:info.policy_public_key || null,name:profileUser.name});
    const config = result.config;
    if (!result.saved) setAdminProfileError(lang === 'fa' ? 'پروفایل روی این دستگاه ذخیره نشد. پیش از بستن آن را کپی کنید.' : 'This profile could not be saved on this admin device. Copy it before closing.');
    let qr: string | null = null; try { qr = await QRCode.toDataURL(encodeConfig(config), {width:360,margin:2,errorCorrectionLevel:'M'}); } catch {}
    setAdminProfile({config,qr}); setRefreshKey(v => v + 1);
 } catch (error) { setAdminProfileError(lang === 'fa' ? 'ساخت پروفایل ناموفق بود. اتصال، اعتبار و ظرفیت دستگاه‌ها را بررسی کنید.' : 'Could not create a profile. Check connectivity, user validity, and available device slots.'); } finally { setProfileGenerating(false); } }}>
 {profileGenerating ? <RefreshCw className="spin" size={16}/> : <QrCode size={16}/>} {lang === 'fa' ? 'ساخت پروفایل' : 'Create profile'}</button></>}{adminProfileError && <p className="server-error" role="alert">{adminProfileError}</p>}</section></div>}
 {dialog && <div className="modal-backdrop" onClick={() => { if (!busy && !scanBusy && !enrollBusy) setDialog(false); }}><div className="modal profile-import" role="dialog" aria-modal="true" aria-labelledby="profile-import-title" onClick={e => e.stopPropagation()}>
    <DialogFocus onDismiss={() => { if (!busy && !scanBusy && !enrollBusy) setDialog(false); }}/>
    <div className="modal-head"><h2 id="profile-import-title">{t('import')}</h2><button className="icon-button" disabled={busy || scanBusy || enrollBusy} aria-label={rtl ? 'بستن' : 'Close'} onClick={() => setDialog(false)}><X size={18}/></button></div><p className="modal-copy">{t('connectHint')}</p><details className="enroll-details"><summary>{t('enrollDevice')}</summary><form className="enroll-form" onSubmit={enrollDevice}><label>{t('controlOrigin')}<input dir="ltr" type="url" placeholder="https://connect.example.com" value={enrollControlBase} onChange={event => setEnrollControlBase(event.target.value)} required/></label><label>{t('oneTimeToken')}<input dir="ltr" type="password" autoComplete="off" value={enrollToken} onChange={event => setEnrollToken(event.target.value)} required/></label><label>{t('publicKey')}<input dir="ltr" value={enrollServerKey} onChange={event => setEnrollServerKey(event.target.value)} required/></label><label>{t('policyPin')}<input dir="ltr" value={enrollPolicyKey} onChange={event => setEnrollPolicyKey(event.target.value)}/></label><label>{t('deviceName')}<input maxLength={128} value={enrollName} onChange={event => setEnrollName(event.target.value)} required/></label><button className="primary-button" disabled={enrollBusy || busy || !canChangeProxySettings(status.state) || nativeVpnActive || Boolean(vpnStatus.cleanupPending) || !enrollToken.trim() || !enrollServerKey.trim() || !enrollName.trim()}>{enrollBusy ? <RefreshCw className="spin" size={15}/> : <Plus size={15}/>} {t('enrollAction')}</button><small>{t('enrollStorage')}</small></form></details><div className="config-import-actions"><button type="button" className="soft-button" disabled={busy || scanBusy} onClick={() => void importClipboard()}><Copy size={15}/>{t('importClipboard')}</button><button type="button" className="soft-button" disabled={busy || scanBusy} onClick={() => void importCamera()}><Camera size={15}/>{t('importCamera')}</button></div><label className="secret-import-option"><input type="checkbox" checked={importSecret} onChange={event => setImportSecret(event.target.checked)}/><span>{lang === 'fa' ? 'وارد کردن به‌عنوان پروفایل محرمانه' : 'Import as a secret profile'}<small>{lang === 'fa' ? 'اشتراک‌گذاری و کپی این پروفایل غیرفعال خواهد بود.' : 'Sharing and copying will be disabled for this profile.'}</small></span></label><textarea dir="ltr" aria-label={t('profile')} onFocus={event => event.currentTarget.scrollIntoView({ block: 'nearest' })} maxLength={1024 * 1024} value={profile} onChange={e => { setProfileFile(null); setProfile(e.target.value); }} placeholder={profileFile?.name ?? t('drop')} rows={4}/><label className="file-picker"><ArrowDownToLine size={16}/>{profileFile ? <bdi>{profileFile.name}</bdi> : t('choose')}<input type="file" accept=".json,.rays,application/json" disabled={busy} onChange={e => { handleFile(e.target.files?.[0]); e.target.value = ''; }}/></label><div className="modal-actions"><button className="soft-button" disabled={busy || scanBusy || enrollBusy} onClick={() => setDialog(false)}>{t('cancel')}</button><button className="primary-button" disabled={(!profileFile && !profile.trim()) || busy} onClick={() => void importProfile()}>{busy ? <RefreshCw className="spin" size={15}/> : <Plus size={15}/>} {t('import')}</button></div><small className="modal-note"><LockKeyhole size={13}/>{t('profileHelp')}</small></div></div>}
 </div>;
}
function Stat({ icon, label, value, hint }: {
    icon: React.ReactNode;
    label: string;
    value: string;
    hint: string;
}) { return <div className="stat-card"><div className="stat-top"><span className="stat-icon">{icon}</span><span className="stat-menu"><MoreHorizontal size={17}/></span></div><div className="stat-label">{label}</div><div className="stat-value">{value}</div><div className="stat-foot"><span className="stat-dot"/>{hint}</div></div>; }
function LoginPanel({ t, busy, error, password, setPassword, totpCode, setTotpCode, remember, storageAvailable, setRemember, onSubmit }: {
    t: (key: keyof typeof copy.en) => string;
    busy: boolean;
    error: boolean;
    password: string;
    setPassword: (s: string) => void;
    totpCode: string;
    setTotpCode: (s: string) => void;
    remember: boolean;
    storageAvailable: boolean;
    setRemember: (value: boolean) => void;
    onSubmit: () => void;
}) { return <form className="login-panel" onSubmit={e => { e.preventDefault(); onSubmit(); }}><div className="card-icon cyan"><LockKeyhole size={18}/></div><div className="eyebrow"><span className="eyebrow-line"/>{t('admin')}</div><h1>{t('signIn')}</h1><p>{t('signInHint')}</p><label>{t('password')}<input type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} required minLength={12}/></label><label>{t('totp')}<input inputMode="numeric" autoComplete="one-time-code" value={totpCode} onChange={e => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))} pattern="[0-9]{6}" maxLength={6}/></label>{storageAvailable && <label className="settings-toggle"><span>{t('savePassword')}</span><input type="checkbox" checked={remember} disabled={busy} onChange={e => setRemember(e.target.checked)}/></label>}{error && <span className="login-error">{t('signInError')}</span>}<button className="primary-button" type="submit" disabled={busy || !password}>{busy ? <RefreshCw className="spin" size={15}/> : <LockKeyhole size={15}/>} {t('signIn')}</button></form>; }
function EmptyState({ message, action, onAction }: {
    message: string;
    action?: string;
    onAction?: () => void;
}) { return <div className="empty-state"><div className="empty-icon"><Activity size={19}/></div><strong>{message}</strong>{action && <button className="inline-action" onClick={onAction} disabled={!onAction}>{action} <ArrowUpRight size={13}/></button>}</div>; }
function DataTable({ tab, rows, t, onAction, usagePeriod='total' }: {
    tab: Tab;
    usagePeriod?: UsagePeriod;
    rows: any[];
    t: (key: keyof typeof copy.en) => string;
    onAction?: (row: any, tab: Tab, action?: string) => void;
}) { const cols = tab === 'users' ? [['name', t('name')], ['quota_bytes', t('quota')], ['selected_usage', `${t('used')} · ${usagePeriod === 'total' ? t('total') : usagePeriod === 'day' ? 'Day' : 'Month'}`], ['duration_seconds', t('duration')], ['expires_at', t('expires')], ['max_devices', t('maxDevices')]] : tab === 'devices' ? [['user_name', t('user')], ['user_id', t('userId')], ['public_key', t('publicKey')], ['created_at', t('joined')], ['revoked', t('status')]] : [['name', t('user')], ['quota_bytes', t('quota')], ['used_bytes', t('used')]]; return <div className="table-wrap"><table><thead><tr>{cols.map(([k, v]) => <th key={k}>{v}</th>)}<th /></tr></thead><tbody>{rows.map((r, i) => <tr key={r.id || i}>{cols.map(([k]) => <td key={k}>{k === 'selected_usage' ? selectedUsage(r,usagePeriod) === null ? '—' : formatBytes(selectedUsage(r,usagePeriod)!) : k === 'quota_bytes' && r.quota_unlimited ? t('unlimited') : ['quota_bytes', 'used_bytes'].includes(k) ? formatBytes(Number(r[k])) : k === 'duration_seconds' ? r[k] ? `${Math.ceil(Number(r[k]) / 86400)} days` : r.expires_at ? '—' : t('unlimited') : k === 'expires_at' || k === 'created_at' ? r[k] ? new Date(Number(r[k]) * (Number(r[k]) < 1e12 ? 1000 : 1)).toLocaleDateString() : '—' : k === 'public_key' ? `${String(r[k] || '').slice(0, 14)}…` : k === 'revoked' ? <span className={`table-status ${r[k] ? '' : 'active'}`}><i />{r[k] ? t('revoked') : t('active')}</span> : r[k] ?? '—'}</td>)}<td><div className="table-actions">{tab === 'users' ? <><button className="icon-button" title={t('shareConfig')} aria-label={t('shareConfig')} onClick={() => onAction?.(r, 'users', 'profile')}><QrCode size={16}/></button><button className="icon-button" title={t('issueEnrollment')} aria-label={t('issueEnrollment')} onClick={() => onAction?.(r, 'users')}><KeyRound size={16}/></button><button className="icon-button" title={t('editUser')} aria-label={t('editUser')} onClick={() => onAction?.(r, 'users', 'edit')}><Pencil size={16}/></button><button className="icon-button danger-action" title={t('deleteUser')} aria-label={t('deleteUser')} onClick={() => onAction?.(r, 'users', 'delete')}><Trash2 size={16}/></button></> : tab === 'devices' && !r.revoked ? <button className="icon-button danger-action" title={t('revoke')} aria-label={t('revoke')} onClick={() => onAction?.(r, 'devices')}><Trash2 size={16}/></button> : null}</div></td></tr>)}</tbody></table></div>; }
export default App;
