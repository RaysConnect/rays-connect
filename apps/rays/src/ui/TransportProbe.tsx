import { useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { Activity, Check, LoaderCircle } from 'lucide-react';
import './transport-probe.css';

type Endpoint = { id: string; transport: string; label?: string };
type Survey = {
    profile: { endpoints: Endpoint[]; manualEndpoint: string | null };
    report: {
        selected: string | null;
        measurements: {
            id: string;
            cold_ms: number | null;
            median_ms: number | null;
            p95_ms: number | null;
            download_mbps: number | null;
            successful: number;
            samples: number;
            failure: string | null;
        }[];
    };
};

const copy = {
    en: {
        test: 'Test all transports', testing: 'Testing transports…', stop: 'Disconnect to run a test.',
        speed: 'Include download speeds', cancel: 'Cancel',
        speedInfo: 'Downloads 1 MiB per reachable transport from speed.cloudflare.com. The site sees the exit IP.',
        speedHint: 'Mbps includes HTTPS setup and transfer. Median shows server latency in ms.',
        downloadFailed: 'Download failed',
        about: 'Tests every transport in this profile, including alternatives to a manual choice.',
        hint: 'Times to the server in ms. Automatic selection keeps working alternatives available.',
        cold: 'Setup', median: 'Median', samples: 'Replies', name: 'Transport', tail: '95th percentile',
        failed: 'Unavailable', timeout: 'Timed out', unstable: 'Unstable', pinned: 'Selected',
        error: 'Couldn’t complete the test. Check the profile and try again.',
        none: 'No transport passed. Your selection is unchanged.', pick: 'Use recommended',
        auto: 'Use automatic', best: 'Recommended',
    },
    fa: {
        test: 'آزمایش همهٔ پروتکل‌ها', testing: 'در حال آزمایش…', stop: 'برای آزمایش، اتصال را قطع کنید.',
        speed: 'سنجش سرعت دانلود', cancel: 'لغو',
        speedInfo: 'برای هر پروتکل در دسترس، یک مِبی‌بایت از speed.cloudflare.com دانلود می‌شود. این سایت نشانی IP خروجی را می‌بیند.',
        speedHint: 'سرعت شامل زمان برقراری اتصال HTTPS و دانلود است. میانه، تأخیر تا سرور را به میلی‌ثانیه نشان می‌دهد.',
        downloadFailed: 'دانلود ناموفق',
        about: 'همهٔ پروتکل‌های این پروفایل، حتی در حالت انتخاب دستی، آزمایش می‌شوند.',
        hint: 'زمان‌ها تا سرور و به میلی‌ثانیه هستند. در حالت خودکار گزینه‌های جایگزین هم در دسترس می‌مانند.',
        cold: 'اتصال', median: 'میانه', samples: 'پاسخ', name: 'پروتکل', tail: 'صدک ۹۵',
        failed: 'در دسترس نیست', timeout: 'پایان مهلت', unstable: 'ناپایدار', pinned: 'انتخاب شده',
        error: 'آزمایش کامل نشد. پروفایل را بررسی و دوباره تلاش کنید.',
        none: 'هیچ پروتکلی پاسخ مناسب نداد. انتخاب شما تغییر نکرد.', pick: 'انتخاب پیشنهادی',
        auto: 'انتخاب خودکار', best: 'پیشنهادی',
    },
};

export default function TransportProbe({ lang, busy, connected, endpoints, manual, setBusy, onProfile, choose }: {
    lang: keyof typeof copy;
    busy: boolean;
    connected: boolean;
    endpoints: Endpoint[];
    manual: string | null;
    setBusy: (busy: boolean) => void;
    onProfile: (profile: Survey['profile']) => void;
    choose: (id: string) => Promise<void>;
}) {
    const t = copy[lang];
    const [running, setRunning] = useState(false);
    const [speed, setSpeed] = useState(false);
    const cancelled = useRef(false);
    const [failed, setFailed] = useState<Endpoint[] | null>(null);
    const [survey, setSurvey] = useState<Survey | null>(null);
    // Compare the actual list supplied by the backend. A different profile
    // can reuse all the endpoint IDs from a previous test.
    const report = survey?.profile.endpoints === endpoints ? survey.report : null;
    const speedReport = report?.measurements.some(row => row.download_mbps != null || row.failure === 'download_failed');
    const cancel = async () => {
        cancelled.current = true;
        try { await invoke('cancel_transport_probe'); }
        catch { cancelled.current = false; setFailed(endpoints); }
    };
    const run = async () => {
        if (busy || running || connected) return;
        cancelled.current = false;
        setRunning(true);
        setBusy(true);
        setFailed(null);
        setSurvey(null);
        try {
            const result = await invoke<Survey>('probe_profile_transports', { speedTest: speed });
            if (cancelled.current) return;
            onProfile(result.profile);
            setSurvey(result);
        } catch {
            if (!cancelled.current) setFailed(endpoints);
        } finally {
            setBusy(false);
            setRunning(false);
        }
    };
    return <div className="transport-test" aria-busy={running}>
        <button type="button" className="test-trigger" onClick={run} disabled={busy || connected || running}>
            {running ? <LoaderCircle size={15} aria-hidden/> : <Activity size={15} aria-hidden/>}
            {running ? t.testing : t.test}
        </button>
        {running && <button className="test-cancel" type="button" onClick={cancel}>{t.cancel}</button>}
        <label className="test-speed">
            <input type="checkbox" checked={speed} disabled={busy || connected || running}
                onChange={event => { setSpeed(event.target.checked); setSurvey(null); }}/>
            {t.speed}
        </label>
        {speed && !report && <p>{t.speedInfo}</p>}
        <p aria-live="polite">{failed === endpoints ? t.error : connected ? t.stop : report ? (speedReport ? t.speedHint : t.hint) : t.about}</p>
        {report && <>
            <table aria-label={t.test}>
                <thead><tr><th>{t.name}</th><th>{speedReport ? 'Mbps' : t.cold}</th><th>{t.median}</th><th>{t.samples}</th></tr></thead>
                <tbody>{report.measurements.map(row => {
                    const endpoint = endpoints.find(e => e.id === row.id);
                    const repeated = endpoints.filter(e => e.transport === endpoint?.transport).length > 1;
                    const best = report.selected === row.id;
                    return <tr key={row.id} className={best ? 'recommended' : undefined}>
                        <th scope="row">
                            <bdi>{endpoint?.transport ?? row.id}</bdi>
                            {repeated && <bdi>{row.id}</bdi>}
                            {best && <span><Check size={11} aria-hidden/>{t.best}</span>}
                            {row.id === manual && <span>{t.pinned}</span>}
                        </th>
                        {row.failure ? <td colSpan={2}>{row.failure === 'timeout' ? t.timeout
                            : row.failure === 'unstable' ? t.unstable
                            : row.failure === 'download_failed' ? t.downloadFailed : t.failed}</td> : <>
                            <td>{speedReport ? row.download_mbps?.toFixed(1) : row.cold_ms ?? '—'}</td>
                            <td title={t.tail + ' · ' + row.p95_ms + ' ms'}>{row.median_ms ?? '—'}</td>
                        </>}
                        <td><bdi>{row.successful}/{row.samples}</bdi></td>
                    </tr>;
                })}</tbody>
            </table>
            {!report.selected && <p role="status">{t.none}</p>}
            {report.selected && <div className="test-actions">
                {report.selected !== manual &&
                    <button type="button" disabled={busy || connected} onClick={() => void choose(report.selected!)}>{t.pick}</button>}
                {manual && <button type="button" disabled={busy || connected} onClick={() => void choose('')}>{t.auto}</button>}
            </div>}
        </>}
    </div>;
}
