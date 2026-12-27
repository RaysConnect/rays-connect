import { useState } from 'react';
import { userSaveError } from './logic';
import { Check, Plus, RefreshCw, X } from 'lucide-react';
export type ManagedUser = { id: string; name: string; quota_bytes: number; quota_unlimited: boolean; duration_seconds: number | null; expires_at: number | null; max_devices: number };
export default function UserEditor({ user, lang, onClose, onSave }: { user: ManagedUser | null; lang: 'en' | 'fa'; onClose: () => void; onSave: (body: object) => Promise<void> }) {
    const fa = lang === 'fa';
    const text = (en: string, faText: string) => fa ? faText : en;
    const [name, setName] = useState(user?.name || '');
    const [quota, setQuota] = useState(String(user ? user.quota_bytes / 1073741824 : 100));
    const [unlimitedTraffic, setUnlimitedTraffic] = useState(user?.quota_unlimited || false);
    const [unlimitedTime, setUnlimitedTime] = useState(user ? !user.duration_seconds && !user.expires_at : false);
    const [days, setDays] = useState(String(user?.duration_seconds ? user.duration_seconds / 86400 : 30));
    const [expiry, setExpiry] = useState(user?.expires_at ? new Date(user.expires_at * 1000 - new Date(user.expires_at * 1000).getTimezoneOffset() * 60000).toISOString().slice(0, 19) : '');
    const [devices, setDevices] = useState(String(user?.max_devices || 5));
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const title = user ? text('Edit user', 'ویرایش کاربر') : text('Add user', 'افزودن کاربر');
    return <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget && !busy) onClose(); }}><form className="modal user-editor" role="dialog" aria-modal="true" aria-labelledby="user-editor-title" onSubmit={async e => {
        e.preventDefault(); setError(''); setBusy(true);
        try {
            const quotaBytes = unlimitedTraffic ? 0 : Math.round(Number(quota) * 1073741824);
            const duration = unlimitedTime ? null : user?.expires_at && !user.duration_seconds ? null : Math.round(Number(days) * 86400);
            if (!Number.isInteger(Number(devices)) || Number(devices) < 1 || Number(devices) > 100 || !Number.isSafeInteger(quotaBytes) || quotaBytes < 0 || (!unlimitedTraffic && quotaBytes === 0) || (duration !== null && (!Number.isSafeInteger(duration) || duration < 1 || duration > 315360000))) throw new Error('invalid');
            await onSave({ name: name.trim(), quota_bytes: quotaBytes, quota_unlimited: unlimitedTraffic, duration_seconds: duration, expires_at: unlimitedTime ? null : user?.expires_at && !user.duration_seconds ? Math.floor(new Date(expiry).getTime() / 1000) : user?.expires_at ?? null, max_devices: Number(devices) });
            onClose();
        } catch (error) { setError(userSaveError(error, lang)); }
        finally { setBusy(false); }
    }}><div className="modal-head"><h2 id="user-editor-title">{title}</h2><button type="button" className="icon-button" aria-label={text('Close', 'بستن')} disabled={busy} onClick={onClose}><X size={18}/></button></div>
    <fieldset disabled={busy} className="user-editor-fields">
    <label>{text('Name', 'نام')}<input autoFocus required maxLength={128} value={name} onChange={e => setName(e.target.value)}/></label>
    <div className="user-limit-card"><label className="limit-toggle"><span>{text('Unlimited traffic', 'ترافیک نامحدود')}</span><input type="checkbox" role="switch" checked={unlimitedTraffic} onChange={e => setUnlimitedTraffic(e.target.checked)}/></label>{!unlimitedTraffic && <label>{text('Traffic quota (GB)', 'سهمیه ترافیک (گیگابایت)')}<input required type="number" min="0.001" step="any" value={quota} onChange={e => setQuota(e.target.value)}/></label>}</div>
    <div className="user-limit-card"><label className="limit-toggle"><span>{text('Unlimited time', 'زمان نامحدود')}</span><input type="checkbox" role="switch" checked={unlimitedTime} onChange={e => setUnlimitedTime(e.target.checked)}/></label>{!unlimitedTime && (user?.expires_at && !user.duration_seconds ? <label>{text('Expires', 'انقضا')}<input required type="datetime-local" step="1" value={expiry} onChange={e => setExpiry(e.target.value)}/></label> : <label>{text('Valid for (days)', 'مدت اعتبار (روز)')}<input required type="number" min="0.000012" max="3650" step="any" value={days} onChange={e => setDays(e.target.value)}/></label>)}</div>
    <label>{text('Maximum devices', 'حداکثر دستگاه‌ها')}<input required type="number" min="1" max="100" step="1" value={devices} onChange={e => setDevices(e.target.value)}/></label>
    </fieldset>{error && <p className="server-error" role="alert">{error}</p>}<div className="modal-actions"><button type="button" className="soft-button" disabled={busy} onClick={onClose}>{text('Cancel', 'انصراف')}</button><button className="primary-button" disabled={busy || !name.trim()}>{busy ? <RefreshCw className="spin" size={16}/> : user ? <Check size={16}/> : <Plus size={16}/>} {user ? text('Save changes', 'ذخیره تغییرات') : title}</button></div></form></div>;
}
