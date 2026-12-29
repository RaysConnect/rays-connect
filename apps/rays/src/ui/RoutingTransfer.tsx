import DialogFocus from './DialogFocus';
import { useEffect, useRef, useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { cancel as cancelScan, checkPermissions, Format, requestPermissions, scan } from '@tauri-apps/plugin-barcode-scanner';
import QRCode from 'qrcode';
import { ArrowDownToLine, Camera, FileUp, Share2, X } from 'lucide-react';
import CameraImport from './CameraImport';
import { decodeRoutingRules, encodeRoutingRules, type RoutingRules } from './routing-transfer';

type Props = {
    currentRoutingRules: RoutingRules;
    onImport: (rules: RoutingRules) => void | Promise<void>;
    disabled?: boolean;
    lang: 'en' | 'fa';
    t: (key: string) => string;
};

export default function RoutingTransfer({ currentRoutingRules, onImport, disabled = false, lang, t }: Props) {
    const [shareOpen, setShareOpen] = useState(false);
    const [importOpen, setImportOpen] = useState(false);
    const [cameraOpen, setCameraOpen] = useState(false);
    const [nativeScanOpen, setNativeScanOpen] = useState(false);
    const [qr, setQr] = useState('');
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const nativeScanCancel = useRef<(() => void) | null>(null);

    useEffect(() => {
        if (!nativeScanOpen) return;
        const escape = (event: KeyboardEvent) => {
            if (event.key === 'Escape') nativeScanCancel.current?.();
        };
        window.addEventListener('keydown', escape);
        return () => window.removeEventListener('keydown', escape);
    }, [nativeScanOpen]);

    const beginShare = async () => {
        setError('');
        setShareOpen(true);
        setQr('');
        try {
            const transfer = encodeRoutingRules(currentRoutingRules);
            setQr(await QRCode.toDataURL(transfer, { errorCorrectionLevel: 'L', margin: 4, width: 640 }));
        } catch {
            setError(t('routingQrTooLarge'));
        }
    };

    const exportFile = async () => {
        if (busy || disabled) return;
        setError('');
        setBusy(true);
        try {
            const rules = decodeRoutingRules(JSON.stringify(currentRoutingRules));
            const contents = JSON.stringify(rules, null, 2);
            if (isTauri() && /android/i.test(navigator.userAgent)) {
                await invoke<boolean>('plugin:rays-vpn|export_routing_file', { contents });
                return;
            }
            const blob = new Blob([contents], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const anchor = document.createElement('a');
            anchor.href = url;
            anchor.download = 'rays-routing-rules.json';
            anchor.click();
            window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch {
            setError(t('routingTransferFailed'));
        } finally {
            setBusy(false);
        }
    };

    const importText = async (text: string) => {
        setError('');
        setBusy(true);
        try {
            const rules = decodeRoutingRules(text);
            await onImport(rules);
            setCameraOpen(false);
            setImportOpen(false);
        } catch {
            setError(t('routingTransferFailed'));
            setCameraOpen(false);
        } finally {
            setBusy(false);
        }
    };

    const importFile = async (file?: File) => {
        if (!file) return;
        if (file.size > 128 * 1024) {
            setError(t('routingTransferFailed'));
            return;
        }
        try {
            await importText(await file.text());
        } catch {
            setError(t('routingTransferFailed'));
        }
    };

    const chooseFile = async () => {
        if (!(isTauri() && /android/i.test(navigator.userAgent))) {
            document.getElementById('routing-transfer-file')?.click();
            return;
        }
        setError(''); setBusy(true);
        try {
            const contents = await invoke<string | null>('plugin:rays-vpn|import_routing_file');
            if (contents !== null) await importText(contents);
        } catch { setError(t('routingTransferFailed')); }
        finally { setBusy(false); }
    };

    const scanQr = async () => {
        if (isTauri() && /android|iphone|ipad/i.test(navigator.userAgent)) {
            setBusy(true);
            setError('');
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
                await importText(result.content);
            } catch (cause) {
                if (!(cause instanceof Error && cause.message === 'cancelled')) setError(t('cameraFailed'));
            } finally {
                nativeScanCancel.current = null;
                if (opened) { try { await cancelScan(); } catch { /* The scanner may already have closed. */ } }
                setNativeScanOpen(false);
                setBusy(false);
            }
        } else {
            setError('');
            setCameraOpen(true);
        }
    };

    return <div className="routing-transfer" dir={lang === 'fa' ? 'rtl' : 'ltr'} lang={lang}>
        <div className="config-import-actions routing-transfer-actions">
            <button type="button" className="soft-button" disabled={disabled || busy} onClick={() => void beginShare()}><Share2 size={15}/>{t('shareRouting')}</button>
            <button type="button" className="soft-button" disabled={disabled || busy} onClick={() => void exportFile()}><ArrowDownToLine size={15}/>{t('exportRoutingFile')}</button>
            <button type="button" className="soft-button" disabled={disabled || busy} onClick={() => { setError(''); setImportOpen(true); }}><FileUp size={15}/>{t('importRouting')}</button>
        </div>
        {error && !importOpen && !shareOpen && !cameraOpen && !nativeScanOpen && <p className="transfer-error" role="alert">{error}</p>}
        {shareOpen && <div className="modal-backdrop" onClick={() => setShareOpen(false)}><div className="modal config-share-modal" role="dialog" aria-modal="true" aria-label={t('shareRouting')} onClick={event => event.stopPropagation()}>
            <DialogFocus onDismiss={() => setShareOpen(false)}/>
            <div className="modal-head"><h2>{t('shareRouting')}</h2><button type="button" className="icon-button" aria-label={t('cancel')} onClick={() => setShareOpen(false)}><X size={18}/></button></div>
            <p>{t('routingShareHint')}</p>
            {qr ? <img className="config-qr" src={qr} alt={t('shareRouting')}/> : <p role="status">{error || t('routingQrTooLarge')}</p>}
            <p className="modal-note">{t('routingSharePrivacy')}</p>
        </div></div>}
        {importOpen && <div className="modal-backdrop" onClick={() => !busy && setImportOpen(false)}><div className="modal routing-transfer-modal" role="dialog" aria-modal="true" aria-label={t('importRouting')} onClick={event => event.stopPropagation()}>
            <DialogFocus onDismiss={() => !busy && setImportOpen(false)}/>
            <div className="modal-head"><h2>{t('importRouting')}</h2><button type="button" className="icon-button" aria-label={t('cancel')} disabled={busy} onClick={() => setImportOpen(false)}><X size={18}/></button></div>
            <p className="modal-copy">{t('routingImportHint')}</p>
            <div className="config-import-actions"><button type="button" className="soft-button" disabled={busy} onClick={() => void chooseFile()}><ArrowDownToLine size={15}/>{t('chooseRoutingFile')}</button><button type="button" className="soft-button" disabled={busy} onClick={() => void scanQr()}><Camera size={15}/>{t('scanRoutingQr')}</button></div>
            <input id="routing-transfer-file" tabIndex={-1} className="routing-transfer-file-input" type="file" accept=".json,application/json,text/plain" disabled={busy} onChange={event => { void importFile(event.target.files?.[0]); event.currentTarget.value = ''; }}/>
            {error && <p className="transfer-error" role="alert">{error}</p>}
        </div></div>}
        {cameraOpen && <CameraImport title={t('scanRoutingQr')} hint={t('routingCameraHint')} failure={t('cameraFailed')} closeLabel={t('cancel')} onRead={text => void importText(text)} onClose={() => setCameraOpen(false)}/>}
        {nativeScanOpen && <div className="modal-backdrop"><div className="modal confirm-modal routing-scan-status" role="dialog" aria-modal="true" aria-label={t('scanRoutingQr')}><div className="modal-head"><h2>{t('scanRoutingQr')}</h2></div><p className="modal-copy">{t('routingCameraHint')}</p><button type="button" className="soft-button" onClick={() => nativeScanCancel.current?.()}>{t('cancel')}</button></div></div>}
    </div>;
}
