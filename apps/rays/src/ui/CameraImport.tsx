import { useEffect, useRef, useState } from 'react';
import jsQR from 'jsqr';
import { X } from 'lucide-react';

export default function CameraImport({ onRead, onClose, title, hint, failure, closeLabel }: {
    onRead: (text: string) => void; onClose: () => void;
    title: string; hint: string; failure: string; closeLabel: string;
}) {
    const video = useRef<HTMLVideoElement>(null);
    const [error, setError] = useState(false);
    const callback = useRef(onRead);
    callback.current = onRead;
    useEffect(() => {
        let active = true;
        let stream: MediaStream | undefined;
        let timer: number | undefined;
        const start = async () => {
            try {
                const media = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 } }, audio: false });
                if (!active) { media.getTracks().forEach(track => track.stop()); return; }
                stream = media;
                if (!video.current) return;
                video.current.srcObject = media;
                await video.current.play();
                if (!active) return;
                const canvas = document.createElement('canvas');
                const context = canvas.getContext('2d', { willReadFrequently: true });
                timer = window.setInterval(() => {
                    const frame = video.current;
                    if (!active || !frame || frame.readyState < 2 || !context || !frame.videoWidth) return;
                    const scale = Math.min(1, 1280 / frame.videoWidth);
                    canvas.width = Math.round(frame.videoWidth * scale);
                    canvas.height = Math.round(frame.videoHeight * scale);
                    context.drawImage(frame, 0, 0, canvas.width, canvas.height);
                    const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
                    const code = jsQR(pixels.data, pixels.width, pixels.height);
                    if (code) {
                        active = false;
                        window.clearInterval(timer);
                        media.getTracks().forEach(track => track.stop());
                        callback.current(code.data);
                    }
                }, 200);
            } catch { stream?.getTracks().forEach(track => track.stop()); if (active) setError(true); }
        };
        void start();
        return () => { active = false; window.clearInterval(timer); stream?.getTracks().forEach(track => track.stop()); };
    }, []);
    useEffect(() => {
        const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
        window.addEventListener('keydown', escape);
        return () => window.removeEventListener('keydown', escape);
    }, [onClose]);
    return <div className="modal-backdrop" onClick={onClose}><div className="modal" role="dialog" aria-modal="true" aria-label={title} onClick={event => event.stopPropagation()}>
        <div className="modal-head"><h2>{title}</h2><button className="icon-button" aria-label={closeLabel} onClick={onClose}><X size={18}/></button></div>
        <p>{error ? failure : hint}</p>{!error && <video className="qr-camera" ref={video} muted playsInline autoPlay/>}
    </div></div>;
}
