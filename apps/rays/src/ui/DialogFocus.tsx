import { useLayoutEffect, useRef } from 'react';

// Place inside the dialog so nested camera and confirmation dialogs can
// temporarily take over keyboard handling and restore the previous control.
export default function DialogFocus({ onDismiss }: { onDismiss?: () => void }) {
    const anchor = useRef<HTMLSpanElement>(null);
    const dismiss = useRef(onDismiss);
    useLayoutEffect(() => { dismiss.current = onDismiss; });
    useLayoutEffect(() => {
        const dialog = anchor.current?.parentElement;
        if (!dialog) return;
        const previous = document.activeElement;
        const controls = () => Array.from(dialog.querySelectorAll<HTMLElement>(
            'button, input, select, textarea, a[href], summary, [tabindex]'
        )).filter(el => el.tabIndex >= 0 && !el.matches(':disabled') && el.getClientRects().length);
        if (!dialog.contains(previous)) controls()[0]?.focus({ preventScroll: true });
        function onKey(event: KeyboardEvent) {
            if (event.defaultPrevented || document.documentElement.dataset.nativeScan ||
                document.querySelector('.picker-options')) return;
            const dialogs = document.querySelectorAll('[aria-modal="true"]');
            if (dialogs[dialogs.length - 1] !== dialog) return;
            if (event.key === 'Escape' && dismiss.current) {
                event.preventDefault();
                dismiss.current();
            }
            if (event.key !== 'Tab') return;
            const items = controls();
            const first = items[0], last = items[items.length - 1];
            if (!items.some(el => el === document.activeElement) ||
                document.activeElement === (event.shiftKey ? first : last)) {
                event.preventDefault();
                (event.shiftKey ? last : first)?.focus();
            }
        }
        document.addEventListener('keydown', onKey);
        return () => {
            document.removeEventListener('keydown', onKey);
            if (previous instanceof HTMLElement && previous.isConnected && !dialog.contains(previous)) {
                previous.focus({ preventScroll: true });
            }
        };
    }, []);
    return <span hidden ref={anchor}/>;
}
