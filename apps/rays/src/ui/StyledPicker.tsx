import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown } from 'lucide-react';

export default function StyledPicker({ label, value, options, disabled, onChange }: {
    label: string; value: string; options: Array<{ value: string; label: string }>;
    disabled?: boolean; onChange: (value: string) => void;
}) {
    const [open, setOpen] = useState(false);
    const [position, setPosition] = useState<CSSProperties>({ visibility: 'hidden' });
    const id = useId();
    const root = useRef<HTMLDivElement>(null);
    const menu = useRef<HTMLDivElement>(null);
    const trigger = useRef<HTMLButtonElement>(null);
    const active = Math.max(0, options.findIndex(option => option.value === value));
    const contains = (node: Node | null) => !!node && (root.current?.contains(node) || menu.current?.contains(node));
    const close = (restoreFocus = false) => { setOpen(false); if (restoreFocus) trigger.current?.focus({ preventScroll: true }); };
    const focusOption = (index: number, focus = true) => window.requestAnimationFrame(() => {
        const option = document.getElementById(`${id}-option-${index}`);
        const panel = menu.current;
        if (!option || !panel) return;
        if (focus) option.focus({ preventScroll: true });
        if (option.offsetTop < panel.scrollTop) panel.scrollTop = option.offsetTop;
        else if (option.offsetTop + option.offsetHeight > panel.scrollTop + panel.clientHeight)
            panel.scrollTop = option.offsetTop + option.offsetHeight - panel.clientHeight;
    });
    useLayoutEffect(() => {
        if (!open) return;
        const place = () => {
            if (!trigger.current || !menu.current) return;
            const rect = trigger.current.getBoundingClientRect();
            const viewport = window.visualViewport;
            const x = viewport?.offsetLeft || 0, y = viewport?.offsetTop || 0;
            const width = viewport?.width || window.innerWidth, height = viewport?.height || window.innerHeight;
            const edge = 8, gap = 5, bottom = y + height - edge;
            if (rect.bottom < y || rect.top > y + height) { setOpen(false); return; }
            const below = Math.max(0, bottom - rect.bottom - gap);
            const above = Math.max(0, rect.top - y - edge - gap);
            const up = below < Math.min(220, menu.current.scrollHeight) && above > below;
            const maxHeight = Math.min(320, up ? above : below);
            const menuWidth = Math.min(Math.max(rect.width, 240), width - edge * 2);
            const desiredLeft = document.documentElement.dir === 'rtl' ? rect.right - menuWidth : rect.left;
            setPosition({ position: 'fixed', visibility: 'visible', width: menuWidth, maxHeight,
                left: Math.max(x + edge, Math.min(desiredLeft, x + width - edge - menuWidth)),
                top: up ? rect.top - gap - Math.min(menu.current.scrollHeight + 2, maxHeight) : rect.bottom + gap });
        };
        place(); focusOption(active, false);
        const scroll = (event: Event) => { if (!(event.target instanceof Node) || !menu.current?.contains(event.target)) place(); };
        window.addEventListener('resize', place);
        window.addEventListener('scroll', scroll, true);
        window.visualViewport?.addEventListener('resize', place);
        window.visualViewport?.addEventListener('scroll', place);
        const observer = new ResizeObserver(place);
        if (trigger.current) observer.observe(trigger.current);
        return () => {
            window.removeEventListener('resize', place); window.removeEventListener('scroll', scroll, true);
            window.visualViewport?.removeEventListener('resize', place); window.visualViewport?.removeEventListener('scroll', place);
            observer.disconnect();
        };
    }, [open, options.length]);
    useEffect(() => {
        if (!open) return;
        const outside = (event: PointerEvent) => { if (event.target instanceof Node && !contains(event.target)) close(); };
        const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') close(true); };
        document.addEventListener('pointerdown', outside, true); document.addEventListener('keydown', escape);
        return () => { document.removeEventListener('pointerdown', outside, true); document.removeEventListener('keydown', escape); };
    }, [open]);
    useEffect(() => { if (disabled) setOpen(false); }, [disabled]);
    const choose = (index: number) => { const option = options[index]; if (option) { onChange(option.value); close(true); } };
    return <div ref={root} className="styled-picker" onBlur={event => { if (!contains(event.relatedTarget)) close(); }}>
        <button ref={trigger} type="button" className="picker-trigger" aria-label={`${label}: ${options.find(option => option.value === value)?.label || options[0]?.label || ''}`} aria-haspopup="listbox" aria-controls={open ? `${id}-listbox` : undefined} aria-expanded={open} disabled={disabled} onClick={() => setOpen(value => !value)} onKeyDown={event => {
            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); setOpen(true); focusOption(active); }
        }}><span>{options.find(option => option.value === value)?.label || options[0]?.label}</span><ChevronDown size={15}/></button>
        {open && createPortal(<div ref={menu} id={`${id}-listbox`} className="picker-options" style={position} role="listbox" aria-label={label} onBlur={event => { if (!contains(event.relatedTarget)) close(); }}>{options.map((option, index) => <button type="button" role="option" aria-selected={option.value === value} className={option.value === value ? 'picker-option selected' : 'picker-option'} key={option.value || 'auto'} onClick={() => choose(index)} onKeyDown={event => {
            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); focusOption((index + (event.key === 'ArrowDown' ? 1 : options.length - 1)) % options.length); }
            if (event.key === 'Home' || event.key === 'End') { event.preventDefault(); focusOption(event.key === 'Home' ? 0 : options.length - 1); }
            if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); choose(index); }
        }} id={`${id}-option-${index}`} aria-label={option.label}><span>{option.label}</span>{option.value === value && <Check size={14}/>}</button>)}</div>, document.body)}
    </div>;
}
