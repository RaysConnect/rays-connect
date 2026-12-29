import { memo } from 'react';

// Fine contour lines are static geometry. Only the two groups move when
// the connection state changes, without timers or per-frame React updates.
const contours = Array.from({ length: 19 }, (_, i) => {
    const t = i / 18;
    return (
        <path key={i} d={`M-12 ${44 + 104*t}
            C86 ${-36 + t*260} 128 ${202 - 180*t} 248 110
            S388 ${6 + 223*t} 512 ${130 - 80*t}`}
            strokeOpacity={0.14 + 0.32 * Math.abs(2*t-1)}
            vectorEffect="non-scaling-stroke" />
    );
});

export const Signal = memo(function Signal() {
    return <span className="signal" aria-hidden="true">
        <svg className="signal-lines" viewBox="0 0 500 220" preserveAspectRatio="none" fill="none" stroke="currentColor" strokeWidth="0.8">
            <g>{contours}</g>
        </svg>
        <svg className="signal-dial" viewBox="0 0 240 240" fill="none" stroke="currentColor">
            <circle cx="120" cy="120" r="115" strokeWidth="5" strokeDasharray="1 5.02" opacity=".48"/>
            <circle cx="120" cy="120" r="108" strokeOpacity=".24"/>
            <g className="signal-arc" strokeLinecap="round">
                <path d="M66 26.47 A108 108 0 0 1 174 26.47" strokeWidth="2"/>
                <circle cx="120" cy="12" r="3" stroke="none" fill="currentColor"/>
            </g>
        </svg>
    </span>;
});
