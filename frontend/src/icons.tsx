import type {ReactNode} from 'react';

const glyphs = {
  overview: <><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></>,
  activity: <path d="M3 12h4l3-7 4 14 3-7h4"/>,
  events: <><path d="M4 5h16M4 12h16M4 19h16"/><path d="M8 3v4m7 3v4m-5 3v4"/></>,
  incident: <><path d="M10.3 4.7 3 18a1.9 1.9 0 0 0 1.7 2.8h14.6A1.9 1.9 0 0 0 21 18L13.7 4.7a1.9 1.9 0 0 0-3.4 0Z"/><path d="M12 9v4m0 3.5v.1"/></>,
  decisions: <><rect x="3" y="3" width="6" height="6" rx="1.5"/><rect x="15" y="15" width="6" height="6" rx="1.5"/><path d="M6 9v6a3 3 0 0 0 3 3h6m3-3V9a3 3 0 0 0-3-3h-2m2-2-2 2 2 2"/></>,
  agent: <><rect x="3" y="7" width="18" height="13" rx="3"/><path d="M12 4v3m-3-3h6M7.5 13h.1m8.8 0h.1M9 17h6M1 12v4m22-4v4"/></>,
  shield: <><path d="M12 3 3.7 6.3v5.3c0 4.4 2.9 7.8 8.3 10 5.4-2.2 8.3-5.6 8.3-10V6.3L12 3Z"/><path d="m8.4 12.4 2.4 2.4 4.8-5"/></>,
  approval: <><rect x="4" y="4" width="16" height="17" rx="2"/><path d="M8 3v3m8-3v3M8 13l2.5 2.5L16 10"/></>,
  governance: <><path d="m12 3 9 5-9 5-9-5 9-5Zm-9 9 9 5 9-5M3 16l9 5 9-5"/></>,
  identity: <><circle cx="8.2" cy="14.7" r="4.2"/><path d="m11.2 11.7 7.2-7.2 2.1 2.1-1.5 1.5 1.5 1.5-2.9 2.9-1.4-1.4-2.9 2.9"/></>,
  refresh: <path d="M20 8a8 8 0 0 0-14.7-2L3.5 9M3.5 4.5V9H8m-4 7a8 8 0 0 0 14.7 2l1.8-3m0 4.5V15H16"/>,
  chevron: <path d="m9 5 7 7-7 7"/>, left: <path d="m15 5-7 7 7 7"/>, down: <path d="m5 9 7 7 7-7"/>,
  arrow: <path d="M4 12h15m-6-6 6 6-6 6"/>, close: <path d="m6 6 12 12M18 6 6 18"/>, menu: <path d="M4 6h16M4 12h16M4 18h16"/>,
  search: <><circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.4 15.4 4.6 4.6"/></>,
  clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
  lock: <><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3m-4 5v2"/></>,
  eye: <><path d="M2 12s3.8-7 10-7 10 7 10 7-3.8 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="2.8"/></>,
  eyeOff: <path d="m3 3 18 18m-3.2-3.2A10.9 10.9 0 0 1 12 19C5.8 19 2 12 2 12a20 20 0 0 1 4.2-4.8m3.3-1.8A10 10 0 0 1 12 5c6.2 0 10 7 10 7a19 19 0 0 1-2.4 3.2"/>,
  user: <><circle cx="12" cy="8" r="3.5"/><path d="M4.5 21v-2a5 5 0 0 1 5-5h5a5 5 0 0 1 5 5v2"/></>,
  logout: <path d="M10 4H5a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h5m5-13 5 5-5 5m-6-5h11"/>,
  server: <><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.1M7 16.5h.1m4-9h6m-6 9h6"/></>,
  inbox: <path d="m4 4-2 11v4a1 1 0 0 0 1 1h18a1 1 0 0 0 1-1v-4L20 4H4ZM2 15h6l1.5 2h5l1.5-2H22"/>,
  check: <path d="m5 12 4 4L19 6"/>,
  info: <><circle cx="12" cy="12" r="9"/><path d="M12 10v6m0-9v.1"/></>,
  pause: <><rect x="7" y="4" width="3" height="16" rx="1"/><rect x="14" y="4" width="3" height="16" rx="1"/></>,
  play: <path d="m8 5 12 7-12 7V5Z"/>,
  chart: <path d="M4 3v17h17M8 15V9m5 6V5m5 10v-3"/>,
  scope: <><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3"/></>,
  terminal: <><rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/></>,
  link: <path d="m10 13 4-4m-6 6-2 2a4 4 0 0 0 5.7 0l3-3m1.3-5 2-2a4 4 0 0 0-5.7-5.7l-3 3"/>,
  copy: <><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></>,
  download: <path d="M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4"/>,
  spark: <path d="m12 2 2.1 6.9L21 11l-6.9 2.1L12 20l-2.1-6.9L3 11l6.9-2.1L12 2Zm7 16 .8 2.2L22 21l-2.2.8L19 24l-.8-2.2L16 21l2.2-.8L19 18Z"/>,
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof glyphs;
export function Icon({name, size = 18, className = ''}: {name: IconName; size?: number; className?: string}) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={className}>{glyphs[name]}</svg>;
}

export function Brand({large = false}: {large?: boolean}) {
  return <div className={`brand ${large ? 'brand-large' : ''}`}>
    <div className="brand-mark" aria-hidden="true"><svg viewBox="0 0 40 40" fill="none"><path d="M20 5 33 12v10c0 6-5 10-13 14C12 32 7 28 7 22V12L20 5Z" stroke="currentColor" strokeWidth="2"/><path d="m13 24 6-12h3l6 12h-4l-1-3h-6l-1 3h-3Z" fill="currentColor"/><path d="M17.9 18h4.3L20 13.8 17.9 18Z" fill="#102b32"/><path d="M20 27v3" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round"/></svg></div>
    <div className="brand-text"><strong>Agent Runtime<span>.</span></strong><small>SECURITY OPERATIONS</small></div>
  </div>;
}
