import {useState} from 'react';
import type {ReactNode} from 'react';
import {label} from './api';
import {Icon} from './icons';
import type {IconName} from './icons';

export function Badge({value}: {value: string}) {
  const tone = ['ALLOW','active','SUCCEEDED','succeeded','ready','resolved','observed','verified','consistent','checkpoint_consistent','reviewed','activated','supported','controlled_in_scope','current','permitted','approved'].includes(value) ? 'good'
    : ['DENY','frozen','FAILED','failed','disabled','revoked','invalid','rejected','withheld','blocked','BLOCKED','critical','retired'].includes(value) ? 'bad'
    : ['REQUIRE_APPROVAL','pending','UNKNOWN','unknown','open','claimed','REVIEW_REQUIRED','needs_attention','attention','partial','needs_reauthorization','stale','expired','POLICY_CONTAINMENT_RECORDED','high','medium','suspended'].includes(value) ? 'warn' : 'muted';
  return <span className={`badge ${tone}`}><span className="badge-dot" aria-hidden="true"/>{label(value)}</span>;
}

export function Empty({children, icon = 'inbox'}: {children: ReactNode; icon?: IconName}) {
  return <div className="empty"><span className="empty-icon"><Icon name={icon} size={22}/></span><div>{children}</div></div>;
}

export function Panel({title, subtitle, action, children, icon, className = ''}: {
  title: string; subtitle?: string; action?: ReactNode; children: ReactNode; icon?: IconName; className?: string;
}) {
  return <section className={`panel ${className}`}>
    <div className="panel-head"><div className="panel-title">{icon && <span className="panel-icon"><Icon name={icon}/></span>}<div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div></div>{action && <div className="panel-action">{action}</div>}</div>
    {children}
  </section>;
}

export function Metric({label: caption, value, sub, tone = 'neutral', icon, onClick}: {
  label: string; value: number | string; sub: string; tone?: string; icon?: IconName; onClick?: () => void;
}) {
  const content = <><div className="metric-top"><span className="metric-label">{caption}</span>{icon && <span className="metric-icon"><Icon name={icon} size={20}/></span>}</div>
    <strong className="metric-value">{typeof value === 'number' ? value.toLocaleString('en-US') : value}</strong><div className="metric-bottom"><span className="metric-sub">{sub}</span>{onClick && <Icon name="arrow" size={15}/>}</div></>;
  return onClick ? <button type="button" className={`metric metric-action ${tone}`} onClick={onClick}>{content}</button> : <div className={`metric ${tone}`}>{content}</div>;
}

export function SearchField({value, onChange, placeholder, name}: {value: string; onChange: (value: string) => void; placeholder: string; name: string}) {
  return <div className="search-field"><Icon name="search" size={17}/><input className="search" aria-label={name} placeholder={placeholder} value={value} onChange={e => onChange(e.target.value)}/>
    {value && <button type="button" className="icon-button clear-search" title="Clear search" aria-label={`Clear ${name.toLowerCase()}`} onClick={() => onChange('')}><Icon name="close" size={15}/></button>}</div>;
}

export function Pager({count, page, pageSize, onPage}: {count: number; page: number; pageSize: number; onPage: (page: number) => void}) {
  const pages = Math.max(1, Math.ceil(count / pageSize));
  const safe = Math.min(page, pages - 1);
  return <div className="table-footer"><span>{count ? <>{(safe * pageSize + 1).toLocaleString()}–{Math.min((safe + 1) * pageSize, count).toLocaleString()} of {count.toLocaleString()} records</> : '0 records'}</span>
    <div className="pagination"><button type="button" className="icon-button" aria-label="Previous page" disabled={safe === 0} onClick={() => onPage(safe - 1)}><Icon name="left" size={16}/></button><span>Page {safe + 1} / {pages}</span><button type="button" className="icon-button" aria-label="Next page" disabled={safe + 1 >= pages} onClick={() => onPage(safe + 1)}><Icon name="chevron" size={16}/></button></div></div>;
}

export function usePage<T>(items: readonly T[], size = 20) {
  const [page, setPage] = useState(0);
  const safePage = Math.min(page, Math.max(0, Math.ceil(items.length / size) - 1));
  return {page: safePage, setPage, rows: items.slice(safePage * size, (safePage + 1) * size), resetPage: () => setPage(0)};
}

export function KeyValue({name, children}: {name: string; children: ReactNode}) {
  return <div className="kv-item"><dt>{name}</dt><dd>{children}</dd></div>;
}

export function Callout({children, tone = 'info'}: {children: ReactNode; tone?: 'info' | 'warning' | 'danger'}) {
  return <div className={`callout ${tone}`}><Icon name={tone === 'info' ? 'info' : 'incident'} size={18}/><div>{children}</div></div>;
}
