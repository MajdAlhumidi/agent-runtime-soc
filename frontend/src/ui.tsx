import type {ReactNode} from 'react';
import {label} from './api';

export function Badge({value}:{value:string}) {
  const tone = ['ALLOW','active','SUCCEEDED','succeeded','ready','resolved','observed','verified','consistent','checkpoint_consistent','reviewed','activated','supported','controlled_in_scope','current','permitted'].includes(value) ? 'good'
    : ['DENY','frozen','FAILED','failed','disabled','revoked','invalid','rejected','withheld','blocked'].includes(value) ? 'bad'
    : ['REQUIRE_APPROVAL','pending','UNKNOWN','unknown','open','claimed','REVIEW_REQUIRED','needs_attention','attention','partial','needs_reauthorization','stale','expired','POLICY_CONTAINMENT_RECORDED'].includes(value) ? 'warn' : 'muted';
  return <span className={`badge ${tone}`}>{label(value)}</span>;
}
export function Empty({children}:{children:ReactNode}) { return <div className="empty">{children}</div>; }
export function Panel({title,subtitle,action,children}:{title:string;subtitle?:string;action?:ReactNode;children:ReactNode}) {
  return <section className="panel"><div className="panel-head"><div><h2>{title}</h2>{subtitle&&<p>{subtitle}</p>}</div>{action}</div>{children}</section>;
}
export function Metric({label:caption,value,sub,tone}:{label:string;value:number|string;sub:string;tone?:string}) {
  return <div className={`metric ${tone||''}`}><span className="metric-label">{caption}</span><strong>{value}</strong><span className="metric-sub">{sub}</span></div>;
}
