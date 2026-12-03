import {useEffect, useRef} from 'react';
import {label, percent, short, timestamp} from './api';
import {Icon} from './icons';
import {Badge, Callout, KeyValue, Metric} from './ui';
import {eventPresentation} from './tables';
import type {Drawer, EventRecord, Health, IncidentDetail, Summary, Timeline} from './types';

function OutcomeSection({trace}: {trace: Timeline}) {
  const result = trace.outcome;
  return <section className="drawer-section"><div className="drawer-section-title"><Icon name="decisions" size={17}/><h3>Observed outcome</h3></div>
    {result ? <div className="detail-card" data-testid="observed-outcome"><div className="split"><Badge value={result.status}/><span className="small muted-text">{label(result.reason_code)}</span></div>
      <div className="outcome-metrics"><div><small>Duration</small><strong>{result.duration_ms}<span> ms</span></strong></div><div><small>Output size</small><strong>{result.output_bytes.toLocaleString()}<span> B</span></strong></div></div>
      <dl className="kv-grid"><KeyValue name="DLP signal">{label(result.dlp_signal)}</KeyValue><KeyValue name="Output release"><Badge value={result.release_status || 'not_applicable'}/></KeyValue><KeyValue name="Usage source">{label(result.usage_source)}</KeyValue>{result.input_tokens !== null && <KeyValue name="Token usage">{result.input_tokens} input / {result.output_tokens ?? '—'} output</KeyValue>}</dl>
    </div> : <Callout>There is no recorded outcome for this decision. Do not treat authorization as proof of execution.</Callout>}
  </section>;
}

function TimelineContent({trace,agentName,onTrace,onEvent}: {trace: Timeline; agentName: (id:string|null)=>string; onTrace: (id:string)=>void; onEvent:(event:EventRecord)=>void}) {
  const d=trace.decision;
  return <div data-testid="decision-timeline">
    <div className="drawer-hero"><div className="drawer-heading"><span className="drawer-symbol"><Icon name="decisions" size={24}/></span><div><p className="eyebrow">ACTION TRACE</p><h2>{label(d.name)}</h2><p className="muted-text">{agentName(d.agent_id)} · {d.target}</p></div></div>
      <div className="trace-status-grid"><div><span>Authorization</span><Badge value={d.decision}/></div><div><span>Execution evidence</span>{trace.outcome?<Badge value={trace.outcome.status}/>:<span className="muted-text">Not recorded · {label(d.state)}</span>}</div></div>
    </div>
    <section className="drawer-section"><div className="drawer-section-title"><Icon name="scope" size={17}/><h3>Request context</h3></div><dl className="detail-list">
      <KeyValue name="Request ID"><code>{d.request_id}</code></KeyValue><KeyValue name="Decision ID"><code>{d.decision_id}</code></KeyValue><KeyValue name="Session ID"><code>{d.session_id}</code></KeyValue><KeyValue name="Task ID"><code>{d.task_id}</code></KeyValue><KeyValue name="Policy version">v{d.policy_version}</KeyValue><KeyValue name="Budget reserved">{d.cost_units.toLocaleString()} credits</KeyValue><KeyValue name="Confirmed mock executions"><span data-testid="execution-count">{trace.confirmed_mock_executions??'Not applicable'}</span></KeyValue><KeyValue name="Reason">{label(d.reason_code)}</KeyValue>
      {Boolean(d.taint?.length)&&<KeyValue name="Taint at decision">{d.taint?.map(label).join(', ')}</KeyValue>}
    </dl><div className="code-heading"><Icon name="terminal" size={15}/> Review parameters</div><pre>{JSON.stringify(d.arguments,null,2)}</pre></section>
    <section className="drawer-section"><div className="drawer-section-title"><Icon name="activity" size={17}/><h3>Authorization and execution timeline</h3><span className="section-count">{trace.events.length}</span></div><div className="trace-list">{trace.events.map(e=>{const presentation=eventPresentation(e);return <div className="trace-step" key={e.event_id}><span className={`trace-node ${presentation.tone}`}><Icon name={presentation.icon} size={15}/></span><div className="trace-content"><div className="split"><strong>{label(e.event_type)}</strong><small>{timestamp(e.occurred_at)}</small></div><p>{e.reason_code?label(e.reason_code):typeof e.details.approval_id==='string'?`Approval ${short(e.details.approval_id)}`:'Recorded'}</p><button className="text-button mono" onClick={()=>onEvent(e)}>{e.event_id}</button></div></div>;})}</div></section>
    <section className="drawer-section"><div className="drawer-section-title"><Icon name="approval" size={17}/><h3>Approvals</h3></div>{trace.approvals.length?trace.approvals.map(a=><div className="detail-card" key={a.approval_id}><div className="split"><Badge value={a.consumed_at?'approved':'pending'}/><span className="small muted-text">{a.consumed_at?'Consumed':'Granted'}</span></div><p><code>{a.approval_id}</code></p><p>Approved by <code>{a.approved_by}</code></p><small className="muted-text">{a.consumed_at?`Consumed ${timestamp(a.consumed_at)}`:`Expires ${timestamp(a.expires_at)}`}</small></div>):<p className="muted-text">No approval recorded.</p>}</section>
    <OutcomeSection trace={trace}/><button className="secondary drawer-refresh" onClick={()=>onTrace(d.decision_id)}><Icon name="refresh" size={16}/>Refresh trace</button>
  </div>;
}

function EventContent({event,onTrace,agentName}: {event: EventRecord; onTrace:(id:string)=>void; agentName:(id:string|null)=>string}) {
  const presentation=eventPresentation(event);
  return <><div className="drawer-hero"><div className="drawer-heading"><span className={`drawer-symbol ${presentation.tone}`}><Icon name={presentation.icon} size={24}/></span><div><p className="eyebrow">SECURITY EVENT · #{event.seq}</p><h2>{label(event.event_type)}</h2><p className="muted-text">{timestamp(event.occurred_at)} · {label(event.source)}</p></div></div>{event.decision&&<Badge value={event.decision}/>}</div>
    <section className="drawer-section"><div className="drawer-section-title"><Icon name="scope" size={17}/><h3>Event context</h3></div><dl className="detail-list"><KeyValue name="Event ID"><code>{event.event_id}</code></KeyValue><KeyValue name="Agent">{agentName(event.agent_id)}</KeyValue><KeyValue name="Actor type">{label(event.actor_type)}</KeyValue><KeyValue name="Actor ID"><code>{event.actor_id||'—'}</code></KeyValue><KeyValue name="Session"><code>{event.session_id||'—'}</code></KeyValue><KeyValue name="Reason">{event.reason_code?label(event.reason_code):'—'}</KeyValue><KeyValue name="Decision ID"><code>{event.decision_id||'—'}</code></KeyValue></dl>{event.decision_id&&<button className="secondary" onClick={()=>onTrace(event.decision_id!)}><Icon name="link" size={16}/>Open linked decision</button>}</section>
    <section className="drawer-section"><div className="drawer-section-title"><Icon name="terminal" size={17}/><h3>Journal record</h3></div><Callout>Redacted metadata from the recorded event; not the original prompt or tool payload.</Callout><pre className="payload">{JSON.stringify(event,null,2)}</pre></section>
  </>;
}

function IncidentContent({incident,summary,busy,canTriage,canAnalyze,health,onStatus,onSummarize,onEvent,onEventId,onTrace}: {incident:IncidentDetail;summary:Summary|null;busy:boolean;canTriage:boolean;canAnalyze:boolean;health:Health|null;onStatus:(id:string,status:string)=>void;onSummarize:(incident:IncidentDetail,external?:boolean)=>void;onEvent:(event:EventRecord)=>void;onEventId:(id:string)=>void;onTrace:(id:string)=>void}) {
  return <><div className="drawer-hero"><div className="drawer-heading"><span className="drawer-symbol amber"><Icon name="incident" size={24}/></span><div><p className="eyebrow">INCIDENT INVESTIGATION</p><h2>Incident review</h2><p className="muted-text">{incident.agent_name||'Unattributed activity'} · <code>{incident.incident_id}</code></p></div></div><div className="incident-stats"><Metric label="RISK SCORE" value={`${incident.risk_score}/100`} sub="Heuristic prioritization" tone="amber"/><Metric label="SIGNAL CONFIDENCE" value={percent(incident.confidence)} sub="Certainty of recorded signal" tone="blue"/></div><div className="split wrap"><Badge value={incident.status}/><Badge value={incident.response_policy}/></div></div>
    <section className="drawer-section"><div className="drawer-section-title"><Icon name="approval" size={17}/><h3>Review status</h3></div><div className="card-actions"><button className="secondary" disabled={busy||!canTriage||incident.status==='acknowledged'} onClick={()=>onStatus(incident.incident_id,'acknowledged')}><Icon name="eye" size={15}/>Acknowledge</button><button className="secondary" disabled={busy||!canTriage||incident.status==='resolved'} onClick={()=>onStatus(incident.incident_id,'resolved')}><Icon name="check" size={15}/>Resolve</button></div><p className="small muted-text">Changing incident status does not resume a frozen session.</p></section>
    <section className="drawer-section"><div className="drawer-section-title"><Icon name="link" size={17}/><h3>Linked evidence</h3><span className="section-count">{incident.evidence.length}</span></div>{incident.evidence.map(e=><div className="detail-card evidence-card" key={e.event.event_id}><div className="split"><strong>{label(e.signal)}</strong><span className="small muted-text">#{e.seq}</span></div><p>{e.explanation}</p><div className="evidence-facts"><span>{e.contribution} risk points</span><span>{percent(e.confidence)} confidence</span></div><div className="card-actions"><button className="text-button mono" onClick={()=>onEvent({...e.event,seq:e.seq})}>{e.event.event_id}</button>{e.event.decision_id&&<button className="quiet" onClick={()=>onTrace(e.event.decision_id!)}>Trace <Icon name="arrow" size={13}/></button>}</div></div>)}</section>
    <section className="drawer-section"><div className="drawer-section-title"><Icon name="spark" size={18}/><h3>Evidence analyst</h3></div><p className="small muted-text">Read-only analysis of linked evidence. The analyst cannot take containment actions.</p><div className="card-actions"><button className="primary" disabled={busy||!canAnalyze} onClick={()=>onSummarize(incident)}><Icon name="spark" size={16}/>Summarize evidence</button>{health?.external_analyst&&<button className="secondary" disabled={busy||!canAnalyze} onClick={()=>onSummarize(incident,true)}>External AI summary</button>}</div>{summary&&<div className="detail-card analyst-result"><Badge value={summary.source}/><p>{summary.summary}</p><Callout>{summary.uncertainty}</Callout><h4>Event citations</h4>{summary.citations.map(id=><button className="text-button mono citation" key={id} onClick={()=>onEventId(id)}><Icon name="link" size={14}/>{id}</button>)}<p className="small muted-text">Summary reflects the evidence available when generated.</p></div>}</section>
  </>;
}

export function EvidenceDrawer({drawer,summary,busy,canTriage,canAnalyze,health,agentName,onClose,onTrace,onEvent,onEventId,onStatus,onSummarize,returnFocus,error,notice,onDismissMessage}: {drawer:Drawer;summary:Summary|null;busy:boolean;canTriage:boolean;canAnalyze:boolean;health:Health|null;agentName:(id:string|null)=>string;onClose:()=>void;onTrace:(id:string)=>void;onEvent:(event:EventRecord)=>void;onEventId:(id:string)=>void;onStatus:(id:string,status:string)=>void;onSummarize:(incident:IncidentDetail,external?:boolean)=>void;returnFocus:HTMLElement|null;error:string;notice:string;onDismissMessage:()=>void}) {
  const panel=useRef<HTMLElement>(null);
  const close=useRef<HTMLButtonElement>(null);
  useEffect(()=>{
    const previous=returnFocus;
    const overflow=document.body.style.overflow;document.body.style.overflow='hidden';close.current?.focus();
    function keydown(event:KeyboardEvent) {
      if(event.key==='Escape'){event.preventDefault();onClose();return;}
      if(event.key!=='Tab')return;
      const focusable=Array.from(panel.current?.querySelectorAll<HTMLElement>('button:not([disabled]),a[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex="0"]')||[]).filter(el=>el.getClientRects().length);
      const first=focusable[0],last=focusable[focusable.length-1];
      if(!first||!last)return;
      if(event.shiftKey&&(document.activeElement===first||!panel.current?.contains(document.activeElement))){event.preventDefault();last.focus();}
      else if(!event.shiftKey&&(document.activeElement===last||!panel.current?.contains(document.activeElement))){event.preventDefault();first.focus();}
    }
    document.addEventListener('keydown',keydown);
    return()=>{document.body.style.overflow=overflow;document.removeEventListener('keydown',keydown);window.requestAnimationFrame(()=>{if(previous?.isConnected&&!previous.matches(':disabled'))previous.focus();else document.getElementById('main-content')?.focus();});};
  },[onClose,returnFocus]);
  const viewKey=drawer.kind==='timeline'?drawer.value.decision.decision_id:drawer.kind==='incident'?drawer.value.incident_id:drawer.value.event_id;
  useEffect(()=>{panel.current?.scrollTo({top:0});},[drawer.kind,viewKey]);
  return <div className="drawer-layer"><div className="drawer-backdrop" aria-hidden="true" onClick={onClose}/><aside className="drawer" ref={panel} role="dialog" aria-modal="true" aria-label="Evidence details"><div className="drawer-top"><div className="drawer-top-title"><Icon name="scope" size={18}/><span>INVESTIGATION WORKSPACE</span></div><button ref={close} className="secondary" aria-label="Close details" onClick={onClose}>Close <Icon name="close" size={15}/></button></div>{(error||notice)&&<div className={`drawer-message banner ${error?'error':'success'}`} role={error?'alert':'status'}><Icon name={error?'incident':'check'} size={18}/><div>{error||notice}</div><button className="quiet" onClick={onDismissMessage}>Dismiss</button></div>}<div className="drawer-body">
    {drawer.kind==='timeline'&&<TimelineContent trace={drawer.value} agentName={agentName} onTrace={onTrace} onEvent={onEvent}/>}
    {drawer.kind==='event'&&<EventContent event={drawer.value} onTrace={onTrace} agentName={agentName}/>}
    {drawer.kind==='incident'&&<IncidentContent incident={drawer.value} summary={summary} busy={busy} canTriage={canTriage} canAnalyze={canAnalyze} health={health} onStatus={onStatus} onSummarize={onSummarize} onEvent={onEvent} onEventId={onEventId} onTrace={onTrace}/>}
    </div></aside></div>;
}
