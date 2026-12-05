import {useEffect, useState} from 'react';
import {api, label, percent, short, timestamp, RequestError} from './api';
import {Icon} from './icons';
import {Badge, Callout, Empty, KeyValue, Metric, Pager, Panel, SearchField, usePage} from './ui';
import {DecisionTable, EventTable, IncidentList, RiskScore} from './tables';
import type {Agent, ConsoleData, Decision, EventRecord, Incident, Pending, Session, CircuitSnapshot} from './types';

const match = (value: unknown, query: string) => !query.trim() || JSON.stringify(value).toLocaleLowerCase().includes(query.trim().toLocaleLowerCase());
const PAGE_SIZE = 20;

function Filters({children, count, total}: {children: React.ReactNode; count: number; total: number}) {
  return <div className="filter-toolbar"><div className="filter-fields">{children}</div><span className="filter-count">{count.toLocaleString()} of {total.toLocaleString()} loaded</span></div>;
}

export function EventsView({events, agents, adminKey, onOpen, onTrace, onError}: {events: EventRecord[]; agents: Agent[]; adminKey: string; onOpen: (e: EventRecord) => void; onTrace: (id: string) => void; onError: (e: unknown) => void}) {
  const [query,setQuery] = useState('');
  const [kind,setKind] = useState('all');
  const [agentId,setAgentId] = useState('all');
  const [exporting,setExporting] = useState<'ndjson'|'csv'|null>(null);
  const types = [...new Set(events.map(e => e.event_type))].sort();
  const agentNames = new Map(agents.map(a => [a.agent_id, a.name]));
  const filtered = events.filter(e => (kind === 'all' || e.event_type === kind) && (agentId === 'all' || (agentId === 'unattributed' ? e.agent_id === null : e.agent_id === agentId)) && match([e,agentNames.get(e.agent_id || '')],query));
  const page = usePage(filtered, PAGE_SIZE);
  async function exportJournal(format:'ndjson'|'csv') {
    if (!events.length) return;
    setExporting(format);
    try {
      // Start at the current loaded journal window, not at a UI filter or an invented cursor.
      const after = Math.max(0, Math.min(...events.map(e => e.seq)) - 1);
      const response = await fetch(`/admin/export.${format}?after=${after}&limit=${events.length}`, {headers:{Authorization:`Bearer ${adminKey}`}, cache:'no-store'});
      if (!response.ok) throw new RequestError(response.status, 'JOURNAL_EXPORT_FAILED');
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement('a');
      link.href = url;
      link.download = `agent-soc-events.${format}`;
      document.body.appendChild(link); link.click(); link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url),1000);
    } catch(error) { onError(error); } finally { setExporting(null); }
  }
  return <Panel title="Security event journal" subtitle="The latest 250 records from the durable audit journal. Filters apply to the loaded window." icon="events"
    action={(['ndjson','csv'] as const).map(format=><button key={format} className="secondary" title="Download the recent sanitized journal window, before filters" disabled={!events.length||!!exporting} onClick={()=>void exportJournal(format)}><Icon name="download" size={16}/>{exporting===format?'Exporting…':`Export ${format.toUpperCase()}`}</button>)}>
    <Filters count={filtered.length} total={events.length}>
      <SearchField name="Filter events" placeholder="Search event, agent, ID or reason…" value={query} onChange={value=>{setQuery(value);page.resetPage();}}/>
      <select aria-label="Event type" value={kind} onChange={e=>{setKind(e.target.value);page.resetPage();}}><option value="all">All event types</option>{types.map(type=><option key={type} value={type}>{label(type)}</option>)}</select>
      <select aria-label="Event agent" value={agentId} onChange={e=>{setAgentId(e.target.value);page.resetPage();}}><option value="all">All agents</option><option value="unattributed">Unattributed</option>{agents.map(a=><option key={a.agent_id} value={a.agent_id}>{a.name}</option>)}</select>
      {(query||kind!=='all'||agentId!=='all')&&<button className="quiet" onClick={()=>{setQuery('');setKind('all');setAgentId('all');page.resetPage();}}>Clear filters</button>}
    </Filters>
    <EventTable events={page.rows} agents={agents} onOpen={onOpen} onTrace={onTrace}/><Pager count={filtered.length} page={page.page} pageSize={PAGE_SIZE} onPage={page.setPage}/>
  </Panel>;
}

export function DecisionsView({decisions,onTrace}: {decisions: Decision[]; onTrace: (id:string)=>void}) {
  const [query,setQuery]=useState(''),[policy,setPolicy]=useState('all'),[outcome,setOutcome]=useState('all');
  const filtered=decisions.filter(d=>(policy==='all'||d.decision===policy)&&(outcome==='all'||(outcome==='none'?!d.outcome_status:d.outcome_status===outcome))&&match(d,query));
  const page=usePage(filtered,PAGE_SIZE);
  return <>
    <div className="metrics overview-metrics">
      <Metric label="LOADED DECISIONS" value={decisions.length} sub="Most recent 200 records" icon="decisions" tone="blue"/>
      <Metric label="ALLOWED" value={decisions.filter(d=>d.decision==='ALLOW').length} sub="Authorization, not execution" icon="shield" tone="teal"/>
      <Metric label="DENIED" value={decisions.filter(d=>d.decision==='DENY').length} sub="Policy denial" icon="lock" tone="red"/>
      <Metric label="OBSERVED OUTCOMES" value={decisions.filter(d=>!!d.outcome_status).length} sub="Recorded execution results" icon="link" tone="violet"/>
    </div>
    <Panel title="Policy and execution history" subtitle="A permitted decision alone does not establish execution; inspect a trace for independent outcome evidence." icon="decisions">
      <Filters count={filtered.length} total={decisions.length}>
        <SearchField name="Filter decisions" placeholder="Search operation, target or request ID…" value={query} onChange={value=>{setQuery(value);page.resetPage();}}/>
        <select aria-label="Authorization decision" value={policy} onChange={e=>{setPolicy(e.target.value);page.resetPage();}}><option value="all">All policy decisions</option><option value="ALLOW">Allow</option><option value="DENY">Deny</option><option value="REQUIRE_APPROVAL">Require approval</option></select>
        <select aria-label="Execution outcome" value={outcome} onChange={e=>{setOutcome(e.target.value);page.resetPage();}}><option value="all">All outcomes</option><option value="SUCCEEDED">Succeeded</option><option value="FAILED">Failed</option><option value="UNKNOWN">Unknown</option><option value="none">Not recorded</option></select>
        {(query||policy!=='all'||outcome!=='all')&&<button className="quiet" onClick={()=>{setQuery('');setPolicy('all');setOutcome('all');page.resetPage();}}>Clear filters</button>}
      </Filters>
      <DecisionTable decisions={page.rows} onTrace={onTrace}/><Pager count={filtered.length} page={page.page} pageSize={PAGE_SIZE} onPage={page.setPage}/>
    </Panel>
  </>;
}

function CircuitBreakerPanel({snapshot, agents, canRespond, busy, onTrace, onRelease}: {
  snapshot: CircuitSnapshot; agents: Agent[]; canRespond: boolean; busy: boolean;
  onTrace: (id: string) => void; onRelease: (id: string, justification: string) => Promise<boolean>;
}) {
  const [selected,setSelected]=useState(''),[justification,setJustification]=useState('');
  const [elapsed,setElapsed]=useState(0);
  useEffect(()=>{
    const start=Date.now();
    setElapsed(0);
    const timer=window.setInterval(()=>setElapsed(Math.floor((Date.now()-start)/1000)),1000);
    return ()=>window.clearInterval(timer);
  },[snapshot.server_time]);
  const active=snapshot.items.filter(item=>item.cooldown_until===null||item.cooldown_until>snapshot.server_time+elapsed);
  const selectedItem=active.find(item=>item.breaker_id===selected);
  return <div id="active-circuit-breakers" data-testid="circuit-breakers">
    <Panel title="Circuit breakers" subtitle="Active freezes and throttles" icon="pause">
      {active.length?<div className="table-scroll"><table><thead><tr><th>Agent and scope</th><th>Containment</th><th>Trigger</th><th>Response</th></tr></thead>
        <tbody>{active.map(item=>{
          const seconds=item.cooldown_until===null?null:Math.max(0,Math.ceil(item.cooldown_until-snapshot.server_time-elapsed));
          return <tr key={item.breaker_id} data-testid="circuit-breaker-row">
            <td><strong>{agents.find(agent=>agent.agent_id===item.agent_id)?.name??short(item.agent_id)}</strong>
              <div>{label(item.scope)}{item.tool_name?' · '+item.tool_name:''}</div>
              {item.scope!=='agent'&&<code title={item.session_id}>{short(item.session_id)}</code>}</td>
            <td><Badge value={item.action==='freeze'?'frozen':'throttled'}/>
              <div className="small muted-text">{seconds===null?'Manual release required':seconds+' seconds remaining'}</div></td>
            <td><strong>{label(item.evidence.detector??item.rule_id)}</strong> <span>Policy v{item.policy_version}</span>
              {item.evidence.observed!==undefined&&<div className="small muted-text">
                {item.evidence.observed} observed · threshold {item.evidence.threshold} · {item.evidence.window_seconds}s window
              </div>}
              <button className="secondary" title={item.trigger_event_id} onClick={()=>onTrace(item.decision_id)}>Trigger evidence</button></td>
            <td>{canRespond?<button className="secondary" disabled={busy} onClick={()=>{setSelected(item.breaker_id);setJustification('');}}>Review release</button>:'Read only'}</td>
          </tr>;
        })}</tbody>
      </table></div>:<Empty icon="pause">No active circuit breakers.</Empty>}
      {canRespond&&selectedItem&&<form className="panel-inline-note" onSubmit={event=>{
        event.preventDefault();
        const reason=justification.trim();
        if(!reason||busy)return;
        void onRelease(selectedItem.breaker_id,reason).then(released=>{
          if(released){setSelected('');setJustification('');}
        });
      }}>
        <label htmlFor="circuit-justification">Release justification</label>
        <input id="circuit-justification" required maxLength={240} value={justification} onChange={event=>setJustification(event.target.value)}/>
        <button type="submit" className="secondary" disabled={busy||!justification.trim()}>Release circuit breaker</button>
        <button type="button" className="secondary" onClick={()=>setSelected('')}>Cancel</button>
      </form>}
    </Panel>
  </div>;
}

export function AgentsView({agents,sessions,adminKey,canRespond,busy,onState,onError,breakers,onTrace,onRelease}: {
  agents:Agent[];sessions:Session[];adminKey:string;canRespond:boolean;busy:boolean;
  onState:(s:Session)=>void;onError:(error:unknown)=>void;breakers:CircuitSnapshot;
  onTrace:(id:string)=>void;onRelease:(id:string,justification:string)=>Promise<boolean>;
}) {
  const [query,setQuery] = useState(''),[state,setState] = useState('all');
  const [lookup,setLookup] = useState<{id:string;session:Session|null}|null>(null);
  const search = query.trim().toLowerCase();
  const lookupId = /^[a-f0-9]{32}$/.test(search) && !sessions.some(s=>s.session_id===search) ? search : '';
  useEffect(()=>{
    if (!lookupId) return;
    const controller = new AbortController();
    api<Session[]>(adminKey,`/admin/sessions?session_id=${lookupId}`,{signal:controller.signal})
      .then(rows=>{if(!controller.signal.aborted)setLookup({id:lookupId,session:rows[0]??null});})
      .catch(error=>{
        if(controller.signal.aborted)return;
        setLookup({id:lookupId,session:null});
        onError(error);
      });
    return ()=>controller.abort();
  },[adminKey,lookupId,onError,sessions]);
  const visibleAgents=agents.filter(a=>match(a,query));
  const found = lookup?.id===lookupId ? lookup.session : null;
  const visibleSessions=(found?[found]:sessions).filter(s=>(state==='all'||s.status===state)&&match(s,query));
  const page=usePage(visibleSessions,PAGE_SIZE);
  return <>
    <div className="metrics">
      <Metric label="REGISTERED AGENTS" value={agents.length} sub="Server registry" icon="agent" tone="blue"/>
      <Metric label="ACTIVE SESSIONS" value={sessions.filter(s=>s.status==='active').length} sub="Loaded session records" icon="activity" tone="teal"/>
      <Metric label="FROZEN SESSIONS" value={sessions.filter(s=>s.status==='frozen').length} sub="Scoped containment" icon="pause" tone="amber"/>
      <Metric label="GATEWAY EVIDENCE" value={agents.filter(a=>a.observed_paths.some(p=>p!=='runtime_reported')).length} sub="Agents with observed protected paths" icon="scope" tone="violet"/>
    </div>
    <Panel title="Agent registry" subtitle="Configured integrations are distinct from independently observed adapter activity." icon="agent" action={<SearchField name="Filter agents and sessions" placeholder="Search agents or sessions…" value={query} onChange={value=>{setQuery(value);page.resetPage();}}/>}>
      {visibleAgents.length?<div className="table-scroll"><table className="registry-table"><thead><tr><th>Agent</th><th>Framework</th><th>Configured integrations</th><th>Observed paths</th><th>Policy</th><th>Status</th></tr></thead><tbody>{visibleAgents.map(a=><tr key={a.agent_id}>
        <td><div className="entity-cell"><span className="agent-avatar"><Icon name="agent" size={20}/></span><div className="entity-copy"><strong>{a.name}</strong><code title={a.agent_id}>{short(a.agent_id)}</code></div></div></td><td><span className="framework-tag">{a.framework}</span></td><td><div className="chip-row">{a.integrations.length?a.integrations.map(i=><span className="chip" key={i}>{label(i)}</span>):<span className="muted-text">None declared</span>}</div></td><td><div className="chip-row">{a.observed_paths.length?a.observed_paths.map(i=><span className="chip observed-chip" key={i}>{label(i)}</span>):<span className="muted-text">Not observed</span>}</div></td><td className="number-cell">v{a.policy_version}</td><td><Badge value={a.status}/></td>
      </tr>)}</tbody></table></div>:<Empty icon="agent">No matching agents. Register through the admin API or documented demo.</Empty>}
    </Panel>
    <CircuitBreakerPanel snapshot={breakers} agents={agents} canRespond={canRespond} busy={busy} onTrace={onTrace} onRelease={onRelease}/>
    <Panel title="Session control" subtitle="The latest 500 sessions. Search by full session ID to find an older record." icon="activity" action={<select aria-label="Session state" value={state} onChange={e=>{setState(e.target.value);page.resetPage();}}><option value="all">All session states</option><option value="active">Active</option><option value="frozen">Frozen</option><option value="closed">Closed</option></select>}>
      {!canRespond&&<div className="panel-inline-note"><Icon name="lock" size={15}/> Read-only session controls for this operator role.</div>}
      {page.rows.length?<div className="table-scroll"><table className="session-table"><thead><tr><th>Agent / session</th><th>State</th><th>Budget credits</th><th>Heuristic risk</th><th>Confidence</th><th>Response</th></tr></thead><tbody>{page.rows.map(s=>{
        const usage=s.budget_limit>0?Math.max(0,Math.min(100,s.budget_used/s.budget_limit*100)):0;
        const frozen=s.status==='frozen';
        const breakerFreeze=breakers.items.some(item=>item.scope==='session'&&item.action==='freeze'&&item.session_id===s.session_id);
        return <tr key={s.session_id}>
          <td><strong>{s.agent_name}</strong><div className="small muted-text">{s.approved_task} · <code title={s.session_id}>{short(s.session_id)}</code></div></td>
          <td><Badge value={s.status}/>{frozen&&s.expires_at<=Date.now()/1000&&<div className="small muted-text">Lease expired</div>}
            {Boolean(s.taint?.length)&&<div className="small warning-text" data-testid="session-taint">{s.taint?.map(label).join(', ')}</div>}</td>
          <td><div className={`budget ${usage>=100?'exhausted':''}`}><span>{s.budget_used.toLocaleString()} / {s.budget_limit.toLocaleString()}</span><div className="bar" role="progressbar" aria-label="Session budget used" aria-valuenow={usage} aria-valuemin={0} aria-valuemax={100}><span style={{width:`${usage}%`}}/></div></div></td>
          <td><RiskScore score={s.risk_score}/></td>
          <td className="number-cell">{percent(s.confidence)}</td>
          <td>{breakerFreeze?<a href="#active-circuit-breakers">Review circuit breaker</a>:
            <button disabled={busy||!canRespond||s.status==='closed'} className={frozen?'secondary':'danger-outline'} onClick={()=>onState(s)}>
              <Icon name={frozen?'play':'pause'} size={14}/>{frozen?'Unfreeze session':'Freeze session'}
            </button>}</td>
        </tr>;
      })}</tbody></table></div>:<Empty>{lookupId&&lookup?.id!==lookupId?'Looking up session…':'No matching session records.'}</Empty>}
      <Pager count={visibleSessions.length} page={page.page} pageSize={PAGE_SIZE} onPage={page.setPage}/>
    </Panel>
  </>;
}

export function IncidentsView({incidents,onOpen}: {incidents:Incident[];onOpen:(id:string)=>void}) {
  const [query,setQuery]=useState(''),[status,setStatus]=useState('all'),[order,setOrder]=useState('risk');
  const filtered=incidents.filter(i=>(status==='all'||i.status===status)&&match(i,query)).sort((a,b)=>order==='risk'?b.risk_score-a.risk_score||b.updated_at-a.updated_at:b.updated_at-a.updated_at);
  const page=usePage(filtered,PAGE_SIZE);
  return <>
    <div className="metrics three-metrics"><Metric label="OPEN" value={incidents.filter(i=>i.status==='open').length} sub="Awaiting analyst review" icon="incident" tone="amber"/><Metric label="ACKNOWLEDGED" value={incidents.filter(i=>i.status==='acknowledged').length} sub="Review in progress" icon="eye" tone="blue"/><Metric label="RESOLVED" value={incidents.filter(i=>i.status==='resolved').length} sub="Recorded resolution" icon="check" tone="teal"/></div>
    <Panel title="Incident workspace" subtitle="Choose a case to inspect linked events, signal confidence and recorded responses." icon="incident">
      <Filters count={filtered.length} total={incidents.length}>
        <SearchField name="Filter incidents" placeholder="Search agent, incident or session ID…" value={query} onChange={value=>{setQuery(value);page.resetPage();}}/>
        <select aria-label="Incident status" value={status} onChange={e=>{setStatus(e.target.value);page.resetPage();}}><option value="all">All statuses</option><option value="open">Open</option><option value="acknowledged">Acknowledged</option><option value="resolved">Resolved</option></select>
        <select aria-label="Sort incidents" value={order} onChange={e=>{setOrder(e.target.value);page.resetPage();}}><option value="risk">Highest risk first</option><option value="latest">Most recently updated</option></select>
      </Filters>
      <div className="incident-list-head"><span>Risk score</span><span>Incident / evidence</span><span>Signal confidence</span><span>Status</span><span/></div><IncidentList incidents={page.rows} onOpen={onOpen}/><Pager count={filtered.length} page={page.page} pageSize={PAGE_SIZE} onPage={page.setPage}/>
      <div className="panel-footnote"><Icon name="info" size={15}/> Heuristic scores prioritize analysis. They are not measured probabilities of compromise.</div>
    </Panel>
  </>;
}

export function ApprovalsView({pending,busy,canRespond,onApprove,onReject,onTrace}: {pending:Pending[];busy:boolean;canRespond:boolean;onApprove:(p:Pending)=>void;onReject:(p:Pending)=>void;onTrace:(id:string)=>void}) {
  const [status,setStatus]=useState('all'),[query,setQuery]=useState('');
  const waiting=pending.filter(p=>!p.active_approval_id).length;
  const filtered=pending.filter(p=>(status==='all'||(status==='waiting'?!p.active_approval_id:!!p.active_approval_id))&&match(p,query));
  return <>
    <div className="metrics three-metrics"><Metric label="PENDING ACTIONS" value={pending.length} sub="Loaded review queue" tone="blue" icon="approval"/><Metric label="AWAITING REVIEW" value={waiting} sub="No active operator approval" tone="amber" icon="clock"/><Metric label="APPROVED · AWAITING RETRY" value={pending.length-waiting} sub="An agent must retry the exact request" tone="teal" icon="check"/></div>
    <Panel title="Pending action reviews" subtitle="An approval authorizes only the displayed action, arguments, session and policy version." icon="approval">
      <Filters count={filtered.length} total={pending.length}><div className="segmented" role="group" aria-label="Approval queue filter">{[{id:'all',text:'All'},{id:'waiting',text:'Awaiting review'},{id:'granted',text:'Approved'}].map(option=><button key={option.id} aria-pressed={status===option.id} type="button" onClick={()=>setStatus(option.id)}>{option.text}</button>)}</div><SearchField name="Filter approvals" placeholder="Search agent, operation or request…" value={query} onChange={setQuery}/></Filters>
      <div className="queue-callout"><Callout tone={canRespond?'info':'warning'}>{canRespond?'Review the target and available request details. Approval authorizes one matching retry.':'Your operator role can inspect these requests but cannot approve or reject them.'}</Callout></div>
      {!filtered.length?<Empty icon="approval">No pending actions in this view.</Empty>:<div className="approval-grid">{filtered.map(p=><article className="approval-card" data-testid="pending-approval" key={p.decision_id}>
        <div className="split"><Badge value={p.active_approval_id?'approved':'REQUIRE_APPROVAL'}/><span className="small muted-text">Policy v{p.policy_version}</span></div>
        <div className="approval-heading"><span className="agent-avatar amber"><Icon name="approval" size={20}/></span><div><h3>{label(p.name)}</h3><p>{p.agent_name} · {p.target}</p></div></div>
        <dl className="kv-grid"><KeyValue name="Session"><code>{p.session_id}</code></KeyValue><KeyValue name="Request"><code>{p.request_id}</code></KeyValue><KeyValue name="Received">{timestamp(p.created_at)}</KeyValue><KeyValue name="Target">{p.target}</KeyValue></dl>
        {p.delegated&&<p className="small muted-text" data-testid="approval-delegation">On behalf of a verified end user</p>}
        {Boolean(p.taint?.length)&&<p className="small warning-text" data-testid="approval-taint">Taint at review {p.taint?.map(label).join(', ')}</p>}
        <div className="code-heading"><Icon name="terminal" size={15}/> {p.kind==='memory'||p.kind==='llm'?'Request metadata':'Exact parameters'}</div><pre className="approval-parameters">{JSON.stringify(p.arguments,null,2)}</pre>
        {p.reason_code==='DLP_APPROVAL_REQUIRED'&&<p className="small muted-text">DLP policy v{p.dlp_version} binds this approval to the sanitized request. Open the trace to see matched classes.</p>}
        <div className="card-actions"><button className="primary" data-testid="approve-action" disabled={busy||!canRespond||!!p.active_approval_id} onClick={()=>onApprove(p)}><Icon name="check" size={16}/>{p.active_approval_id?'Awaiting retry':p.reason_code==='DLP_APPROVAL_REQUIRED'?'Approve sanitized action':'Approve exact action'}</button><button className="danger-outline" disabled={busy||!canRespond} onClick={()=>onReject(p)}>Reject</button><button className="quiet" onClick={()=>onTrace(p.decision_id)}>Trace <Icon name="arrow" size={15}/></button></div>
      </article>)}</div>}
    </Panel>
  </>;
}
