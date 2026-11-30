import React, { useCallback, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

type Agent = {agent_id:string; name:string; framework:string; integrations:string[]; observed_paths:string[]; status:string; policy_version:number};
type Session = {session_id:string; agent_id:string; agent_name:string; task_id:string; approved_task:string; status:string; budget_used:number; budget_limit:number; risk_score:number; confidence:number};
type Event = {seq:number; event_id:string; occurred_at:number; event_type:string; source:string; actor_type:string; agent_id:string|null; session_id:string|null; task_id:string|null; request_id:string|null; decision_id:string|null; decision:string|null; reason_code:string|null; policy_version:number|null; details:Record<string,unknown>};
type Pending = {decision_id:string; request_id:string; agent_name:string; session_id:string; name:string; target:string; policy_version:number; active_approval_id:string|null; arguments:Record<string,unknown>; action_fingerprint:string};
type Incident = {incident_id:string; agent_name:string|null; session_id:string|null; risk_score:number; confidence:number; status:string; response_policy:string; evidence_count:number; updated_at:number};
type Evidence = {seq:number; event:Event; signal:string; contribution:number; confidence:number; explanation:string};
type IncidentDetail = Incident & {evidence:Evidence[]};
type Decision = {decision_id:string; request_id:string; agent_name?:string; agent_id:string; session_id:string; task_id:string; name:string; kind:string; target:string; decision:string; state:string; reason_code:string; updated_at:number; policy_version:number; cost_units:number; approval_id:string|null; outcome_status?:string|null; arguments:Record<string,unknown>; action_fingerprint:string};
type Approval = {approval_id:string; expires_at:number; consumed_at:number|null; approved_by:string};
type Outcome = {status:string; reason_code:string; duration_ms:number; output_bytes:number; usage_source:string; input_tokens:number|null; output_tokens:number|null; dlp_signal:string};
type Timeline = {decision:Decision; approvals:Approval[]; outcome:Outcome|null; events:Event[]; confirmed_mock_executions:number|null};
type Summary = {source:string; summary:string; uncertainty:string; citations:string[]};
type Health = {status:string; mode:string; external_analyst:boolean};
type Data = {agents:Agent[]; sessions:Session[]; events:Event[]; pending:Pending[]; incidents:Incident[]; decisions:Decision[]; health:Health|null};
type Tab = 'Overview'|'Agents'|'Events'|'Incidents'|'Approvals'|'Decisions';
type Drawer = {kind:'timeline'; value:Timeline}|{kind:'incident'; value:IncidentDetail}|{kind:'event'; value:Event};

const EMPTY:Data = {agents:[],sessions:[],events:[],pending:[],incidents:[],decisions:[],health:null};
const tabs:Tab[] = ['Overview','Agents','Events','Incidents','Approvals','Decisions'];
const label = (value:string) => value.replaceAll('_',' ').replaceAll('.',' · ');
const short = (value:string|null|undefined) => value ? value.slice(0,10) : '—';
const timestamp = (value:number) => new Date(value*1000).toLocaleString('en-GB',{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit'});
const percent = (value:number) => Math.round(value*100)+'%';

class RequestError extends Error {
  constructor(public status:number, code:string) { super(label(code)); }
}
async function api<T>(key:string, path:string, options:RequestInit={}):Promise<T> {
  const response = await fetch(path,{...options,headers:{Authorization:`Bearer ${key}`,'Content-Type':'application/json',...options.headers},cache:'no-store'});
  if (!response.ok) {
    let code = `REQUEST_FAILED_${response.status}`;
    try { const body = await response.json(); if (typeof body?.error?.code === 'string') code=body.error.code; } catch { /* safe generic error */ }
    throw new RequestError(response.status,code);
  }
  return response.json() as Promise<T>;
}
const post = <T,>(key:string,path:string,body:unknown) => api<T>(key,path,{method:'POST',body:JSON.stringify(body)});

function Badge({value}:{value:string}) {
  const tone = ['ALLOW','active','SUCCEEDED','succeeded','ready','resolved'].includes(value) ? 'good'
    : ['DENY','frozen','FAILED','failed','disabled'].includes(value) ? 'bad'
    : ['REQUIRE_APPROVAL','pending','UNKNOWN','unknown','open','claimed','REVIEW_REQUIRED'].includes(value) ? 'warn' : 'muted';
  return <span className={`badge ${tone}`}>{label(value)}</span>;
}
function Empty({children}:{children:React.ReactNode}) { return <div className="empty">{children}</div>; }
function Panel({title,subtitle,action,children}:{title:string;subtitle?:string;action?:React.ReactNode;children:React.ReactNode}) {
  return <section className="panel"><div className="panel-head"><div><h2>{title}</h2>{subtitle&&<p>{subtitle}</p>}</div>{action}</div>{children}</section>;
}
function Metric({label:caption,value,sub,tone}:{label:string;value:number;sub:string;tone?:string}) {
  return <div className={`metric ${tone||''}`}><span className="metric-label">{caption}</span><strong>{value}</strong><span className="metric-sub">{sub}</span></div>;
}
function EventTable({events,onOpen,onTrace,compact=false}:{events:Event[];onOpen:(e:Event)=>void;onTrace:(id:string)=>void;compact?:boolean}) {
  if (!events.length) return <Empty>No security events recorded yet.</Empty>;
  return <div className="table-scroll"><table><thead><tr><th>Time</th><th>Event</th><th>Agent</th><th>Decision / outcome</th>{!compact&&<th>Reason</th>}<th></th></tr></thead><tbody>{events.map(event=><tr key={event.event_id}>
    <td className="small nowrap">{timestamp(event.occurred_at)}</td><td><button className="text-button" onClick={()=>onOpen(event)}>{label(event.event_type)}</button><div className="small muted-text">{label(event.source)}</div></td>
    <td><code>{short(event.agent_id)}</code></td><td>{event.decision ? <Badge value={event.decision}/>:typeof event.details.status==='string'?<Badge value={event.details.status}/>:<span className="muted-text">Recorded</span>}</td>
    {!compact&&<td className="small">{event.reason_code?label(event.reason_code):'—'}</td>}<td>{event.decision_id&&<button className="quiet" onClick={()=>onTrace(event.decision_id!)}>Trace</button>}</td>
  </tr>)}</tbody></table></div>;
}
function DecisionTable({decisions,onTrace}:{decisions:Decision[];onTrace:(id:string)=>void}) {
  if (!decisions.length) return <Empty>No policy decisions yet. Run the synthetic demo to generate a trace.</Empty>;
  return <div className="table-scroll"><table><thead><tr><th>Operation</th><th>Agent</th><th>Policy</th><th>Execution</th><th>Request</th><th></th></tr></thead><tbody>{decisions.map(d=><tr key={d.decision_id}>
    <td><strong>{label(d.name)}</strong><div className="small muted-text">{d.target} · v{d.policy_version}</div></td><td>{d.agent_name||short(d.agent_id)}</td><td><Badge value={d.decision}/></td>
    <td><Badge value={d.outcome_status||d.state}/></td><td><code>{short(d.request_id)}</code></td><td><button data-testid="open-trace" className="quiet" onClick={()=>onTrace(d.decision_id)}>Open trace</button></td>
  </tr>)}</tbody></table></div>;
}
function IncidentList({incidents,onOpen}:{incidents:Incident[];onOpen:(id:string)=>void}) {
  if (!incidents.length) return <Empty>No incidents require review.</Empty>;
  return <div className="incident-list">{incidents.map(i=><button className="incident-row" key={i.incident_id} onClick={()=>onOpen(i.incident_id)}>
    <span className="risk-box"><strong>{i.risk_score}</strong><small>risk</small></span><span className="grow"><strong>{i.agent_name||'Unattributed activity'}</strong><small>{i.evidence_count} linked events · confidence {percent(i.confidence)}</small><code>{short(i.incident_id)}</code></span>
    <Badge value={i.status}/><span className="chevron">›</span>
  </button>)}</div>;
}

function Login({onLogin}:{onLogin:(key:string)=>void}) {
  const [value,setValue]=useState(''); const [error,setError]=useState(''); const [busy,setBusy]=useState(false);
  async function submit(e:React.FormEvent) {e.preventDefault();setBusy(true);setError('');try{await api<Agent[]>(value.trim(),'/admin/agents');onLogin(value.trim());setValue('');}catch(e){setError(e instanceof Error?e.message:'Connection unavailable');}finally{setBusy(false);}}
  return <main className="login"><div className="login-shell"><div className="brand-mark"><span/></div><p className="eyebrow">AGENT RUNTIME SOC</p><h1>Operator access</h1><p className="login-description">Authenticate to view live security events, review decisions, and manage session containment.</p><form onSubmit={submit}>
    <label htmlFor="admin-key">Operator key</label><input id="admin-key" data-testid="admin-key" type="password" autoComplete="off" required value={value} onChange={e=>setValue(e.target.value)} placeholder="Enter your local operator key"/>
    {error&&<p className="error" role="alert">{error}</p>}<button className="primary" disabled={busy||!value.trim()} type="submit">{busy?'Connecting…':'Open security console'} <span>→</span></button>
  </form><div className="login-note">Local credentials stay in this browser session. Use the key created by the startup script.</div></div></main>;
}

function Console({adminKey,logout}:{adminKey:string;logout:()=>void}) {
  const [data,setData]=useState<Data>(EMPTY),[tab,setTab]=useState<Tab>('Overview'),[status,setStatus]=useState('connecting');
  const [loaded,setLoaded]=useState(false);
  const [error,setError]=useState(''),[notice,setNotice]=useState(''),[busy,setBusy]=useState(false),[filter,setFilter]=useState('');
  const [drawer,setDrawer]=useState<Drawer|null>(null),[summary,setSummary]=useState<Summary|null>(null);
  const cursor=useRef(0); const timer=useRef<number|undefined>(undefined); const alive=useRef(true);
  const drawerRef=useRef<Drawer|null>(null); const refreshSequence=useRef(0);
  useEffect(()=>{drawerRef.current=drawer;},[drawer]);
  useEffect(()=>{const close=(e:KeyboardEvent)=>{if(e.key==='Escape')setDrawer(null);};window.addEventListener('keydown',close);return()=>window.removeEventListener('keydown',close);},[]);
  const refresh = useCallback(async()=>{
    const sequence=++refreshSequence.current;
    try {
      const [agents,sessions,events,pending,incidents,decisions,health]=await Promise.all([
        api<Agent[]>(adminKey,'/admin/agents'),api<Session[]>(adminKey,'/admin/sessions'),api<Event[]>(adminKey,'/admin/events?limit=250'),
        api<Pending[]>(adminKey,'/admin/approvals/pending'),api<Incident[]>(adminKey,'/admin/incidents'),api<Decision[]>(adminKey,'/admin/decisions'),api<Health>(adminKey,'/health')]);
      if(alive.current&&sequence===refreshSequence.current){setData({agents,sessions,events,pending,incidents,decisions,health});setLoaded(true);setError('');
        const selected=drawerRef.current;
        if(selected?.kind==='timeline'){
          const id=selected.value.decision.decision_id;
          const latest=await api<Timeline>(adminKey,`/admin/decisions/${id}/timeline`);
          if(alive.current&&sequence===refreshSequence.current&&drawerRef.current?.kind==='timeline'&&drawerRef.current.value.decision.decision_id===id)setDrawer({kind:'timeline',value:latest});
        }
      }
    } catch(e) {if(alive.current)setError(e instanceof Error?e.message:'Refresh failed');}
  },[adminKey]);
  useEffect(()=>{alive.current=true;void refresh();return()=>{alive.current=false;};},[refresh]);
  useEffect(()=>{
    const controller=new AbortController(); let stopped=false;
    const scheduleRefresh=()=>{if(timer.current!==undefined)window.clearTimeout(timer.current);timer.current=window.setTimeout(()=>void refresh(),250);};
    async function connect(){
      while(!stopped){
        try {
          const response=await fetch(`/admin/stream?after=${cursor.current}`,{headers:{Authorization:`Bearer ${adminKey}`},signal:controller.signal,cache:'no-store'});
          if(!response.ok||!response.body)throw new Error('Stream unavailable');
          setStatus('live');const reader=response.body.getReader();const decoder=new TextDecoder();let buffer='';
          try {while(!stopped){const part=await reader.read();if(part.done)break;buffer+=decoder.decode(part.value,{stream:true});let index:number;
            while((index=buffer.indexOf('\n\n'))>=0){const frame=buffer.slice(0,index);buffer=buffer.slice(index+2);const line=frame.split('\n').find(l=>l.startsWith('data: '));if(!line)continue;
              try{const event=JSON.parse(line.slice(6)) as Event;if(typeof event.seq==='number'){cursor.current=Math.max(cursor.current,event.seq);scheduleRefresh();}}catch{/* ignore incomplete frame */}
            }
          }}finally{reader.releaseLock();}
        }catch{if(!stopped)setStatus('reconnecting');}
        if(!stopped)await new Promise(resolve=>window.setTimeout(resolve,1000));
      }
    }
    void connect();return()=>{stopped=true;controller.abort();if(timer.current!==undefined)window.clearTimeout(timer.current);};
  },[adminKey,refresh]);

  const agentName=(id:string|null) => data.agents.find(a=>a.agent_id===id)?.name||'Unattributed';
  const openTrace=async(id:string)=>{setSummary(null);try{setDrawer({kind:'timeline',value:await api<Timeline>(adminKey,`/admin/decisions/${id}/timeline`)});}catch(e){setError(e instanceof Error?e.message:'Trace unavailable');}};
  const openIncident=async(id:string)=>{setSummary(null);try{setDrawer({kind:'incident',value:await api<IncidentDetail>(adminKey,`/admin/incidents/${id}`)});}catch(e){setError(e instanceof Error?e.message:'Incident unavailable');}};
  const openEvent=(e:Event)=>{setSummary(null);setDrawer({kind:'event',value:e});};
  const act=async(path:string,body:unknown,message:string)=>{setBusy(true);setNotice('');setError('');try{await post(adminKey,path,body);setNotice(message);await refresh();return true;}catch(e){setError(e instanceof Error?e.message:'Operation failed');return false;}finally{setBusy(false);}};
  const approve=async(p:Pending)=>{if(await act(`/admin/decisions/${p.decision_id}/approve`,{action_fingerprint:p.action_fingerprint},'Approval recorded. The agent must retry the same request.')){await openTrace(p.decision_id);}};
  const reject=async(p:Pending)=>{if(await act(`/admin/decisions/${p.decision_id}/reject`,{action_fingerprint:p.action_fingerprint},'Action rejected. No tool execution was authorized.')){await openTrace(p.decision_id);}};
  const changeSession=async(s:Session)=>{const next=s.status==='frozen'?'active':'frozen';await act(`/admin/sessions/${s.session_id}/state`,{state:next},`${s.agent_name} session ${next==='frozen'?'frozen':'resumed'}.`);};
  const summarize=async(i:IncidentDetail,external=false)=>{setBusy(true);try{setSummary(await post<Summary>(adminKey,`/admin/incidents/${i.incident_id}/summary`,{external}));}catch(e){setError(e instanceof Error?e.message:'Summary failed');}finally{setBusy(false);}};
  const visibleEvents=data.events.filter(e=>!filter||JSON.stringify(e).toLowerCase().includes(filter.toLowerCase()));
  const openCount=data.incidents.filter(i=>i.status!=='resolved').length;
  const waitingCount=data.pending.filter(p=>!p.active_approval_id).length;
  const selectTab=(t:Tab)=>{setTab(t);setFilter('');setDrawer(null);setNotice('');};

  return <div className="app-shell">
    <aside className="sidebar"><div className="brand"><div className="brand-mark"><span/></div><div><strong>Agent Runtime</strong><small>SECURITY OPERATIONS</small></div></div>
      <div className="nav-label">WORKSPACE</div><nav aria-label="Security console">{tabs.map((t,index)=><button key={t} data-testid={`nav-${t.toLowerCase()}`} className={`nav-item ${tab===t?'selected':''}`} onClick={()=>selectTab(t)}><span className={`nav-icon icon-${index}`}>{['◈','▣','≋','◉','✓','↗'][index]}</span>{t}{t==='Approvals'&&waitingCount>0&&<span className="nav-count">{waitingCount}</span>}{t==='Incidents'&&openCount>0&&<span className="nav-count">{openCount}</span>}</button>)}</nav>
      <div className="sidebar-bottom"><div className="health-line"><span className={`status-dot ${status==='live'?'on':''}`}/>{status==='live'?'Event stream connected':'Event stream connecting'}</div><small>Local security workspace</small><button className="signout" onClick={logout}>Sign out ↗</button></div>
    </aside>
    <main className="workspace"><header className="topbar"><div><span className="crumb">SECURITY CONSOLE / {tab.toUpperCase()}</span><h1>{tab==='Overview'?'Runtime security':tab}</h1></div><div className="top-actions"><span className="mode"><span className="status-dot on"/>{data.health?.mode==='external_enabled'?'Configured upstream':'Offline fixture'}</span><button className="secondary" onClick={()=>void refresh()}>↻ Refresh</button></div></header>
      {error&&<div className="banner error" role="alert">{error}<button onClick={()=>setError('')}>Dismiss</button></div>}{notice&&<div className="banner success" role="status">{notice}<button onClick={()=>setNotice('')}>Dismiss</button></div>}
      {!loaded&&<div className="panel empty" role="status">Loading security records…</div>}
      {loaded&&tab==='Overview'&&<><p className="page-description">Observe agent activity, enforce runtime policy, and investigate confirmed outcomes.</p><div className="metrics"><Metric label="REGISTERED AGENTS" value={data.agents.length} sub="Configured integrations"/><Metric label="ACTIVE SESSIONS" value={data.sessions.filter(s=>s.status==='active').length} sub="Server-owned session context" tone="teal"/><Metric label="OPEN INCIDENTS" value={openCount} sub="Evidence-linked reviews" tone="amber"/><Metric label="AWAITING APPROVAL" value={waitingCount} sub="Exact action review" tone="violet"/></div>
        <div className="overview-grid"><Panel title="Recent security events" subtitle="Durable, redacted audit journal" action={<button className="quiet" onClick={()=>selectTab('Events')}>All events →</button>}><EventTable events={data.events.slice(0,8)} compact onOpen={openEvent} onTrace={openTrace}/></Panel><Panel title="Incident queue" subtitle="Risk and confidence are separate" action={<button className="quiet" onClick={()=>selectTab('Incidents')}>View all →</button>}><IncidentList incidents={data.incidents.slice(0,5)} onOpen={openIncident}/></Panel></div>
        <Panel title="Decision-to-outcome traces" subtitle="Policy authorization and observed execution are recorded independently" action={<button className="quiet" onClick={()=>selectTab('Decisions')}>All traces →</button>}><DecisionTable decisions={data.decisions.slice(0,8)} onTrace={openTrace}/></Panel></>}
      {tab==='Agents'&&<><Panel title="Agent registry" subtitle="Configured integrations and independently observed gateway activity"><div className="table-scroll"><table><thead><tr><th>Agent</th><th>Framework</th><th>Configured integrations</th><th>Observed paths</th><th>Policy</th><th>Status</th></tr></thead><tbody>{data.agents.map(a=><tr key={a.agent_id}><td><strong>{a.name}</strong><div><code>{short(a.agent_id)}</code></div></td><td>{a.framework}</td><td><div className="chip-row">{a.integrations.map(i=><span className="chip" key={i}>{label(i)}</span>)}</div></td><td><div className="chip-row">{a.observed_paths.map(i=><span className="chip" key={i}>{label(i)}</span>)}</div></td><td>v{a.policy_version}</td><td><Badge value={a.status}/></td></tr>)}</tbody></table></div>{!data.agents.length&&<Empty>No registered agents. Run the documented demo or register through the admin API.</Empty>}</Panel>
        <Panel title="Sessions" subtitle="Scoped budget, risk, and containment controls"><div className="table-scroll"><table><thead><tr><th>Session / task</th><th>State</th><th>Budget credits</th><th>Risk / confidence</th><th>Response</th></tr></thead><tbody>{data.sessions.map(s=><tr key={s.session_id}><td><strong>{s.agent_name}</strong><div className="small muted-text">{s.approved_task} · <code>{short(s.session_id)}</code></div></td><td><Badge value={s.status}/></td><td><div className="budget"><span>{s.budget_used.toLocaleString()} / {s.budget_limit.toLocaleString()}</span><div className="bar"><span style={{width:`${Math.min(100,s.budget_used/s.budget_limit*100)}%`}}/></div></div></td><td>{s.risk_score} / {percent(s.confidence)}</td><td><button disabled={busy||s.status==='closed'} className={s.status==='frozen'?'secondary':'danger-outline'} onClick={()=>void changeSession(s)}>{s.status==='frozen'?'Resume session':'Freeze session'}</button></td></tr>)}</tbody></table></div>{!data.sessions.length&&<Empty>No active session records.</Empty>}</Panel></>}
      {tab==='Events'&&<Panel title="Security event journal" subtitle={`${visibleEvents.length} of ${data.events.length} recent events`} action={<input className="search" aria-label="Filter events" placeholder="Filter by event, ID, or reason" value={filter} onChange={e=>setFilter(e.target.value)}/>}><EventTable events={visibleEvents} onOpen={openEvent} onTrace={openTrace}/></Panel>}
      {tab==='Incidents'&&<Panel title="Security reviews" subtitle="Correlated evidence within bounded time windows"><IncidentList incidents={data.incidents} onOpen={openIncident}/></Panel>}
      {tab==='Approvals'&&<Panel title="Pending action reviews" subtitle="Approval authorizes only the displayed action, session and policy version.">{!data.pending.length?<Empty>No pending actions.</Empty>:<div className="approval-grid">{data.pending.map(p=><article className="approval-card" data-testid="pending-approval" key={p.decision_id}><div className="split"><Badge value={p.active_approval_id?'approved':'REQUIRE_APPROVAL'}/><span className="small muted-text">Policy v{p.policy_version}</span></div><h3>{label(p.name)}</h3><p>{p.agent_name} · {p.target}</p><dl><dt>Session</dt><dd><code>{p.session_id}</code></dd><dt>Request</dt><dd><code>{p.request_id}</code></dd><dt>Exact parameters</dt><dd><pre>{JSON.stringify(p.arguments,null,2)}</pre></dd></dl><div className="card-actions"><button className="primary" data-testid="approve-action" disabled={busy||!!p.active_approval_id} onClick={()=>void approve(p)}>{p.active_approval_id?'Awaiting retry':'Approve exact action'}</button><button className="danger-outline" disabled={busy} onClick={()=>void reject(p)}>Reject</button><button className="quiet" onClick={()=>void openTrace(p.decision_id)}>Trace →</button></div></article>)}</div>}</Panel>}
      {tab==='Decisions'&&<Panel title="Policy and execution history" subtitle="A permitted decision alone does not establish execution"><DecisionTable decisions={data.decisions} onTrace={openTrace}/></Panel>}
      <footer>Agent Runtime SOC · local MVP · event coverage depends on the configured adapters</footer>
    </main>
    {drawer&&<div className="drawer-layer"><button className="drawer-backdrop" aria-label="Close details" onClick={()=>setDrawer(null)}/><aside className="drawer" role="dialog" aria-label="Evidence details"><div className="drawer-top"><span className="eyebrow">EVIDENCE WORKSPACE</span><button className="secondary" onClick={()=>setDrawer(null)}>Close ×</button></div>
      {drawer.kind==='timeline'&&<div data-testid="decision-timeline"><h2>{label(drawer.value.decision.name)}</h2><p className="muted-text">{agentName(drawer.value.decision.agent_id)} · {drawer.value.decision.target}</p><div className="split"><Badge value={drawer.value.decision.decision}/><Badge value={drawer.value.outcome?.status||drawer.value.decision.state}/></div>
        <dl className="detail-list"><dt>Request ID</dt><dd><code>{drawer.value.decision.request_id}</code></dd><dt>Decision ID</dt><dd><code>{drawer.value.decision.decision_id}</code></dd><dt>Session ID</dt><dd><code>{drawer.value.decision.session_id}</code></dd><dt>Task ID</dt><dd><code>{drawer.value.decision.task_id}</code></dd><dt>Policy version</dt><dd>{drawer.value.decision.policy_version}</dd><dt>Budget reserved</dt><dd>{drawer.value.decision.cost_units} credits</dd><dt>Confirmed mock executions</dt><dd data-testid="execution-count">{drawer.value.confirmed_mock_executions??'Not applicable'}</dd><dt>Review parameters</dt><dd><pre>{JSON.stringify(drawer.value.decision.arguments,null,2)}</pre></dd></dl>
        <h3>Authorization and execution timeline</h3><div className="trace-list">{drawer.value.events.map(e=><div className="trace-step" key={e.event_id}><div className="trace-node"/><div><strong>{label(e.event_type)}</strong><small>{timestamp(e.occurred_at)}</small><p>{e.reason_code?label(e.reason_code):typeof e.details.approval_id==='string'?`Approval ${short(e.details.approval_id)}`:'Recorded'}</p><code>{e.event_id}</code></div></div>)}</div>
        <h3>Approvals</h3>{drawer.value.approvals.length?drawer.value.approvals.map(a=><div className="detail-card" key={a.approval_id}><code>{a.approval_id}</code><p>{a.consumed_at?`Consumed ${timestamp(a.consumed_at)}`:`Expires ${timestamp(a.expires_at)}`}</p></div>):<p className="muted-text">No approval recorded.</p>}
        <h3>Observed outcome</h3>{drawer.value.outcome?<div className="detail-card" data-testid="observed-outcome"><Badge value={drawer.value.outcome.status}/><p>{label(drawer.value.outcome.reason_code)} · {drawer.value.outcome.duration_ms} ms</p><p>{drawer.value.outcome.output_bytes} output bytes · {label(drawer.value.outcome.dlp_signal)}</p><p>Usage: {label(drawer.value.outcome.usage_source)}{drawer.value.outcome.input_tokens!==null?` · ${drawer.value.outcome.input_tokens} input / ${drawer.value.outcome.output_tokens??'—'} output tokens`:''}</p></div>:<p className="muted-text">No outcome has been recorded for this decision.</p>}<button className="secondary" onClick={()=>void openTrace(drawer.value.decision.decision_id)}>Refresh trace</button>
      </div>}
      {drawer.kind==='event'&&<><h2>{label(drawer.value.event_type)}</h2><p className="muted-text">{timestamp(drawer.value.occurred_at)} · {label(drawer.value.source)}</p><p><code>{drawer.value.event_id}</code></p>{drawer.value.decision_id&&<button className="secondary" onClick={()=>void openTrace(drawer.value.decision_id!)}>Open linked decision</button>}<pre className="payload">{JSON.stringify(drawer.value,null,2)}</pre></>}
      {drawer.kind==='incident'&&<><h2>Incident review</h2><p className="muted-text">{drawer.value.agent_name||'Unattributed activity'} · <code>{drawer.value.incident_id}</code></p><div className="incident-stats"><Metric label="RISK" value={drawer.value.risk_score} sub="Heuristic score"/><Metric label="CONFIDENCE" value={Math.round(drawer.value.confidence*100)} sub="Percent, signal certainty"/></div><div className="split"><Badge value={drawer.value.status}/><Badge value={drawer.value.response_policy}/></div><div className="card-actions"><button className="secondary" disabled={busy} onClick={async()=>{if(await act(`/admin/incidents/${drawer.value.incident_id}/status`,{status:'acknowledged'},'Incident acknowledged.'))await openIncident(drawer.value.incident_id);}}>Acknowledge</button><button className="secondary" disabled={busy} onClick={async()=>{if(await act(`/admin/incidents/${drawer.value.incident_id}/status`,{status:'resolved'},'Incident resolved.'))await openIncident(drawer.value.incident_id);}}>Resolve</button></div>
        <h3>Linked evidence</h3>{drawer.value.evidence.map(e=><div className="detail-card" key={e.event.event_id}><strong>{label(e.signal)}</strong><p>{e.explanation}</p><p>{e.contribution} risk points · {percent(e.confidence)} confidence</p><button className="text-button mono" onClick={()=>openEvent({...e.event,seq:e.seq})}>{e.event.event_id}</button>{e.event.decision_id&&<button className="quiet" onClick={()=>void openTrace(e.event.decision_id!)}>Trace</button>}</div>)}
        <h3>Evidence analyst</h3><div className="card-actions"><button className="primary" disabled={busy} onClick={()=>void summarize(drawer.value)}>Summarize evidence</button>{data.health?.external_analyst&&<button className="secondary" disabled={busy} onClick={()=>void summarize(drawer.value,true)}>External AI summary</button>}</div>{summary&&<div className="detail-card analyst-result"><Badge value={summary.source}/><p>{summary.summary}</p><p className="muted-text">{summary.uncertainty}</p><h4>Event citations</h4>{summary.citations.map(id=><code key={id} className="citation">{id}</code>)}</div>}
      </>}
    </aside></div>}
  </div>;
}

function App(){const [key,setKey]=useState<string|null>(null);return key?<Console adminKey={key} logout={()=>setKey(null)}/>:<Login onLogin={setKey}/>;}
createRoot(document.getElementById('root')!).render(<App/>);
