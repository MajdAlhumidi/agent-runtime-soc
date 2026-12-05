import {useCallback,useEffect,useRef,useState} from 'react';
import {api,post,label,short,RequestError} from './api';
import type {OperatorIdentity} from './api';
import {Brand,Icon} from './icons';
import type {IconName} from './icons';
import {Badge,Empty,Panel} from './ui';
import {PostureView,GovernanceView,IdentityView,InventoryView,ShadowReportView} from './security';
import {Overview} from './overview';
import {AgentsView,ApprovalsView,DecisionsView,EventsView,IncidentsView} from './views';
import {EvidenceDrawer} from './evidence';
import type {Agent,Session,EventRecord,Pending,Incident,IncidentDetail,Decision,Timeline,Summary,Health,ConsoleData,Tab,Drawer,CircuitSnapshot} from './types';

const EMPTY:ConsoleData={breakers:{server_time:0,items:[]},agents:[],sessions:[],events:[],pending:[],incidents:[],decisions:[],health:null,me:null};
const GROUPS:{name:string;items:{tab:Tab;icon:IconName}[]}[]=[
  {name:'Operations',items:[{tab:'Overview',icon:'overview'},{tab:'Events',icon:'events'},{tab:'Incidents',icon:'incident'},{tab:'Decisions',icon:'decisions'}]},
  {name:'Protection',items:[{tab:'Agents',icon:'agent'},{tab:'Inventory',icon:'server'},{tab:'Security Posture',icon:'shield'},{tab:'Approvals',icon:'approval'},{tab:'Shadow Report',icon:'scope'}]},
  {name:'Administration',items:[{tab:'Governance',icon:'governance'},{tab:'Identity',icon:'identity'}]},
];
const PAGES:Record<Tab,{title:string;description:string;group:string;icon:IconName}>={
  Overview:{title:'Operations overview',description:'Monitor agent activity, policy decisions, execution evidence and the review queue.',group:'Operations',icon:'overview'},
  Events:{title:'Security events',description:'Investigate the durable, redacted security journal across connected agents.',group:'Operations',icon:'events'},
  Incidents:{title:'Incident management',description:'Prioritize evidence-linked cases and review documented security signals.',group:'Operations',icon:'incident'},
  Decisions:{title:'Decisions & outcomes',description:'Trace authorization decisions to independently recorded execution outcomes.',group:'Operations',icon:'decisions'},
  Agents:{title:'Agents & sessions',description:'Inspect the agent registry, protected paths, budgets and scoped session controls.',group:'Protection',icon:'agent'},
  Inventory:{title:'Agent inventory & risk tiers',description:'Track agent ownership, effective capabilities, lifecycle, and unmanaged activity.',group:'Protection',icon:'server'},
  'Security Posture':{title:'Security posture',description:'Assess the seven defensive control pillars against observed evidence and residual risk.',group:'Protection',icon:'shield'},
  Approvals:{title:'Action approvals',description:'Review exact pending operations before authorizing execution.',group:'Protection',icon:'approval'},
  'Shadow Report':{title:'Shadow report',description:'Compare recorded candidate policy evaluations with live authorization decisions.',group:'Protection',icon:'scope'},
  Governance:{title:'Policy governance',description:'Manage versioned runtime policies and independently reviewed changes.',group:'Administration',icon:'governance'},
  Identity:{title:'Identity & access',description:'Manage role-scoped operator access and agent key lifecycle.',group:'Administration',icon:'identity'},
};

function Sidebar({tab,onNavigate,open,onClose,logout,me,health,status,incidents,approvals}:{tab:Tab;onNavigate:(tab:Tab)=>void;open:boolean;onClose:()=>void;logout:()=>void;me:OperatorIdentity|null;health:Health|null;status:string;incidents:number;approvals:number}) {
  return <><div className={`nav-scrim ${open?'visible':''}`} onClick={onClose} aria-hidden="true"/><aside className={`sidebar ${open?'mobile-open':''}`} id="security-navigation"><div className="sidebar-brand"><Brand/><button className="icon-button mobile-close" aria-label="Close navigation" onClick={onClose}><Icon name="close"/></button></div>
    <div className="workspace-context"><span className="workspace-context-icon"><Icon name="server" size={19}/></span><div><strong>Local workspace</strong><small>Agent security control plane</small></div><span className="scope-indicator" title="Local instance"/></div>
    <nav aria-label="Security console">{GROUPS.map(group=><div className="nav-group" key={group.name}><p className="nav-label">{group.name}</p>{group.items.map(({tab:item,icon})=>{const count=item==='Incidents'?incidents:item==='Approvals'?approvals:0;return <button key={item} data-testid={`nav-${item.toLowerCase().replaceAll(' ','-')}`} aria-current={item===tab?'page':undefined} className={`nav-item ${item===tab?'selected':''}`} onClick={()=>onNavigate(item)}><Icon name={icon} size={19} className="nav-icon"/><span>{item}</span>{count>0&&<span className={`nav-count ${item==='Approvals'?'violet-count':''}`}>{count}</span>}</button>;})}</div>)}</nav>
    <div className="sidebar-bottom"><div className="system-tile"><div className="system-tile-head"><span className={`status-dot ${status==='live'?'on':'waiting'}`}/><span>{status==='live'?'Event stream connected':status==='reconnecting'?'Event stream reconnecting':'Event stream connecting'}</span></div><div className="system-tile-sub"><span>{health?.status==='degraded'?'Audit attention required':'Local SOC instance'}</span><code>v{health?.release||'—'}</code></div></div>
      <div className="operator-card">
        <span className="operator-avatar"><Icon name="user" size={19}/></span>
        <div>
          <strong>{me?.bootstrap ? 'Local owner' : me ? `${label(me.role)} operator` : 'Operator'}</strong>
          {me?.bootstrap ? <span className="bootstrap-indicator">
            <span className="bootstrap-pill" data-testid="bootstrap-credential" tabIndex={0} aria-describedby="bootstrap-guidance">
              <span className="status-dot waiting" aria-hidden="true"/>Bootstrap credential
            </span>
            <span id="bootstrap-guidance" className="bootstrap-tooltip" role="tooltip">Provision named operator keys. Rotate this bootstrap key and reserve it for production recovery.</span>
          </span> : <small>{me ? `ID ${short(me.operator_id)}` : 'Authenticating…'}</small>}
        </div>
        <button className="icon-button signout" title="Sign out" aria-label="Sign out" onClick={logout}><Icon name="logout" size={19}/></button>
      </div></div>
  </aside></>;
}

export function Console({adminKey,logout}:{adminKey:string;logout:()=>void}) {
  const [data,setData]=useState<ConsoleData>(EMPTY),[tab,setTab]=useState<Tab>('Overview'),[status,setStatus]=useState('connecting');
  const [loaded,setLoaded]=useState(false),[lastSync,setLastSync]=useState(0),[refreshing,setRefreshing]=useState(false),[syncError,setSyncError]=useState('');
  const [error,setError]=useState(''),[notice,setNotice]=useState(''),[busy,setBusy]=useState(false),[navOpen,setNavOpen]=useState(false);
  const [drawer,setDrawer]=useState<Drawer|null>(null),[summary,setSummary]=useState<Summary|null>(null),[detailFault,setDetailFault]=useState('');
  const cursor=useRef(0),timer=useRef<number|undefined>(undefined),alive=useRef(true),busyRef=useRef(false);
  const drawerRef=useRef<Drawer|null>(null),refreshSequence=useRef(0),detailSequence=useRef(0),menuRef=useRef<HTMLButtonElement>(null),returnFocus=useRef<HTMLElement|null>(null);
  const updateDrawer=useCallback((value:Drawer|null)=>{drawerRef.current=value;setDrawer(value);},[]);
  const closeDrawer=useCallback(()=>{detailSequence.current++;updateDrawer(null);setSummary(null);setDetailFault('');},[updateDrawer]);
  const report=useCallback((failure:unknown,fallback='Operation unavailable')=>{if(failure instanceof RequestError&&failure.status===401)logout();else setError(failure instanceof Error?failure.message:fallback);},[logout]);
  const rememberFocus=()=>{if(!drawerRef.current&&document.activeElement instanceof HTMLElement)returnFocus.current=document.activeElement;};

  const refresh=useCallback(async()=>{
    const sequence=++refreshSequence.current;setRefreshing(true);
    try {
      const [agents,sessions,events,pending,incidents,decisions,health,me,breakers]=await Promise.all([
        api<Agent[]>(adminKey,'/admin/agents'),api<Session[]>(adminKey,'/admin/sessions'),api<EventRecord[]>(adminKey,'/admin/events?limit=250'),api<Pending[]>(adminKey,'/admin/approvals/pending'),api<Incident[]>(adminKey,'/admin/incidents'),api<Decision[]>(adminKey,'/admin/decisions'),api<Health>(adminKey,'/health'),api<OperatorIdentity>(adminKey,'/admin/me'),api<CircuitSnapshot>(adminKey,'/admin/circuit-breakers')]);
      if(!alive.current||sequence!==refreshSequence.current)return;
      setData({agents,sessions,events,pending,incidents,decisions,health,me,breakers});setLoaded(true);setLastSync(Date.now());setSyncError('');
      const selected=drawerRef.current,selection=detailSequence.current;
      if(selected?.kind==='timeline'||selected?.kind==='incident') {
        try {
          const latest:Drawer=selected.kind==='timeline'?{kind:'timeline',value:await api<Timeline>(adminKey,`/admin/decisions/${selected.value.decision.decision_id}/timeline`)}:{kind:'incident',value:await api<IncidentDetail>(adminKey,`/admin/incidents/${selected.value.incident_id}`)};
          if(alive.current&&sequence===refreshSequence.current&&selection===detailSequence.current){updateDrawer(latest);setDetailFault('');}
        } catch(e){if(alive.current&&sequence===refreshSequence.current&&selection===detailSequence.current){if(e instanceof RequestError&&e.status===401)logout();else setDetailFault('Evidence refresh unavailable. Linked details may be stale; retry the trace or refresh.');}}
      }
    } catch(e){if(alive.current&&sequence===refreshSequence.current){if(e instanceof RequestError&&e.status===401)logout();else setSyncError(e instanceof Error?e.message:'Refresh failed');}}
    finally{if(alive.current&&sequence===refreshSequence.current)setRefreshing(false);}
  },[adminKey,logout,report,updateDrawer]);

  useEffect(()=>{alive.current=true;void refresh();const poll=window.setInterval(()=>void refresh(),30000);return()=>{alive.current=false;window.clearInterval(poll);};},[refresh]);
  useEffect(()=>{
    const controller=new AbortController();let stopped=false;
    const scheduleRefresh=()=>{if(timer.current===undefined)timer.current=window.setTimeout(()=>{timer.current=undefined;void refresh();},300);};
    async function connect(){
      while(!stopped){
        try{
          const response=await fetch(`/admin/stream?after=${cursor.current}`,{headers:{Authorization:`Bearer ${adminKey}`},signal:controller.signal,cache:'no-store'});
          if(response.status===401){logout();return;}
          if(!response.ok||!response.body)throw new Error('Stream unavailable');
          if(stopped)return;
          setStatus('live');const reader=response.body.getReader(),decoder=new TextDecoder();let buffer='';
          try{
            while(!stopped){
              const part=await reader.read();if(part.done)break;buffer+=decoder.decode(part.value,{stream:true});let index:number;
              while((index=buffer.indexOf('\n\n'))>=0){const frame=buffer.slice(0,index);buffer=buffer.slice(index+2);const line=frame.split('\n').find(row=>row.startsWith('data: '));if(!line)continue;
                try{const event=JSON.parse(line.slice(6)) as EventRecord & {status?:string};if(event.status==='authorization_expired'){logout();return;}if(event.status==='unavailable'){setStatus('reconnecting');scheduleRefresh();continue;}if(typeof event.seq==='number'){cursor.current=Math.max(cursor.current,event.seq);scheduleRefresh();}}catch{/* ignore malformed frames */}
              }
            }
          }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
        }catch{/* reconnect after a bounded interruption */}
        if(!stopped){setStatus('reconnecting');await new Promise(resolve=>window.setTimeout(resolve,1000));}
      }
    }
    void connect();return()=>{stopped=true;controller.abort();if(timer.current!==undefined)window.clearTimeout(timer.current);timer.current=undefined;};
  },[adminKey,logout,refresh]);

  const openTrace=async(id:string)=>{rememberFocus();const request=++detailSequence.current;setSummary(null);try{const value=await api<Timeline>(adminKey,`/admin/decisions/${id}/timeline`);if(alive.current&&request===detailSequence.current){setDetailFault('');updateDrawer({kind:'timeline',value});}}catch(e){if(request===detailSequence.current)report(e,'Trace unavailable');}};
  const openIncident=async(id:string)=>{rememberFocus();const request=++detailSequence.current;setSummary(null);try{const value=await api<IncidentDetail>(adminKey,`/admin/incidents/${id}`);if(alive.current&&request===detailSequence.current){setDetailFault('');updateDrawer({kind:'incident',value});}}catch(e){if(request===detailSequence.current)report(e,'Incident unavailable');}};
  const openEvent=(event:EventRecord)=>{rememberFocus();detailSequence.current++;setSummary(null);setDetailFault('');updateDrawer({kind:'event',value:event});};
  const openEventId=async(id:string)=>{rememberFocus();const request=++detailSequence.current;try{const value=await api<EventRecord>(adminKey,`/admin/events/${id}`);if(alive.current&&request===detailSequence.current){setSummary(null);setDetailFault('');updateDrawer({kind:'event',value});}}catch(e){if(request===detailSequence.current)report(e,'Event unavailable');}};
  const act=async(path:string,body:unknown,message:string)=>{if(busyRef.current)return false;busyRef.current=true;setBusy(true);setNotice('');setError('');try{await post(adminKey,path,body);setNotice(message);await refresh();return true;}catch(e){report(e,'Operation failed');return false;}finally{busyRef.current=false;setBusy(false);}};
  const approve=async(p:Pending)=>{if(await act(`/admin/decisions/${p.decision_id}/approve`,{action_fingerprint:p.action_fingerprint},'Approval recorded. The agent must retry the same request.'))await openTrace(p.decision_id);};
  const reject=async(p:Pending)=>{if(await act(`/admin/decisions/${p.decision_id}/reject`,{action_fingerprint:p.action_fingerprint},'Action rejected. No tool execution was authorized.'))await openTrace(p.decision_id);};
  const changeSession=async(s:Session)=>{const next=s.status==='frozen'?'active':'frozen';await act(`/admin/sessions/${s.session_id}/state`,{state:next},`${s.agent_name} ${next==='frozen'?'session frozen':'session freeze cleared'}.`);};
  const changeIncident=async(id:string,next:string)=>{await act(`/admin/incidents/${id}/status`,{status:next},`Incident ${next}.`);};
  const summarize=async(i:IncidentDetail,external=false)=>{if(busyRef.current)return;busyRef.current=true;setBusy(true);try{const value=await post<Summary>(adminKey,`/admin/incidents/${i.incident_id}/summary`,{external});if(drawerRef.current?.kind==='incident'&&drawerRef.current.value.incident_id===i.incident_id)setSummary(value);}catch(e){report(e,'Summary failed');}finally{busyRef.current=false;setBusy(false);}};
  const setNavigation=useCallback((open:boolean)=>{setNavOpen(open);if(!open)window.requestAnimationFrame(()=>menuRef.current?.focus());},[]);
  useEffect(()=>{const wide=window.matchMedia('(min-width:901px)');const resize=()=>{if(wide.matches)setNavOpen(false);};wide.addEventListener('change',resize);return()=>wide.removeEventListener('change',resize);},[]);
  useEffect(()=>{if(!navOpen)return;const nav=document.getElementById('security-navigation');nav?.querySelector<HTMLElement>('button[aria-current="page"]')?.focus();const key=(e:KeyboardEvent)=>{if(e.key==='Escape'){setNavigation(false);return;}if(e.key==='Tab'){const items=Array.from(nav?.querySelectorAll<HTMLButtonElement>('button:not([disabled])')||[]).filter(el=>el.getClientRects().length);const first=items[0],last=items[items.length-1];if(first&&last){if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus();}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus();}}}};document.addEventListener('keydown',key);return()=>document.removeEventListener('keydown',key);},[navOpen,setNavigation]);
  const navigate=(destination:Tab)=>{setTab(destination);setNavOpen(false);closeDrawer();setNotice('');setError('');window.scrollTo({top:0});if(navOpen)window.requestAnimationFrame(()=>document.getElementById('main-content')?.focus());};
  const canRespond=!!data.me?.capabilities.includes('respond'),canTriage=!!data.me?.capabilities.includes('triage'),canAnalyze=!!data.me?.capabilities.includes('analyze');
  const openCount=data.incidents.filter(i=>i.status!=='resolved').length,waitingCount=data.pending.filter(p=>!p.active_approval_id).length;
  const securityProps=data.me?{adminKey,me:data.me,agents:data.agents,revision:lastSync,onNotice:setNotice,onError:setError,onRefresh:refresh,onExpired:logout}:null;
  const page=PAGES[tab];
  const detailNotice=notice&&drawer;

  return <>
    <div className="app-shell" inert={drawer?true:undefined}>
      <Sidebar tab={tab} onNavigate={navigate} open={navOpen} onClose={()=>setNavigation(false)} logout={logout} me={data.me} health={data.health} status={status} incidents={openCount} approvals={waitingCount}/>
      <div className="main-shell" inert={navOpen?true:undefined}>
        <header className="topbar"><div className="breadcrumb"><button ref={menuRef} className="icon-button menu-toggle" aria-label="Open navigation" aria-controls="security-navigation" aria-expanded={navOpen} onClick={()=>setNavigation(!navOpen)}><Icon name="menu" size={22}/></button><span className="breadcrumb-root">Workspace</span><Icon name="chevron" size={13}/><span className="breadcrumb-group">{page.group}</span><Icon name="chevron" size={13}/><strong>{tab}</strong></div><div className="top-actions"><span className={`live-indicator ${status==='live'?'is-live':''}`}><span className={`status-dot ${status==='live'?'on':'waiting'}`}/>{status==='live'?'Live telemetry':'Reconnecting'}</span>{data.health?.status==='degraded'&&<Badge value="needs_attention"/>}<span className="mode" title="Configured model inference mode"><Icon name="server" size={15}/>{data.health?.mode==='external_enabled'?'Configured upstream':'Offline fixture'}</span><button className="secondary refresh-button" onClick={()=>void refresh()} disabled={refreshing} aria-label="Refresh dashboard"><Icon name="refresh" size={16} className={refreshing?'spin':''}/><span>{refreshing?'Refreshing':'Refresh'}</span></button>{data.me&&<span className="top-role" title={`Signed in as ${data.me.role}`}><Icon name="user" size={16}/><span>{label(data.me.role)}</span></span>}</div></header>
        <main className="workspace" id="main-content" tabIndex={-1}><div className="page-heading"><div className="page-heading-main"><span className="eyebrow"><Icon name={page.icon} size={14}/> {page.group.toUpperCase()}</span><h1>{page.title}</h1><p>{page.description}</p></div><div className="snapshot-meta"><span><Icon name="clock" size={14}/> {lastSync?`Updated ${new Date(lastSync).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit',second:'2-digit'})}`:'Awaiting snapshot'}</span><small>{syncError?'Last snapshot · refresh failed':status==='live'?'Authenticated local event stream':'Reconnecting to event stream'}</small></div></div>
          {syncError&&<div className="banner warning" role="alert"><Icon name="incident" size={18}/><div><strong>Security data may be stale.</strong> {syncError}</div><button className="quiet" onClick={()=>void refresh()}>Retry</button></div>}
          {data.health?.status==='degraded'&&<div className="banner error" role="alert"><Icon name="incident" size={18}/><div><strong>Journal integrity requires attention.</strong> Protected writes may be blocked; verify the journal in Security Posture.</div><button className="quiet" onClick={()=>navigate('Security Posture')}>Review</button></div>}
          {error&&!drawer&&<div className="banner error" role="alert"><Icon name="incident" size={18}/><div>{error}</div><button className="quiet" onClick={()=>setError('')}>Dismiss</button></div>}
          {notice&&!detailNotice&&<div className="banner success" role="status"><Icon name="check" size={18}/><div>{notice}</div><button className="quiet" onClick={()=>setNotice('')}>Dismiss</button></div>}
          {!loaded?<><div className="metrics skeleton-metrics" aria-hidden="true">{[0,1,2,3].map(index=><div className="skeleton-card" key={index}><div/><span/></div>)}</div><Panel title={syncError?'Security records unavailable':'Loading security records'}><Empty icon="server">{syncError?'The service did not return a complete snapshot. Refresh to reconnect.':'Synchronizing the authenticated runtime workspace…'}</Empty></Panel></>:<>
            {tab==='Overview'&&<Overview data={data} snapshot={(lastSync||Date.now())/1000} onNavigate={navigate} onEvent={openEvent} onTrace={id=>void openTrace(id)} onIncident={id=>void openIncident(id)}/>}
            {tab==='Events'&&<EventsView events={data.events} agents={data.agents} adminKey={adminKey} onOpen={openEvent} onTrace={id=>void openTrace(id)} onError={report}/>}
            {tab==='Agents'&&<AgentsView agents={data.agents} sessions={data.sessions} adminKey={adminKey} canRespond={canRespond} busy={busy} onState={s=>void changeSession(s)} onError={report}
              breakers={data.breakers} onTrace={id=>void openTrace(id)}
              onRelease={(id,justification)=>act('/admin/circuit-breakers/'+id+'/release',{justification},'Circuit breaker released.')}/>}
            {tab==='Decisions'&&<DecisionsView decisions={data.decisions} onTrace={id=>void openTrace(id)}/>}
            {tab==='Incidents'&&<IncidentsView incidents={data.incidents} onOpen={id=>void openIncident(id)}/>}
            {tab==='Approvals'&&<ApprovalsView pending={data.pending} busy={busy} canRespond={canRespond} onApprove={p=>void approve(p)} onReject={p=>void reject(p)} onTrace={id=>void openTrace(id)}/>}
            {securityProps&&tab==='Security Posture'&&<PostureView {...securityProps} onOpenEvent={id=>void openEventId(id)}/>}
            {securityProps&&tab==='Inventory'&&<InventoryView {...securityProps} onOpenEvent={id=>void openEventId(id)}/>}
            {securityProps&&tab==='Governance'&&<GovernanceView {...securityProps}/>}
            {securityProps&&tab==='Shadow Report'&&<ShadowReportView {...securityProps}/>}
            {securityProps&&tab==='Identity'&&<IdentityView {...securityProps}/>}
          </>}
          <footer className="workspace-footer"><span>Agent Runtime SOC · v{data.health?.release||'—'}</span><span>Local workspace · Coverage is limited to protected adapters.</span></footer>
        </main>
      </div>
    </div>
    {drawer&&<EvidenceDrawer drawer={drawer} summary={summary} busy={busy} canTriage={canTriage} canAnalyze={canAnalyze} health={data.health} agentName={id=>data.agents.find(a=>a.agent_id===id)?.name||'Unattributed'} onClose={closeDrawer} onTrace={id=>void openTrace(id)} onEvent={openEvent} onEventId={id=>void openEventId(id)} onStatus={(id,next)=>void changeIncident(id,next)} onSummarize={(i,external)=>void summarize(i,external)} returnFocus={returnFocus.current} error={error||detailFault} notice={notice} onDismissMessage={()=>error?setError(''):detailFault?setDetailFault(''):setNotice('')}/>}
  </>;
}
