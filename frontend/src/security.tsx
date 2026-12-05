import {useEffect, useState} from 'react';
import type {FormEvent} from 'react';
import {api,apiResponse,post,label,short,timestamp,RequestError} from './api';
import type {OperatorIdentity} from './api';
import type {InventoryAgent,InventoryLifecycle,InventoryMetadata,InventoryPage,ShadowGroup,ShadowReport,ShadowReportRow,TaintLabel} from './types';
import {Badge,Empty,Panel,Metric} from './ui';
import {Icon} from './icons';
import type {IconName} from './icons';

type AgentRef={agent_id:string;name:string;framework:string;policy_version:number};
type SharedProps={adminKey:string;me:OperatorIdentity;agents:AgentRef[];revision:number;onNotice:(message:string)=>void;onError:(message:string)=>void;onRefresh:()=>Promise<void>;onExpired:()=>void};
type PolicyValidation={integrity?:string;supported:boolean;errors:string[];warnings:string[];rule_count:number};
type ResponsePolicy={mode:string;effective_mode:string;status:string;version:number;policy_version:number};
type Coverage={id:string;title:string;declared:boolean;enforcement:string;observed_count:number;last_event_id:string|null;status:string};
type PostureAgent=AgentRef & {status:string;policy:PolicyValidation;credentials:{total:number;active:number;expiring:number;revoked:number;expired:number};sessions:{active:number;frozen:number};coverage:Coverage[];response_policy:ResponsePolicy};
type Control={number:number;title:string;status:string;detail:string;next_step:string;evidence_ids:string[]};
type ResponseRecord={response_id:string;agent_id:string;session_id:string;decision_id:string;triggering_event_id:string;event_id:string;executed_at:number;response_version:number};
type Posture={generated_at:number;summary:{registered_agents:number;agents_with_gateway_evidence:number;active_agent_credentials:number;expiring_agent_credentials:number;content_blocks:number;executed_responses:number;active_operator_credentials:number;enabled_response_policies:number};controls:Control[];agents:PostureAgent[];journal:{status:string;event_count:number;baseline_seq:number;last_seq:number;scope:string;writes_blocked:boolean};responses:ResponseRecord[];risks:{id:string;exposure:string;disposition:string;control:string}[];limitations:string[]};
type JournalVerification={status:string;checked_events:number;last_seq:number;baseline_seq:number;head_digest:string;first_inconsistent_seq:number|null;reason_code:string;verified_at:number;writes_blocked:boolean};
type TaintEffect='deny'|'require_approval';
type SequencePredicate={window_seconds:number;steps:string[];effect:TaintEffect}&(
  {predicate:'ordered'}|{predicate:'count';at_least:number}
);
type ParameterPolicy={argument_schema?:Record<string,unknown>;urls?:Record<string,unknown>;regex?:Record<string,unknown>;
  destination?:Record<string,unknown>;rate_limit?:{max_calls:number;window_seconds:number}};
type PolicyRule={kind:string;name:string;targets:string[];tasks:string[];cost_units:number;require_approval:boolean;schema_version:number;
  taint_conditions?:{when_all:TaintLabel[];effect:TaintEffect}[];lethal_trifecta?:TaintEffect;
  sequence_policy?:{schema_version:1;predicates:SequencePredicate[]};parameter_policy?:ParameterPolicy};
type PolicyManifest={schema_version:number;rules:PolicyRule[]};
type PolicyFormat='json'|'yaml';
type PreviewAction='validate'|'diff'|'dry-run';
type PolicyPreview={operation:PreviewAction;active_version:number;candidate_digest:string;validation:PolicyValidation;
  rule_diff?:RuleChange[];observations?:number;results?:{would_allow:number;would_deny:number;would_require_approval:number;unavailable:number}};
const POLICY_FILE_LIMIT=65_536;
type RuleChange={kind:string;name:string;change:string;before:PolicyRule|null;after:PolicyRule|null};
type PolicyVersion={version:number;digest:string;created_at:number;policy:PolicyManifest|null;validation:PolicyValidation};
type PolicyChange={change_id:string;agent_id:string;base_version:number;candidate_digest:string;state:string;created_by:string;reviewed_by:string|null;source_version:number|null;activated_version:number|null;stale:boolean;policy:PolicyManifest;validation:PolicyValidation;rule_diff:RuleChange[]|null;shadowed:boolean};
type ShadowCandidate={change_id:string;candidate_digest:string;effective_version:number;candidate_version:string;selected_at:number};
type History={agent_id:string;active_version:number;versions:PolicyVersion[];changes:PolicyChange[];shadow_candidate:ShadowCandidate|null};
type OperatorCredential={operator_id:string;label:string;role:string;expires_at:number;status:string;allowed_agent_ids?:string[]};
type AgentCredential={key_id:string;expires_at:number;status:string};
type Issued={token:string;id:string;description:string;expires_at:number};

const PILLAR_ICONS:IconName[]=['scope','shield','spark','identity','activity','lock','governance'];
const DLP_CLASSES={api_key:'API keys',bearer_credential:'Bearer credentials',service_token:'Service tokens',
  private_key:'Private keys',payment_card:'Payment cards',iban:'IBANs',email:'Email addresses',phone:'Phone numbers'} as const;
const DLP_ACTIONS={mask:'Mask',block:'Block',require_approval:'Require approval'} as const;
const DLP_PATH='/admin/dlp-policy';
type DlpClass=keyof typeof DLP_CLASSES;
type DlpAction=keyof typeof DLP_ACTIONS;
type DlpPolicy={version:number;actions:Record<DlpClass,DlpAction>};

function errorMessage(error:unknown){return error instanceof Error?error.message:'Operation unavailable';}
function report(props:SharedProps,error:unknown){if(error instanceof RequestError&&error.status===401)props.onExpired();else props.onError(errorMessage(error));}

function useRemote<T>(props:SharedProps,path:string|null, reload=0){
  const [record,setRecord]=useState<{path:string;value:T}|null>(null);const [loading,setLoading]=useState(true);
  const [fault,setFault]=useState<{path:string;message:string}|null>(null);
  useEffect(()=>{
    let active=true;const controller=new AbortController();
    if(!path){setRecord(null);setFault(null);setLoading(false);return;}
    setLoading(true);
    api<T>(props.adminKey,path,{signal:controller.signal}).then(value=>{if(active){setRecord({path,value});setFault(null);}}).catch(error=>{
      if(active){if(error instanceof RequestError&&error.status===401)props.onExpired();else setFault({path,message:errorMessage(error)});}
    }).finally(()=>{if(active)setLoading(false);});
    return()=>{active=false;controller.abort();};
    // Fetch on an authenticated credential, selected resource, or new journal revision.
  },[props.adminKey,path,props.revision,reload]);
  return {data:record?.path===path?record.value:null,loading,failure:fault?.path===path?fault.message:''};
}

function RemoteWarning({failure,onRetry}:{failure:string;onRetry:()=>void}){
  return failure?<div className="banner warning" role="alert"><Icon name="incident" size={17}/><div><strong>Section refresh unavailable.</strong> The last loaded records may be stale. {failure}</div><button className="quiet" onClick={onRetry}>Retry</button></div>:null;
}

function EvidenceLinks({ids,onOpen}:{ids:string[];onOpen:(id:string)=>void}){
  return ids.length?<div className="evidence-links">{ids.map(id=><button key={id} className="evidence-link" onClick={()=>onOpen(id)}><Icon name="link" size={12}/>Event {short(id)}</button>)}</div>:<span className="small muted-text">No matching evidence recorded yet.</span>;
}

const INVENTORY_PATH='/admin/agent-inventory';
type InventoryEditor={agent:InventoryAgent;metadata:InventoryMetadata;lifecycle:InventoryLifecycle};

export function InventoryView(props:SharedProps&{onOpenEvent:(id:string)=>void}){
  const canManage=props.me.capabilities.includes('manage');
  const [after,setAfter]=useState(''),[reload,setReload]=useState(0),[busy,setBusy]=useState(false);
  const [editor,setEditor]=useState<InventoryEditor|null>(null);
  const {data,loading,failure}=useRemote<InventoryPage>(props,`${INVENTORY_PATH}?after=${encodeURIComponent(after)}`.replace(/\?after=$/,''),reload);
  const current=data?.agents.find(agent=>agent.agent_id===editor?.agent.agent_id);
  const stale=!!(current&&editor&&current.revision!==editor.agent.revision);

  async function save(event:FormEvent<HTMLFormElement>){
    event.preventDefault();
    if(!canManage||!editor||busy||stale||failure)return;
    if(editor.lifecycle==='retired'&&!window.confirm('Retire this agent permanently and close its active leases?'))return;
    const {agent,metadata,lifecycle}=editor;
    setBusy(true);
    try{
      await api(props.adminKey,`${INVENTORY_PATH}/${agent.agent_id}`,{method:'PATCH',body:JSON.stringify({
        expected_revision:agent.revision,metadata,...(lifecycle!==agent.lifecycle?{lifecycle}:{}),
      })});
      setEditor(null);setReload(value=>value+1);props.onNotice('Agent inventory updated.');
      await props.onRefresh();
    }catch(error){report(props,error);setReload(value=>value+1);}
    finally{setBusy(false);}
  }

  const updateMetadata=(changes:Partial<InventoryMetadata>)=>setEditor(value=>value&&({...value,metadata:{...value.metadata,...changes}}));
  return <div data-testid="agent-inventory">
    <RemoteWarning failure={failure} onRetry={()=>setReload(value=>value+1)}/>
    <Panel title="Registered agents" icon="agent" action={<>
      {after&&<button className="secondary" disabled={loading||busy} onClick={()=>{setAfter('');setEditor(null);}}>First page</button>}
      {data?.next_after&&<button className="secondary" disabled={loading||busy} onClick={()=>{setAfter(data.next_after??'');setEditor(null);}}>Next page</button>}
    </>}>
      {data?.agents.length?<div className="table-scroll"><table><thead><tr>
        <th>Agent and policy</th><th>Risk tier</th><th>Ownership</th><th>Lifecycle and containment</th>{canManage&&<th>Action</th>}
      </tr></thead><tbody>{data.agents.map(agent=><tr key={agent.agent_id} data-testid="inventory-agent-row">
        <td><strong>{agent.name}</strong><div className="small muted-text">{agent.framework} · Policy v{agent.policy_version}</div>
          <details><summary>Capabilities and usage</summary><div>{agent.capabilities?.join(', ')||'No declared capabilities'}</div>
            {!!agent.mcp_servers?.length&&<div>MCP {agent.mcp_servers.join(', ')}</div>}
            {agent.observed_obo&&<div>Delegated leases observed</div>}
            {!!agent.largest_budget&&<div>Largest lease budget {agent.largest_budget}</div>}
          </details></td>
        <td>{agent.risk?<><Badge value={agent.risk.tier}/><details><summary>Score {agent.risk.score}</summary>
            {agent.risk.factors.map(factor=><div key={factor.code}>{label(factor.code)} +{factor.points}</div>)}
            {agent.risk.minimum_tier!=='low'&&<div>Policy floor {agent.risk.minimum_tier}</div>}
          </details></>:<Badge value="unavailable"/>}</td>
        <td><strong>{agent.metadata?.owner_ref||agent.metadata?.team_ref||'Unassigned'}</strong>
          {agent.metadata?.owner_ref&&agent.metadata.team_ref&&<div>{agent.metadata.team_ref}</div>}
          {agent.metadata&&<div className="small muted-text">{label(agent.metadata.environment)} · {label(agent.metadata.data_sensitivity)}</div>}</td>
        <td><Badge value={agent.lifecycle||'unmanaged'}/>{agent.circuit_breaker_active&&<div>Active circuit breaker</div>}
          {agent.frozen_session&&<div>Frozen lease or conversation</div>}
          {agent.gate_reason&&<div className="warning-text small">{label(agent.gate_reason)}</div>}</td>
        {canManage&&<td>{agent.metadata&&agent.lifecycle&&agent.lifecycle!=='retired'&&
          <button className="secondary" disabled={busy} onClick={()=>setEditor({agent,metadata:agent.metadata!,lifecycle:agent.lifecycle!})}>Edit inventory</button>}</td>}
      </tr>)}</tbody></table></div>:<Empty>{loading?'Loading inventory':'No registered agents on this page.'}</Empty>}
      {editor&&canManage&&<form className="security-body" onSubmit={save} data-testid="inventory-editor">
        <h3>{editor.agent.name}</h3>
        <div className="chip-row">
          <label>Owner reference <input aria-label="Owner reference" maxLength={80} value={editor.metadata.owner_ref??''} onChange={event=>updateMetadata({owner_ref:event.target.value||null})}/></label>
          <label>Team reference <input aria-label="Team reference" maxLength={80} value={editor.metadata.team_ref??''} onChange={event=>updateMetadata({team_ref:event.target.value||null})}/></label>
          <label>Environment <select aria-label="Agent environment" value={editor.metadata.environment} onChange={event=>updateMetadata({environment:event.target.value as InventoryMetadata['environment']})}>
            {['unknown','development','staging','production'].map(value=><option key={value}>{value}</option>)}
          </select></label>
          <label>Data sensitivity <select aria-label="Data sensitivity" value={editor.metadata.data_sensitivity} onChange={event=>updateMetadata({data_sensitivity:event.target.value as InventoryMetadata['data_sensitivity']})}>
            {['public','internal','confidential','restricted'].map(value=><option key={value}>{value}</option>)}
          </select></label>
          <label>Lifecycle <select aria-label="Agent lifecycle" value={editor.lifecycle} onChange={event=>setEditor({...editor,lifecycle:event.target.value as InventoryLifecycle})}>
            {['active','suspended','retired'].map(value=><option key={value}>{value}</option>)}
          </select></label>
        </div>
        {stale&&<p className="warning-text" role="alert">Inventory changed. Reopen the editor to use the latest revision.</p>}
        <div className="card-actions"><button className="primary" disabled={busy||stale||!!failure}>Save inventory</button>
          <button type="button" className="secondary" disabled={busy} onClick={()=>setEditor(null)}>Cancel</button></div>
      </form>}
    </Panel>
    <Panel title="Unmanaged activity" subtitle="Gateway and operator-reported triage signals" icon="incident">
      {data?.signals.length?<div className="table-scroll"><table><thead><tr><th>Signal</th><th>Source</th><th>Time</th><th>Evidence</th></tr></thead>
        <tbody>{data.signals.map(event=><tr key={event.event_id} data-testid="inventory-signal-row">
          <td>{label(event.reason_code??'review_requested')}</td><td>{label(String(event.details.channel??event.source))}</td>
          <td>{timestamp(event.occurred_at)}</td><td><button className="evidence-link" onClick={()=>props.onOpenEvent(event.event_id)}>Event {short(event.event_id)}</button></td>
        </tr>)}</tbody></table></div>:<Empty>No unmanaged activity recorded.</Empty>}
    </Panel>
  </div>;
}

function DlpPolicyPanel(props:SharedProps){
  const canManage=props.me.capabilities.includes('manage');
  const [reload,setReload]=useState(0);
  const [draft,setDraft]=useState<DlpPolicy|null>(null);
  const [busy,setBusy]=useState(false);
  const [conflict,setConflict]=useState(false);
  const {data:current,loading,failure}=useRemote<DlpPolicy>({...props,revision:0},DLP_PATH,reload);
  const classes=Object.keys(DLP_CLASSES) as DlpClass[];
  const changed=draft&&current&&classes.some(key=>draft.actions[key]!==current.actions[key]);
  const stale=conflict||(draft&&draft.version!==current?.version);

  function reloadPolicy(){
    setDraft(null);
    setConflict(false);
    setReload(value=>value+1);
  }

  async function publish(event:FormEvent){
    event.preventDefault();
    if(!canManage||!draft||!changed||stale||busy||loading||failure)return;
    setBusy(true);
    try{
      const policy=await api<DlpPolicy>(props.adminKey,DLP_PATH,{method:'PUT',
        body:JSON.stringify({expected_version:draft.version,actions:draft.actions})});
      reloadPolicy();
      props.onNotice(`Data protection policy v${policy.version} published.`);
    }catch(error){
      if(error instanceof RequestError&&error.status===409)setConflict(true);
      else report(props,error);
    }finally{setBusy(false);}
  }

  return <Panel title="Data protection policy" icon="lock" subtitle="Applies to protected model, tool, memory, and analyst traffic."
    action={current&&<button type="button" className="secondary" disabled={busy||loading} onClick={reloadPolicy}><Icon name="refresh" size={16}/>Reload policy</button>}>
    <RemoteWarning failure={failure} onRetry={reloadPolicy}/>
    {current?<form className="security-body" onSubmit={publish}>
      <strong data-testid="dlp-policy-version">Active version {current.version}</strong>
      {stale&&<p role="alert" className="warning-text">The policy changed while you were editing. Reload it before publishing.</p>}
      <div className="dlp-classes">{classes.map(key=><div key={key}>
        <span>{DLP_CLASSES[key]}</span>
        {canManage?<select aria-label={DLP_CLASSES[key]} value={(draft??current).actions[key]} disabled={busy||!!stale||loading||!!failure}
          onChange={event=>setDraft({version:current.version,actions:{...(draft??current).actions,[key]:event.target.value as DlpAction}})}>
          {(Object.keys(DLP_ACTIONS) as DlpAction[]).map(action=><option key={action} value={action}>{DLP_ACTIONS[action]}</option>)}
        </select>:<strong>{DLP_ACTIONS[current.actions[key]]}</strong>}
      </div>)}</div>
      <p className="small muted-text">SOC credentials and configured or leased secrets are always blocked. Output requiring approval is withheld.</p>
      {canManage&&<div className="card-actions"><button type="submit" className="primary" disabled={!changed||!!stale||busy||loading||!!failure}>Publish DLP policy</button></div>}
    </form>:<Empty>{loading?'Loading data protection policy…':'Data protection policy is unavailable.'}</Empty>}
  </Panel>;
}

export function PostureView(props:SharedProps & {onOpenEvent:(id:string)=>void}){
  const [reload,setReload]=useState(0),[busy,setBusy]=useState(false),[verification,setVerification]=useState<JournalVerification|null>(null);
  const {data:p,loading,failure}=useRemote<Posture>(props,'/admin/posture',reload);
  const canManage=props.me.capabilities.includes('manage');
  async function verify(){setBusy(true);try{setVerification(await api<JournalVerification>(props.adminKey,'/admin/audit/verify'));setReload(x=>x+1);await props.onRefresh();}catch(e){report(props,e);}finally{setBusy(false);}}
  async function responsePolicy(agent:PostureAgent){
    const enabling=agent.response_policy.effective_mode!=='freeze_on_budget_exhaustion';
    if(!window.confirm(enabling?`Authorize the budget-denial playbook for ${agent.name}? Only the session with a confirmed over-budget denial can be frozen.`:`Return ${agent.name} to manual response review?`))return;
    setBusy(true);
    try{await post(props.adminKey,`/admin/agents/${agent.agent_id}/response-policy`,{mode:enabling?'freeze_on_budget_exhaustion':'manual_review',expected_policy_version:agent.policy_version,expected_response_version:agent.response_policy.version});props.onNotice('Response policy committed and audited.');setReload(x=>x+1);await props.onRefresh();}catch(e){report(props,e);}finally{setBusy(false);}
  }
  if(!p)return <><RemoteWarning failure={failure} onRetry={()=>setReload(x=>x+1)}/><Panel title="Security posture" icon="shield" subtitle="Evidence-backed control inventory"><Empty>{loading?'Loading posture…':'Posture is unavailable.'}</Empty></Panel></>;
  return <div data-testid="posture-view"><RemoteWarning failure={failure} onRetry={()=>setReload(x=>x+1)}/>
    <div className="context-banner"><div><span className="eyebrow">V2 / DEFENSIVE CONTROL PLANE</span><h2>Seven security pillars</h2><p>Configuration, observed evidence, and residual exposure are different. This assessment covers the local protected adapters only.</p></div><span className="small muted-text">Snapshot {timestamp(p.generated_at)}</span></div>
    <div className="metrics"><Metric label="AGENTS WITH GATEWAY EVIDENCE" icon="scope" value={`${p.summary.agents_with_gateway_evidence}/${p.summary.registered_agents}`} sub="Observed, not an attack coverage score" tone="teal"/><Metric label="ACTIVE AGENT KEYS" icon="identity" value={p.summary.active_agent_credentials} sub={`${p.summary.expiring_agent_credentials} expire within 24 hours`}/><Metric label="CONTENT GUARD BLOCKS" icon="shield" value={p.summary.content_blocks} sub="Recognized sensitive content" tone="amber"/><Metric label="AUTOMATIC CONTAINMENTS" icon="activity" value={p.summary.executed_responses} sub={`${p.summary.enabled_response_policies} agents opted in`} tone="violet"/></div>
    <DlpPolicyPanel {...props}/>
    <Panel title="Control assessment" icon="shield" subtitle="Select a linked event to inspect evidence in the journal."><div className="control-summary">{([{status:"observed",text:"Observed evidence",icon:"check"},{status:"configured",text:"Configured",icon:"scope"},{status:"needs_attention",text:"Needs attention",icon:"incident"}] as {status:string;text:string;icon:IconName}[]).map(item=><div className={"control-summary-item "+(item.status==="observed"?"observed":item.status==="needs_attention"?"attention":"")} key={item.status}><Icon name={item.icon} size={15}/><strong>{p.controls.filter(control=>control.status===item.status).length}</strong>{item.text}</div>)}</div><div className="control-grid">{p.controls.map(c=><article className="control-card" key={c.number} data-testid="posture-control"><div className="split"><span className="pillar-number"><span className="pillar-icon"><Icon name={PILLAR_ICONS[c.number-1]||"shield"} size={19}/></span>0{c.number}</span><Badge value={c.status}/></div><h3>{c.title}</h3><p>{c.detail}</p><div className="control-next"><span className="eyebrow">NEXT CHECK</span><p>{c.next_step}</p></div><EvidenceLinks ids={c.evidence_ids} onOpen={props.onOpenEvent}/></article>)}</div></Panel>
    <Panel title="Agent protection coverage" icon="scope" subtitle="Declared integration vs. observed activity. A tool event does not prove the MCP transport or complete interception of an agent.">{p.agents.length?<div className="coverage-list">{p.agents.map(a=><article className="coverage-card" key={a.agent_id}><div className="split"><div><h3>{a.name}</h3><div className="small muted-text">{a.framework} · policy v{a.policy_version} · {a.policy.rule_count} rules · {a.credentials.active} active keys · {a.sessions.active} active sessions</div></div><Badge value={!a.policy.supported||a.policy.warnings.length?'needs_attention':a.policy.integrity||'configured'}/></div>{[...a.policy.errors,...a.policy.warnings].map(code=><p className="small warning-text" key={code}>{label(code)}</p>)}<div className="path-grid">{a.coverage.map(path=><div className="path-tile" key={path.id}><div className="split"><strong>{path.title}</strong><Badge value={path.status}/></div><p>{path.declared?'Declared':'Not declared'} · {label(path.enforcement)}</p><div className="split"><span className="path-count">{path.observed_count} events</span>{path.last_event_id&&<button className="quiet" onClick={()=>props.onOpenEvent(path.last_event_id!)}><Icon name="link" size={14}/>Evidence</button>}</div></div>)}</div></article>)}</div>:<Empty>Register an agent and run the demo to establish adapter evidence.</Empty>}</Panel>
    <div className="security-two-column"><Panel title="Local audit integrity" icon="lock" subtitle="The checkpoint and chain live in the same SQLite database." action={<button data-testid="verify-audit" className="secondary" disabled={busy} onClick={()=>void verify()}><Icon name="check" size={16}/>Verify full journal</button>}><div className="security-body"><div className="split"><Badge value={p.journal.status}/><span>{p.journal.event_count} events</span></div><p className="small muted-text">Tail check on each append. Full scan at startup and on request. Existing records through sequence {p.journal.baseline_seq} were baselined on upgrade.</p>{verification&&<div className="detail-card" data-testid="journal-verification"><div className="split"><Badge value={verification.status}/><span>{verification.checked_events} checked</span></div><p>{label(verification.reason_code)} · {timestamp(verification.verified_at)}</p>{verification.first_inconsistent_seq!==null&&<p>First inconsistent sequence: {verification.first_inconsistent_seq}</p>}{verification.last_seq!==p.journal.last_seq&&<p className="warning-text small">The journal changed since this verification.</p>}<code>{verification.head_digest}</code></div>}{(verification?.writes_blocked||p.journal.writes_blocked)&&<p className="warning-text" role="alert">Journal integrity fault: protected writes are blocked. Preserve the database and investigate a verified backup before restarting.</p>}<p className="small muted-text">This is local consistency verification, not independent evidence anchoring. Keep protected backups.</p></div></Panel><Panel title="Response authorization" icon="activity" subtitle="Manual by default. No score-only or model-triggered containment."><div className="security-body">{p.agents.length?p.agents.map(a=><div key={a.agent_id} className="response-row"><div><strong>{a.name}</strong><p className="small muted-text">{label(a.response_policy.effective_mode)} · {label(a.response_policy.status)}</p></div>{canManage&&<button className={a.response_policy.effective_mode==='freeze_on_budget_exhaustion'?'secondary':'danger-outline'} disabled={busy} onClick={()=>void responsePolicy(a)}>{a.response_policy.effective_mode==='freeze_on_budget_exhaustion'?'Use manual review':'Enable budget freeze'}</button>}</div>):<Empty>No agents registered.</Empty>}</div></Panel></div>
    <Panel title="Recorded automatic responses" icon="decisions" subtitle="Every response links a trusted denied decision to its scoped execution.">{p.responses.length?<div className="table-scroll"><table><thead><tr><th>Time</th><th>Agent / session</th><th>Action</th><th>Evidence</th></tr></thead><tbody>{p.responses.map(r=><tr key={r.response_id}><td>{timestamp(r.executed_at)}</td><td>{p.agents.find(a=>a.agent_id===r.agent_id)?.name||short(r.agent_id)} <code>{short(r.session_id)}</code></td><td><Badge value="frozen"/> <span className="small muted-text">Response v{r.response_version}</span></td><td><button className="quiet" onClick={()=>props.onOpenEvent(r.triggering_event_id)}>Trigger</button><button className="quiet" onClick={()=>props.onOpenEvent(r.event_id)}>Execution</button></td></tr>)}</tbody></table></div>:<Empty>No automatic containment has been recorded.</Empty>}</Panel>
    <Panel title="Threat and residual risk register" icon="incident" subtitle="Scope-specific exposure assessment; no invented risk percentages."><div className="table-scroll"><table><thead><tr><th>Risk</th><th>Exposure</th><th>Disposition</th><th>Control / remaining work</th></tr></thead><tbody>{p.risks.map(r=><tr key={r.id}><td><code>{r.id}</code></td><td><strong>{r.exposure}</strong></td><td><Badge value={r.disposition}/></td><td>{r.control}</td></tr>)}</tbody></table></div></Panel>
    <div className="scope-notes"><span className="eyebrow">COVERAGE LIMITS</span><ul>{p.limitations.map(note=><li key={note}>{note}</li>)}</ul></div>
  </div>;
}

function RuleFacts({rule}:{rule:PolicyRule|null}){
  if(!rule)return <span className="muted-text">Not in policy</span>;
  return <div className="rule-facts"><span>Targets: {rule.targets.join(', ')}</span><span>Tasks: {rule.tasks.join(', ')}</span><span>Cost: {rule.cost_units} credits</span><span>Approval: {rule.require_approval?'required':'not required'}</span>
    {rule.sequence_policy?.predicates.map((predicate,index)=><span key={index}>
      {predicate.predicate==='ordered'?predicate.steps.map(label).join(' → '):`At least ${predicate.at_least} of ${predicate.steps.map(label).join(' or ')}`}
      {' within '}{predicate.window_seconds}{' s → '}{label(predicate.effect)}
    </span>)}
    {rule.taint_conditions?.map((condition,index)=><span key={index}>{condition.when_all.map(label).join(' + ')} → {label(condition.effect)}</span>)}
    {rule.lethal_trifecta&&<span>Outbound trifecta → {label(rule.lethal_trifecta)}</span>}
    {rule.parameter_policy&&<details><summary>Parameter constraints</summary><pre>{JSON.stringify(rule.parameter_policy,null,2)}</pre></details>}
  </div>;
}

function PolicyDiff({changes}:{changes:RuleChange[]|null}){
  if(changes===null)return <p className="warning-text small">Base policy comparison unavailable; check policy integrity.</p>;
  if(!changes.length)return <p className="small muted-text">No rule changes. Activation still creates a new policy version.</p>;
  return <details className="policy-diff" open><summary>Rule changes ({changes.length})</summary>{changes.map(change=><div className="diff-item" key={`${change.kind}:${change.name}`}><div className="split"><strong>{change.kind} / {label(change.name)}</strong><Badge value={change.change}/></div><div className="diff-columns"><div><span className="eyebrow">PREVIOUS</span><RuleFacts rule={change.before}/></div><div><span className="eyebrow">CANDIDATE</span><RuleFacts rule={change.after}/></div></div></div>)}</details>;
}

type PolicyMutation=(path:string,body:unknown,message:string,method?:'POST'|'PUT'|'DELETE')=>Promise<void>;

function PolicyPromotion({change,busy,mutate}:{change:PolicyChange;busy:boolean;mutate:PolicyMutation}){
  const [reason,setReason]=useState('');

  function activate(event:FormEvent){
    event.preventDefault();
    const justification=reason.trim();
    if(change.shadowed&&!justification)return;
    if(!window.confirm('Activate this exact reviewed policy? Pending approvals and automatic response authorization from the previous version will no longer apply.'))return;
    const body={candidate_digest:change.candidate_digest,...(change.shadowed?{reason:justification}:{})};
    void mutate(`/admin/policy-changes/${change.change_id}/publish`,body,'Reviewed policy activated.');
  }

  return <form className="policy-promotion" onSubmit={activate}>
    {change.shadowed&&<label>Promotion reason<input value={reason} maxLength={240} required onChange={e=>setReason(e.target.value)}/></label>}
    <button className="primary" disabled={busy||(change.shadowed&&!reason.trim())}>Activate reviewed policy</button>
  </form>;
}

function PolicyChangeCard({change,operator,shadow,busy,mutate}:{
  change:PolicyChange;operator:OperatorIdentity;shadow:ShadowCandidate|null;busy:boolean;mutate:PolicyMutation;
}){
  const canManage=operator.capabilities.includes('manage');
  const canReview=operator.capabilities.includes('review_policy');
  const reviewable=change.state==='draft'&&!change.stale;
  const selected=shadow?.change_id===change.change_id;
  const eligible=!change.stale&&(change.state==='draft'||change.state==='reviewed');
  const shadowPath=`/admin/agents/${change.agent_id}/shadow`;

  return <article className="change-card" data-testid="policy-change">
    <div className="split">
      <strong>{change.source_version?`Rollback proposal from v${change.source_version}`:`Policy draft from v${change.base_version}`}</strong>
      <div className="chip-row"><Badge value={change.stale?'stale':change.state}/>{selected&&<Badge value="evaluating in shadow"/>}</div>
    </div>
    <p className="small muted-text">Created by {short(change.created_by)}{change.reviewed_by?` · Reviewed by ${short(change.reviewed_by)}`:''}{change.activated_version?` · Activated v${change.activated_version}`:''}</p>
    <code>{change.candidate_digest}</code>
    {change.validation.warnings.map(warning=><p className="warning-text small" key={warning}>{label(warning)}</p>)}
    <PolicyDiff changes={change.rule_diff}/>
    <details><summary>Exact candidate ({change.validation.rule_count} rules)</summary><pre>{JSON.stringify(change.policy,null,2)}</pre></details>
    <div className="card-actions">
      {reviewable&&canReview&&change.created_by!==operator.operator_id&&<>
        <button className="primary" disabled={busy} onClick={()=>void mutate(`/admin/policy-changes/${change.change_id}/review`,{candidate_digest:change.candidate_digest,verdict:'approve'},'Independent review recorded.')}>Approve exact policy</button>
        <button className="danger-outline" disabled={busy} onClick={()=>void mutate(`/admin/policy-changes/${change.change_id}/review`,{candidate_digest:change.candidate_digest,verdict:'reject'},'Policy change rejected.')}>Reject draft</button>
      </>}
      {reviewable&&change.created_by===operator.operator_id&&<span className="small muted-text">Awaiting a different operator credential.</span>}
      {canManage&&!selected&&eligible&&<button className="secondary" disabled={busy} onClick={()=>void mutate(shadowPath,{change_id:change.change_id,candidate_digest:change.candidate_digest},'Shadow candidate selected. The effective policy stays enforced.','PUT')}>{shadow?'Replace shadow candidate':'Evaluate in shadow'}</button>}
    </div>
    {canManage&&change.state==='reviewed'&&!change.stale&&<PolicyPromotion change={change} busy={busy} mutate={mutate}/>}
  </article>;
}

type McpPin={alias:string;server_id:string;server_name:string;server_version:string;
  active_version:number;status:'active'|'quarantined';descriptor_digest:string;quarantine_event_id:string|null};
type McpChange={change_id:string;alias:string;state:string;candidate_digest:string;base_version:number|null};
type McpRegistry={pins:McpPin[];changes:McpChange[]};

function McpRegistryPanel(props:SharedProps){
  const [reload,setReload]=useState(0);
  const {data,loading,failure}=useRemote<McpRegistry>(props,'/admin/mcp/registry',reload);
  const pending=data?.changes.filter(change=>change.state==='draft'||change.state==='reviewed')??[];
  return <Panel title="MCP registry" icon="shield"
    action={<button type="button" className="secondary" disabled={loading} onClick={()=>setReload(value=>value+1)}>Reload registry</button>}>
    <div className="security-body" data-testid="mcp-registry">
      <RemoteWarning failure={failure} onRetry={()=>setReload(value=>value+1)}/>
      {data?.pins.length?<div className="table-scroll"><table>
        <thead><tr><th>Tool</th><th>Server</th><th>Pin</th><th>Status</th></tr></thead>
        <tbody>{data.pins.map(pin=><tr key={pin.alias}>
          <td><strong>{pin.alias}</strong></td>
          <td>{pin.server_name} <span className="muted-text">{pin.server_version}</span></td>
          <td><strong>v{pin.active_version}</strong> <code title={pin.descriptor_digest}>{short(pin.descriptor_digest)}</code></td>
          <td><Badge value={pin.status}/>{pin.quarantine_event_id&&
            <div className="small muted-text">Evidence <code title={pin.quarantine_event_id}>{short(pin.quarantine_event_id)}</code></div>}
          </td>
        </tr>)}</tbody>
      </table></div>:!failure&&<Empty>{loading?'Loading MCP registry…':'No reviewed MCP tools.'}</Empty>}
      {pending.length>0&&<details><summary>Pending pin changes ({pending.length})</summary>
        <ul>{pending.map(change=><li key={change.change_id}>
          {change.alias} <Badge value={change.state}/> <code title={change.candidate_digest}>{short(change.candidate_digest)}</code>
        </li>)}</ul>
      </details>}
    </div>
  </Panel>;
}

export function GovernanceView(props:SharedProps){
  const [selected,setSelected]=useState(''),[reload,setReload]=useState(0),[busy,setBusy]=useState(false);
  const agentId=props.agents.some(a=>a.agent_id===selected)?selected:props.agents[0]?.agent_id||'';
  const {data:history,loading,failure}=useRemote<History>(props,agentId?`/admin/agents/${agentId}/policies`:null,reload);
  const [editor,setEditor]=useState<{agentId:string;version:number;text:string;format:PolicyFormat}|null>(null);
  const [preview,setPreview]=useState<PolicyPreview|null>(null);
  const current=history?.agent_id===agentId?history:null;
  const active=current?.versions.find(v=>v.version===current.active_version);
  const canManage=props.me.capabilities.includes('manage');
  function reloadEditor(){
    if(active?.policy)setEditor({agentId,version:active.version,text:JSON.stringify(active.policy,null,2),format:'json'});
    setPreview(null);
  }
  useEffect(()=>{
    if(active?.policy&&(!editor||editor.agentId!==agentId))reloadEditor();
  },[agentId,active?.version]);
  const mutate:PolicyMutation=async(path,body,message,method='POST')=>{
    setBusy(true);
    try{
      await apiResponse(props.adminKey,path,{method,body:JSON.stringify(body)});
      props.onNotice(message);
      setReload(x=>x+1);
      await props.onRefresh();
    }catch(e){report(props,e);}finally{setBusy(false);}
  };
  async function submit(e:FormEvent){
    e.preventDefault();
    if(!editor||!current||editor.version!==current.active_version)return;
    await mutate('/admin/agents/'+agentId+'/policy-drafts/file',
      {expected_version:editor.version,format:editor.format,content:editor.text},
      'Draft saved for independent review.');
  }
  async function previewFile(operation:PreviewAction){
    if(!editor||editor.agentId!==agentId)return;
    setBusy(true);
    setPreview(null);
    try{
      const result=await post<PolicyPreview>(props.adminKey,'/admin/agents/'+agentId+'/policy/'+operation,
        {format:editor.format,content:editor.text});
      setPreview(result);
    }catch(error){report(props,error);}finally{setBusy(false);}
  }
  async function openFile(file:File|undefined){
    if(!editor||!file)return;
    const extension=file.name.split('.').at(-1)?.toLowerCase();
    if(file.size>POLICY_FILE_LIMIT||!extension||!['json','yaml','yml'].includes(extension)){
      props.onError('Choose a JSON or YAML file up to 64 KiB.');
      return;
    }
    setBusy(true);
    try{
      const text=await file.text();
      setEditor({...editor,text,format:extension==='json'?'json':'yaml'});
      setPreview(null);
    }catch(error){report(props,error);}finally{setBusy(false);}
  }
  if(!props.agents.length)return <div>
    <Panel title="Policy governance" icon="governance"><Empty>Register an agent to review its policy.</Empty></Panel>
    <McpRegistryPanel {...props}/>
  </div>;
  return <div data-testid="governance-view"><RemoteWarning failure={failure} onRetry={()=>setReload(x=>x+1)}/><div className="context-banner"><div><span className="eyebrow">POLICY CHANGE CONTROL</span><h2>Draft, review, activate</h2><p>Review is bound to the candidate digest and current base version. Rollback creates a new monotonic revision; existing approvals cannot authorize a changed policy.</p></div><Badge value={props.me.role}/></div><div className="governance-steps"><div className="governance-step"><span className="agent-avatar"><Icon name="terminal" size={19}/></span><div><strong>01 · Create draft</strong><small>Owner proposes exact rules</small></div></div><div className="governance-step"><span className="agent-avatar"><Icon name="approval" size={19}/></span><div><strong>02 · Independent review</strong><small>Different authorized credential</small></div></div><div className="governance-step"><span className="agent-avatar"><Icon name="shield" size={19}/></span><div><strong>03 · Activate version</strong><small>Owner commits reviewed candidate</small></div></div></div><Panel title="Agent policy" icon="governance" action={<select aria-label="Select policy agent" value={agentId} disabled={busy} onChange={e=>{setSelected(e.target.value);setEditor(null);setPreview(null);}}>{props.agents.map(a=><option key={a.agent_id} value={a.agent_id}>{a.name}</option>)}</select>}>
    {!current?<Empty>{loading?'Loading policy history…':'Policy history unavailable.'}</Empty>:<div className="security-body"><div className="split"><div><span className="eyebrow">ACTIVE POLICY</span><h3>Version {current.active_version}</h3><code>{active?.digest}</code></div>{active&&<Badge value={active.validation.supported?'supported':'needs_attention'}/>}</div>{active&&[...active.validation.errors,...active.validation.warnings].map(code=><p className="warning-text small" key={code}>{label(code)}</p>)}<p className="small muted-text">Production requires independent review before publication.</p>{current.shadow_candidate&&<div className="shadow-selection" data-testid="selected-shadow-candidate">
      <div><strong>Candidate in shadow</strong><p className="small muted-text">
        <code title={current.shadow_candidate.candidate_version}>{short(current.shadow_candidate.candidate_version)}</code>
        {' · Selected '}{timestamp(current.shadow_candidate.selected_at)}
      </p></div>
      {canManage&&<button className="secondary" disabled={busy} onClick={()=>void mutate(
        `/admin/agents/${agentId}/shadow/${current.shadow_candidate?.change_id}`,undefined,'Shadow evaluation stopped.','DELETE'
      )}>Stop shadow evaluation</button>}
    </div>}</div>}</Panel>
    {current&&<Panel title="Policy file" icon="terminal" subtitle="Validate, compare, or replay a JSON or YAML candidate before review.">
      {editor&&editor.agentId===agentId?<form className="security-body" onSubmit={submit}>
        <div className="split">
          <span className="small">Base version {editor.version}</span>
          <button type="button" className="secondary" disabled={busy||!active?.policy} onClick={reloadEditor}>Reload active policy</button>
        </div>
        {editor.version!==current.active_version&&<p className="warning-text small">The base version changed. Reload it before creating a draft.</p>}
        <div className="card-actions">
          <label>Policy format <select value={editor.format} disabled={busy}
            onChange={e=>{setEditor({...editor,format:e.target.value as PolicyFormat});setPreview(null);}}>
            <option value="json">JSON</option><option value="yaml">YAML</option>
          </select></label>
          <label>Open policy file <input type="file" accept=".yaml,.yml,.json" disabled={busy}
            onChange={e=>{void openFile(e.currentTarget.files?.[0]);e.currentTarget.value='';}}/></label>
        </div>
        <textarea data-testid="policy-editor" aria-label="Candidate policy" className="policy-editor" value={editor.text}
          onChange={e=>{setEditor({...editor,text:e.target.value});setPreview(null);}}
          disabled={busy} spellCheck={false} maxLength={POLICY_FILE_LIMIT} required/>
        <div className="card-actions">
          {([['validate','Validate'],['diff','Compare'],['dry-run','Dry run']] as const).map(([operation,title])=>
            <button key={operation} type="button" className="secondary" disabled={busy||!editor.text.trim()}
              onClick={()=>void previewFile(operation)}>{title}</button>)}
          {canManage&&<button type="submit" data-testid="create-policy-draft" className="primary"
            disabled={busy||!editor.text.trim()||editor.version!==current.active_version}>Create draft</button>}
        </div>
        {preview&&<div className="detail-card" data-testid="policy-file-preview" role="status">
          <div className="split">
            <strong>Compared with version {preview.active_version}</strong>
            <Badge value={preview.validation.supported?'supported':'needs_attention'}/>
          </div>
          <code>{preview.candidate_digest}</code>
          {[...preview.validation.errors,...preview.validation.warnings].map(code=>
            <p className="warning-text small" key={code}>{label(code)}</p>)}
          {preview.rule_diff&&<PolicyDiff changes={preview.rule_diff}/>}
          {preview.results&&<p className="small">
            {preview.observations} observations · {preview.results.would_allow} would allow · {preview.results.would_deny} would deny ·{' '}
            {preview.results.would_require_approval} would require approval · {preview.results.unavailable} unavailable
          </p>}
        </div>}
      </form>:<Empty>Load policy history to open the editor.</Empty>}
    </Panel>}
    {current&&<Panel title="Change requests" icon="approval" subtitle="Select an exact change for shadow evaluation or request independent review.">
      {current.changes.length?<div className="change-list">
        {current.changes.map(change=><PolicyChangeCard key={change.change_id} change={change} operator={props.me}
          shadow={current.shadow_candidate} busy={busy} mutate={mutate}/>)}
      </div>:<Empty>No policy change requests. The current manifest remains active.</Empty>}
    </Panel>}
    {current&&<Panel title="Policy version history" icon="clock" subtitle="Rollback is a proposal, not a pointer reset."><div className="table-scroll"><table><thead><tr><th>Version</th><th>Created</th><th>Rules / status</th><th>Digest</th><th>Action</th></tr></thead><tbody>{current.versions.map(v=><tr key={v.version}><td><strong>v{v.version}</strong> {v.version===current.active_version&&<Badge value="active"/>}</td><td>{timestamp(v.created_at)}</td><td>{v.validation.rule_count} · <Badge value={v.validation.supported?'supported':'needs_attention'}/></td><td><code title={v.digest}>{short(v.digest)}</code></td><td>{canManage&&v.version<current.active_version&&v.policy&&<button className="secondary" disabled={busy} onClick={()=>void mutate(`/admin/agents/${agentId}/policy-rollbacks`,{expected_version:current.active_version,source_version:v.version},'Rollback draft created for independent review.')}>Propose rollback</button>}</td></tr>)}</tbody></table></div></Panel>}
    <McpRegistryPanel {...props}/>
  </div>;
}

function ShadowGroupLabel({row,group,agents}:{row:ShadowReportRow;group:ShadowGroup;agents:AgentRef[]}){
  if(group==='tool')return <>{label(row.kind||'unknown')} / {label(row.action||'unknown')}</>;
  const agentName=agents.find(agent=>agent.agent_id===row.agent_id)?.name||short(row.agent_id);
  if(group==='agent')return <>{agentName}</>;
  return <>{agentName}<div className="small muted-text">Effective v{row.effective_version} · Candidate <code title={row.candidate_version||undefined}>{short(row.candidate_version)}</code></div></>;
}

export function ShadowReportView(props:SharedProps){
  const [group,setGroup]=useState<ShadowGroup>('policy');
  const [agentId,setAgentId]=useState('');
  const [cursors,setCursors]=useState<(number|null)[]>([null]);
  const [reload,setReload]=useState(0);
  const [exporting,setExporting]=useState(false);
  const filters=new URLSearchParams({group_by:group});
  if(agentId)filters.set('agent_id',agentId);
  const before=cursors.at(-1);
  if(before!=null)filters.set('before',String(before));
  // Report scans run on navigation, filter changes, and explicit refresh.
  const {data,loading,failure}=useRemote<ShadowReport>({...props,revision:0},`/admin/shadow/report?${filters}`,reload);
  const windowState=data?.window;

  async function exportReport(format:'csv'|'json'){
    if(windowState?.newest_seq==null)return;
    const exportFilters=new URLSearchParams(filters);
    exportFilters.set('before',String(windowState.newest_seq+1));
    exportFilters.set('format',format);
    setExporting(true);
    try{
      const response=await apiResponse(props.adminKey,`/admin/shadow/report?${exportFilters}`);
      const url=URL.createObjectURL(await response.blob());
      const link=document.createElement('a');
      link.href=url;
      link.download=`agent-soc-shadow-report.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(()=>URL.revokeObjectURL(url),1000);
    }catch(e){report(props,e);}finally{setExporting(false);}
  }

  return <div data-testid="shadow-report-view">
    <RemoteWarning failure={failure} onRetry={()=>setReload(x=>x+1)}/>
    <Panel title="Candidate evaluations" icon="scope" subtitle="The effective policy governs authorization and execution. Candidate results describe a hypothetical policy decision.">
      <div className="filter-toolbar">
        <div className="filter-fields">
          <select aria-label="Group shadow evaluations by" value={group} onChange={e=>setGroup(e.target.value as ShadowGroup)}>
            <option value="policy">By policy</option><option value="tool">By tool or action</option><option value="agent">By agent</option>
          </select>
          <select aria-label="Shadow report agent" value={agentId} onChange={e=>{setAgentId(e.target.value);setCursors([null]);}}>
            <option value="">All agents</option>{props.agents.map(agent=><option key={agent.agent_id} value={agent.agent_id}>{agent.name}</option>)}
          </select>
          <button className="secondary" disabled={loading} onClick={()=>setReload(x=>x+1)}><Icon name="refresh" size={16}/>Refresh report</button>
          {(['csv','json'] as const).map(format=><button key={format} className="secondary" disabled={loading||!!failure||exporting||windowState?.newest_seq==null} onClick={()=>void exportReport(format)}><Icon name="download" size={16}/>Export {format.toUpperCase()}</button>)}
        </div>
      </div>
      {data?.rows.length?<div className="table-scroll"><table aria-label="Shadow policy evaluation counts">
        <colgroup span={3}/><colgroup span={3}/><colgroup span={4}/>
        <thead>
          <tr><th scope="col" rowSpan={2}>Group</th><th scope="col" rowSpan={2}>Evaluations</th><th scope="col" rowSpan={2}>Differences</th><th scope="colgroup" colSpan={3}>Effective</th><th scope="colgroup" colSpan={4}>Candidate</th></tr>
          <tr><th scope="col">Allow</th><th scope="col">Deny</th><th scope="col">Requires approval</th><th scope="col">Would allow</th><th scope="col">Would deny</th><th scope="col">Would require approval</th><th scope="col">Unavailable</th></tr>
        </thead><tbody>{data.rows.map(row=><tr key={JSON.stringify([row.agent_id,row.effective_version,row.candidate_version,row.kind,row.action])}>
          <th scope="row"><ShadowGroupLabel row={row} group={data.group_by} agents={props.agents}/></th>
          <td>{row.evaluations}</td><td data-testid="shadow-differences">{row.differences}</td>
          <td>{row.effective_allow}</td><td>{row.effective_deny}</td><td>{row.effective_require_approval}</td>
          <td>{row.would_allow}</td><td data-testid="shadow-would-deny">{row.would_deny}</td><td>{row.would_require_approval}</td><td>{row.unavailable}</td>
        </tr>)}</tbody>
      </table></div>:<Empty>{loading?'Loading shadow report…':failure?'Shadow report unavailable.':'No candidate evaluations in this journal window.'}</Empty>}
      <div className="table-footer">
        <span role="status">{windowState?.newest_seq!=null
          ? `${windowState.scanned.toLocaleString()} journal records · Sequences ${windowState.oldest_seq}–${windowState.newest_seq}${windowState.skipped?` · ${windowState.skipped} skipped`:''}`
          : 'No journal records in this window'}</span>
        <div className="pagination">
          <button className="quiet" disabled={loading||cursors.length<=1} onClick={()=>setCursors(all=>all.slice(0,-1))}>Newer window</button>
          <button className="quiet" disabled={loading||!!failure||!windowState?.has_more||windowState.next_before==null} onClick={()=>{
            const next=windowState?.next_before;
            if(next!=null)setCursors(all=>[...all,next]);
          }}>Older window</button>
        </div>
      </div>
    </Panel>
  </div>;
}

function OneTimeCredential({issued,onDismiss}:{issued:Issued;onDismiss:()=>void}){
  const [revealed,setRevealed]=useState(false),[copied,setCopied]=useState(false);
  async function copy(){try{await navigator.clipboard.writeText(issued.token);setCopied(true);}catch{setRevealed(true);}}
  return <div className="issued-credential" data-testid="issued-credential"><div className="split"><strong>{issued.description}</strong><button className="quiet" onClick={onDismiss}>Dismiss</button></div><p>Copy this key now to the authorized owner through a secure channel. It cannot be retrieved from the registry again. Expires {timestamp(issued.expires_at)}.</p><div className="key-input"><input aria-label="New credential" type={revealed?'text':'password'} readOnly value={issued.token} autoComplete="off"/><button className="secondary" onClick={()=>setRevealed(v=>!v)}><Icon name={revealed?"eyeOff":"eye"} size={16}/>{revealed?'Hide':'Reveal'}</button><button className="primary" onClick={()=>void copy()}><Icon name="copy" size={16}/>{copied?'Copied':'Copy'}</button></div><code>{issued.id}</code></div>;
}

export function IdentityView(props:SharedProps){
  const canManage=props.me.capabilities.includes('manage');
  const [selected,setSelected]=useState(''),[reload,setReload]=useState(0),[busy,setBusy]=useState(false),[issued,setIssued]=useState<Issued|null>(null);
  const [name,setName]=useState(''),[role,setRole]=useState('analyst'),[ttl,setTtl]=useState(86400);
  const [allowedAgents,setAllowedAgents]=useState<string[]>([]);
  const scoped=role==='session_issuer';
  const agentId=props.agents.some(a=>a.agent_id===selected)?selected:props.agents[0]?.agent_id||'';
  const {data:operators,failure:operatorFailure}=useRemote<OperatorCredential[]>(props,canManage?'/admin/operators':null,reload);
  const {data:credentials,failure:credentialFailure}=useRemote<AgentCredential[]>(props,canManage&&agentId?`/admin/agents/${agentId}/credentials`:null,reload);
  async function mutate(path:string,body:unknown,kind:'operator'|'agent'|'none',message:string){setBusy(true);try{const result=await post<{operator_token?:string;agent_token?:string;operator_id?:string;key_id?:string;expires_at?:number}>(props.adminKey,path,body);if(kind!=='none'){const token=kind==='operator'?result.operator_token:result.agent_token;const id=kind==='operator'?result.operator_id:result.key_id;if(token&&id&&result.expires_at)setIssued({token,id,expires_at:result.expires_at,description:kind==='operator'?'New operator credential':'New agent credential'});}props.onNotice(message);setReload(x=>x+1);await props.onRefresh();}catch(e){report(props,e);}finally{setBusy(false);}}
  async function create(e:FormEvent){
    e.preventDefault();
    const scope=scoped?{allowed_agent_ids:allowedAgents}:{};
    await mutate('/admin/operators',{label:name,role,ttl_seconds:ttl,...scope},'operator','Scoped operator credential issued.');
    setName('');
  }
  return <div data-testid="identity-view"><RemoteWarning failure={operatorFailure||credentialFailure} onRetry={()=>setReload(x=>x+1)}/><div className="context-banner"><div><span className="eyebrow">LOCAL IDENTITY & ACCESS</span><h2>Operator identity</h2><p>Separate agent and operator credentials, server-side role checks, expiry and revocation. Bootstrap remains the local recovery owner.</p></div><Badge value={props.me.role}/></div><Panel title="Current access" icon="user"><div className="security-body"><div className="split"><strong>{props.me.bootstrap?'Bootstrap owner':`Operator ${short(props.me.operator_id)}`}</strong><Badge value={props.me.role}/></div><p className="small muted-text">Capabilities granted by the server:</p><div className="chip-row">{props.me.capabilities.map(c=><span className="chip" key={c}>{label(c)}</span>)}</div><p className="small muted-text">Local RBAC only. No enterprise SSO, MFA or verified human identity provider is configured.</p></div></Panel>
    {issued&&<OneTimeCredential issued={issued} onDismiss={()=>setIssued(null)}/>}
    {canManage&&<><Panel title="Issue an operator credential" icon="identity" subtitle="Use a separate analyst credential for policy review. Keys are returned once; only digests are stored.">
      <form className="security-body form-grid" onSubmit={create}>
        <label>Identifier / label<input aria-label="Operator label" value={name} onChange={e=>setName(e.target.value)} required maxLength={80} placeholder="soc-analyst"/></label>
        <label>Role<select aria-label="Operator role" value={role} onChange={e=>setRole(e.target.value)}>
          {['viewer','analyst','responder','owner','session_issuer'].map(r=><option key={r} value={r}>{label(r)}</option>)}
        </select></label>
        <label>Lifetime<select aria-label="Credential lifetime" value={ttl} onChange={e=>setTtl(Number(e.target.value))}>
          <option value={3600}>1 hour</option><option value={86400}>24 hours</option><option value={604800}>7 days</option><option value={2592000}>30 days</option>
        </select></label>
        <button className="primary" data-testid="issue-operator" disabled={busy||!!issued||!name||(scoped&&!allowedAgents.length)}><Icon name="identity" size={16}/>Issue credential</button>
        {scoped&&<label className="issuer-scope">Allowed agents
          <select multiple required aria-label="Allowed agents" size={Math.max(2,Math.min(props.agents.length,5))} value={allowedAgents}
            onChange={e=>setAllowedAgents(Array.from(e.target.selectedOptions, option=>option.value))}>
            {props.agents.map(agent=><option key={agent.agent_id} value={agent.agent_id}>{agent.name}</option>)}
          </select>
          <small>Choose the agents this key may issue and look up sessions for.</small>
        </label>}
      </form>
    </Panel>
    <Panel title="Scoped operator credentials" icon="identity" subtitle="Revocation prevents future requests and stops new event stream pages.">{operators?.length?<div className="table-scroll"><table><thead><tr><th>Operator</th><th>Role</th><th>Expires</th><th>Status</th><th>Action</th></tr></thead><tbody>{operators.map(o=><tr key={o.operator_id}><td><strong>{o.label}</strong><div><code>{short(o.operator_id)}</code></div></td><td><Badge value={o.role}/>{o.allowed_agent_ids&&<div className="small muted-text">{o.allowed_agent_ids.length} allowed {o.allowed_agent_ids.length===1?'agent':'agents'}</div>}</td><td>{timestamp(o.expires_at)}</td><td><Badge value={o.status}/></td><td><button className="danger-outline" disabled={busy||o.status==='revoked'} onClick={()=>{if(window.confirm(`Revoke the scoped credential for ${o.label}?`))void mutate(`/admin/operators/${o.operator_id}/revoke`,{},'none','Operator credential revoked.');}}>Revoke</button></td></tr>)}</tbody></table></div>:<Empty>No separate operator credentials. Bootstrap owner remains available.</Empty>}</Panel>
    <Panel title="Agent credentials" icon="agent" subtitle="Rotation issues a new key and revokes the previous one atomically." action={props.agents.length?<select aria-label="Select credential agent" value={agentId} onChange={e=>{setSelected(e.target.value);}}>{props.agents.map(a=><option key={a.agent_id} value={a.agent_id}>{a.name}</option>)}</select>:undefined}><div className="security-body">{agentId&&<button className="primary" disabled={busy||!!issued} onClick={()=>void mutate(`/admin/agents/${agentId}/credentials`,{ttl_seconds:86400},'agent','New agent credential issued.')}>Issue agent key (24h)</button>}</div>{agentId&&credentials?.length?<div className="table-scroll"><table><thead><tr><th>Key ID</th><th>expires</th><th>Status</th><th>Action</th></tr></thead><tbody>{credentials.map(k=><tr key={k.key_id}><td><code>{k.key_id}</code></td><td>{timestamp(k.expires_at)}</td><td><Badge value={k.status}/></td><td><div className="card-actions"><button className="secondary" disabled={busy||!!issued||k.status==='revoked'} onClick={()=>{if(window.confirm('Rotate this agent key now? The previous key will immediately stop authenticating. Update the connected agent with the replacement.'))void mutate(`/admin/credentials/${k.key_id}/rotate`,{ttl_seconds:86400},'agent','Agent key rotated. Previous credential revoked.');}}>Rotate</button><button className="danger-outline" disabled={busy||k.status==='revoked'} onClick={()=>{if(window.confirm('Revoke this agent credential?'))void mutate(`/admin/credentials/${k.key_id}/revoke`,{},'none','Agent credential revoked.');}}>Revoke</button></div></td></tr>)}</tbody></table></div>:<Empty>{agentId?'No credential records loaded.':'Register an agent first.'}</Empty>}</Panel></>}
  </div>;
}
