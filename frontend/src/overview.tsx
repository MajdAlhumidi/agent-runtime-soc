import {useState} from 'react';
import {timestamp, short, label} from './api';
import {Icon} from './icons';
import {Panel, Metric, Badge, Empty} from './ui';
import {activityBuckets, activityTickLabels} from './telemetry';
import type {ActivityRange} from './telemetry';
import {EventTable, IncidentList, DecisionTable} from './tables';
import type {ConsoleData, EventRecord, Tab} from './types';

type Telemetry = ReturnType<typeof activityBuckets>;

function ActivityChart({result, eventCount, range, setRange}: {
  result: Telemetry; eventCount: number; range: ActivityRange; setRange: (range: ActivityRange) => void;
}) {
  const ranges: {key: ActivityRange; text: string}[] = [{key:'loaded', text:'Recent'}, {key:'24h',text:'24h'}, {key:'7d',text:'7d'}];
  return <Panel title="Runtime activity" subtitle="Journal records grouped by time" icon="activity" className="activity-panel" action={<div className="segmented" role="group" aria-label="Activity chart time range">{ranges.map(r => <button key={r.key} type="button" aria-pressed={range === r.key} onClick={() => setRange(r.key)}>{r.text}</button>)}</div>}>
    <div className="activity-content" data-testid="activity-chart">
      <div className="chart-summary"><div><strong>{result.total.toLocaleString()}</strong><span> events in view</span></div><div className="chart-window"><Icon name="clock" size={14}/>{timestamp(result.start)} — {timestamp(result.end)}</div></div>
      <div className="chart-legend"><span><i className="swatch policy"/>Policy decisions · <b data-testid="activity-policy-count">{result.totals.policy}</b></span><span><i className="swatch outcomes"/>Execution outcomes · <b>{result.totals.outcomes}</b></span><span title="Includes authentication rejections and earlier evaluations of the same decision"><i className="swatch other"/>Other events · <b data-testid="activity-other-count">{result.totals.other}</b></span></div>
      <div className="histogram" role="img" aria-label={`${result.total} loaded events: ${result.totals.policy} policy decisions, ${result.totals.outcomes} execution outcomes, ${result.totals.other} other events. ${timestamp(result.start)} to ${timestamp(result.end)}.`}>
        <div className="chart-axis-y">{[4,3,2,1,0].map(n => <span key={n}>{result.ceiling * n / 4}</span>)}</div>
        <div className="chart-plot"><div className="grid-lines" aria-hidden="true">{[0,1,2,3,4].map(n => <div key={n}/>)}</div>
          <div className="bars">{result.buckets.map((b,index) => <div className="bar-column" key={index} title={`${timestamp(b.start)} – ${timestamp(b.end)}\n${b.policy+b.outcomes+b.other} events (${b.policy} policy, ${b.outcomes} outcome, ${b.other} other)`}><div className="bar-stack" style={{height:`${(b.policy+b.outcomes+b.other)/result.ceiling*100}%`}}>{b.other > 0 && <span className="bar-segment other" style={{flex:b.other}}/>}{b.outcomes > 0 && <span className="bar-segment outcomes" style={{flex:b.outcomes}}/>}{b.policy > 0 && <span className="bar-segment policy" style={{flex:b.policy}}/>}</div></div>)}</div>
          {!result.total && <div className="chart-empty">No loaded events in this window</div>}
          <div className="chart-axis-x">{activityTickLabels(result.start, result.end).map((tick, index) => <span key={index}>{tick}</span>)}</div>
        </div>
      </div>
      <div className="chart-note"><Icon name="info" size={13}/> Both charts use the selected window in the {eventCount.toLocaleString()} loaded journal records.</div>
    </div>
  </Panel>;
}

function DecisionChart({distribution, onOpen}: {distribution: Telemetry['distribution']; onOpen: () => void}) {
  const segments = [{name:'Allowed', value:distribution.allowed, color:'var(--teal)'}, {name:'Denied',value:distribution.denied,color:'var(--red)'}, {name:'Needs approval',value:distribution.review,color:'var(--amber)'}];
  let angle = 0;
  const ring = distribution.total ? `conic-gradient(${segments.filter(s => s.value > 0).map(s => {const from=angle; angle+=s.value/distribution.total*360; return `${s.color} ${from}deg ${angle}deg`;}).join(', ')})` : 'var(--surface-raised)';
  return <Panel title="Policy decisions" subtitle="Authorization distribution" icon="shield" className="distribution-panel" action={<button className="quiet" onClick={onOpen}>Details <Icon name="chevron" size={14}/></button>}>
    <div className="distribution-content" data-testid="decision-distribution"><div className="donut" style={{background:ring}} role="img" aria-label={`${distribution.total} loaded decisions, ${distribution.allowed} allowed, ${distribution.denied} denied, ${distribution.review} require approval`}><div className="donut-center"><strong>{distribution.total.toLocaleString()}</strong><span>Decisions</span></div></div>
      <div className="distribution-legend">{segments.map(s => <div key={s.name}><span><i style={{background:s.color}}/>{s.name}</span><strong>{s.value.toLocaleString()}</strong></div>)}</div>
      <div className="outcome-strip"><span className="outcome-strip-icon"><Icon name="link" size={16}/></span><div><strong>{distribution.outcomes}/{distribution.total} with outcomes</strong><small>Outcomes are independent of authorization.</small></div></div>
    </div>
  </Panel>;
}

export function Overview({data, snapshot, onNavigate, onEvent, onTrace, onIncident}: {
  data: ConsoleData; snapshot: number; onNavigate: (tab: Tab) => void; onEvent: (event: EventRecord) => void; onTrace: (id: string) => void; onIncident: (id: string) => void;
}) {
  const [range, setRange] = useState<ActivityRange>('loaded');
  const telemetry = activityBuckets(data.events, range, snapshot);
  const active = data.sessions.filter(s => s.status === 'active').length;
  const frozen = data.sessions.filter(s => s.status === 'frozen').length;
  const review = data.incidents.filter(i => i.status !== 'resolved').sort((a,b) => b.risk_score-a.risk_score || b.updated_at-a.updated_at);
  const waiting = data.pending.filter(p => !p.active_approval_id).length;
  const observed = data.agents.filter(a => a.observed_paths.some(path => path !== 'runtime_reported')).length;
  return <>
    <div className="metrics overview-metrics">
      <Metric label="REGISTERED AGENTS" value={data.agents.length} sub={`${observed} with gateway evidence`} icon="agent" tone="blue" onClick={() => onNavigate('Agents')}/>
      <Metric label="ACTIVE SESSIONS" value={active} sub={`${frozen} frozen · loaded sessions`} icon="activity" tone="teal" onClick={() => onNavigate('Agents')}/>
      <Metric label="OPEN INCIDENTS" value={review.length} sub="Evidence-linked reviews · loaded" icon="incident" tone="amber" onClick={() => onNavigate('Incidents')}/>
      <Metric label="AWAITING APPROVAL" value={waiting} sub="Exact actions pending · loaded" icon="approval" tone="violet" onClick={() => onNavigate('Approvals')}/>
    </div>
    <div className="overview-charts"><ActivityChart result={telemetry} eventCount={data.events.length} range={range} setRange={setRange}/><DecisionChart distribution={telemetry.distribution} onOpen={() => onNavigate('Decisions')}/></div>
    <div className="section-caption"><h2>Operations queue</h2><span>Latest records · inspect the evidence before responding</span></div>
    <div className="overview-grid">
      <Panel title="Recent security events" subtitle="Redacted audit journal" icon="events" action={<button className="quiet" onClick={() => onNavigate('Events')}>All events <Icon name="arrow" size={14}/></button>}><EventTable events={data.events.slice(0,6)} agents={data.agents} compact onOpen={onEvent} onTrace={onTrace}/></Panel>
      <Panel title="Incident queue" subtitle="Prioritized by recorded heuristic risk" icon="incident" action={<button className="quiet" onClick={() => onNavigate('Incidents')}>View all <Icon name="arrow" size={14}/></button>}><IncidentList incidents={review.slice(0,5)} onOpen={onIncident} compact/><div className="panel-footnote"><Icon name="info" size={14}/> Risk and signal confidence are distinct.</div></Panel>
    </div>
    <Panel title="Decision-to-outcome traces" subtitle="Policy authorization is not proof that execution occurred." icon="decisions" action={<button className="quiet" onClick={() => onNavigate('Decisions')}>All traces <Icon name="arrow" size={14}/></button>}><DecisionTable decisions={data.decisions.slice(0,7)} onTrace={onTrace} compact/></Panel>
    <Panel title="Agent coverage snapshot" subtitle="Declared integrations and recorded protected adapter activity" icon="scope" action={<button className="quiet" onClick={() => onNavigate('Security Posture')}>Security posture <Icon name="arrow" size={14}/></button>}>
      {data.agents.length ? <div className="coverage-summary">{data.agents.slice(0,8).map(a => <div className="coverage-summary-row" key={a.agent_id}><div className="entity-cell"><span className="event-icon blue"><Icon name="agent" size={19}/></span><div className="entity-copy"><strong>{a.name}</strong><small>{a.framework} · {short(a.agent_id)}</small></div></div><div className="chip-row">{a.observed_paths.length ? a.observed_paths.map(path => <span className="chip" key={path}>{label(path)}</span>) : <span className="muted-text small">No observed paths</span>}</div><span className="muted-text small">Policy v{a.policy_version}</span><Badge value={a.status}/></div>)}</div> : <Empty>Register an agent to establish adapter evidence.</Empty>}
    </Panel>
  </>;
}
