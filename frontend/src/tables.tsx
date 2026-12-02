import {label, percent, short, timestamp} from './api';
import {Icon} from './icons';
import type {IconName} from './icons';
import {Badge, Empty} from './ui';
import type {Agent, Decision, EventRecord, Incident} from './types';

export function eventPresentation(event: EventRecord): {icon: IconName; tone: string} {
  if (event.event_type === 'policy.decision') return {icon: 'shield', tone: event.decision === 'DENY' ? 'red' : event.decision === 'REQUIRE_APPROVAL' ? 'amber' : 'teal'};
  if (event.event_type.endsWith('.outcome')) return {icon: 'decisions', tone: event.details.status === 'FAILED' ? 'red' : event.details.status === 'UNKNOWN' ? 'amber' : 'blue'};
  if (event.event_type.startsWith('auth.') || event.event_type.startsWith('credential.') || event.event_type.startsWith('operator.')) return {icon: 'identity', tone: event.event_type === 'auth.rejected' ? 'amber' : 'slate'};
  if (event.event_type.startsWith('approval.')) return {icon: 'approval', tone: 'violet'};
  if (event.event_type === 'data.guard_blocked') return {icon: 'shield', tone: 'red'};
  if (event.event_type.startsWith('response.')) return {icon: 'scope', tone: 'amber'};
  return {icon: 'activity', tone: 'slate'};
}

export function EventTable({events, agents = [], onOpen, onTrace, compact = false}: {
  events: EventRecord[]; agents?: Agent[]; onOpen: (event: EventRecord) => void; onTrace: (id: string) => void; compact?: boolean;
}) {
  const names = new Map(agents.map(agent => [agent.agent_id, agent.name]));
  if (!events.length) return <Empty>No security events match the current view.</Empty>;
  return <div className="table-scroll"><table className={compact ? 'event-table compact-table' : 'event-table'}><thead><tr>
    <th>Timestamp</th><th>Event / source</th><th>Agent</th><th>Decision / outcome</th>{!compact && <th>Reason</th>}<th><span className="sr-only">Open trace</span></th>
  </tr></thead><tbody>{events.map(event => {
    const presentation = eventPresentation(event);
    return <tr key={event.event_id}>
      <td className="time-cell"><span>{timestamp(event.occurred_at)}</span><code>#{event.seq}</code></td>
      <td><div className="entity-cell"><span className={`event-icon ${presentation.tone}`}><Icon name={presentation.icon} size={16}/></span><div className="entity-copy"><button className="text-button" onClick={() => onOpen(event)}>{label(event.event_type)}</button><small>{label(event.source)}</small></div></div></td>
      <td>{event.agent_id ? <><span className="cell-primary">{names.get(event.agent_id) || 'Agent'}</span><code title={event.agent_id} className="cell-id">{short(event.agent_id)}</code></> : <span className="muted-text">Unattributed</span>}</td>
      <td>{event.decision ? <Badge value={event.decision}/> : typeof event.details.status === 'string' ? <Badge value={event.details.status}/> : <span className="recorded"><span/>Recorded</span>}</td>
      {!compact && <td className="reason-cell">{event.reason_code ? label(event.reason_code) : '—'}</td>}
      <td className="align-right">{event.decision_id ? <button className="quiet action-link" onClick={() => onTrace(event.decision_id!)}>Trace <Icon name="chevron" size={13}/></button> : <button className="icon-button row-open" title="View event" aria-label={`View event ${event.seq}`} onClick={() => onOpen(event)}><Icon name="chevron" size={16}/></button>}</td>
    </tr>;
  })}</tbody></table></div>;
}

export function DecisionTable({decisions, onTrace, compact = false}: {decisions: Decision[]; onTrace: (id: string) => void; compact?: boolean}) {
  if (!decisions.length) return <Empty>No policy decisions match the current view. Run the documented demo to generate traces.</Empty>;
  return <div className="table-scroll"><table className={compact ? 'decision-table compact-table' : 'decision-table'}><thead><tr>
    {!compact && <th>Updated</th>}<th>Operation / target</th><th>Agent</th><th>Authorization</th><th>Execution evidence</th>{!compact && <th>Credits</th>}<th>Request</th><th><span className="sr-only">Inspect decision</span></th>
  </tr></thead><tbody>{decisions.map(d => <tr key={d.decision_id}>
    {!compact && <td className="time-cell">{timestamp(d.updated_at)}</td>}
    <td><div className="entity-cell"><span className="event-icon blue"><Icon name={d.kind === 'tool' ? 'terminal' : d.kind === 'llm' ? 'spark' : 'server'} size={16}/></span><div className="entity-copy"><strong>{label(d.name)}</strong><small>{d.target} · policy v{d.policy_version}</small></div></div></td>
    <td>{d.agent_name || short(d.agent_id)}</td><td><Badge value={d.decision}/></td>
    <td>{d.outcome_status ? <Badge value={d.outcome_status}/> : <div className="no-outcome"><span className="muted-text">Not recorded</span><small>{label(d.state)}</small></div>}</td>
    {!compact && <td className="number-cell">{d.cost_units.toLocaleString()}</td>}
    <td><code title={d.request_id}>{short(d.request_id)}</code></td><td className="align-right"><button data-testid="open-trace" className="quiet action-link" onClick={() => onTrace(d.decision_id)}>Open trace <Icon name="chevron" size={13}/></button></td>
  </tr>)}</tbody></table></div>;
}

export function RiskScore({score}: {score: number}) {
  const safe = Math.max(0, Math.min(100, score));
  const tier = safe >= 75 ? 'Critical' : safe >= 50 ? 'High' : safe >= 25 ? 'Medium' : 'Low';
  return <div className={`risk-visual ${tier.toLowerCase()}`} title="Heuristic risk score, not a probability of compromise"><div className="risk-value"><strong>{safe}</strong><span>/100</span></div><div className="risk-track" aria-hidden="true"><span style={{width: `${safe}%`}}/></div><span className="risk-tier">{tier}</span></div>;
}

const triggerLabels = new Map([
  ['authorization_review', 'Policy denied'],
  ['budget_limit', 'Budget limit'],
  ['authentication_review', 'Authentication rejected'],
  ['outcome_uncertainty', 'Outcome uncertain'],
  ['agent_reported_review', 'Agent reported'],
  ['protected_content', 'Content blocked'],
  ['operator_permission_review', 'Operator permission denied'],
]);

export function IncidentList({incidents, onOpen, compact = false}: {incidents: Incident[]; onOpen: (id: string) => void; compact?: boolean}) {
  if (!incidents.length) return <Empty icon="check">No incidents in this view.</Empty>;
  return <div className={`incident-list ${compact ? 'compact-incidents' : 'full-incidents'}`}>{incidents.map(i => <button className="incident-row" key={i.incident_id} onClick={() => onOpen(i.incident_id)}>
    <RiskScore score={i.risk_score}/><div className="incident-entity"><strong>{i.agent_name || 'Unattributed activity'}</strong>{i.trigger_signal && <span className="incident-trigger" data-testid="incident-trigger">{triggerLabels.get(i.trigger_signal) ?? label(i.trigger_signal)}</span>}<span><code>{short(i.incident_id)}</code> · {i.evidence_count} evidence {i.evidence_count === 1 ? 'record' : 'records'}</span>{!compact && <small>{timestamp(i.updated_at)}</small>}</div>
    <div className="incident-confidence"><small>Signal confidence</small><strong>{percent(i.confidence)}</strong></div><Badge value={i.status}/><Icon name="chevron" size={16} className="row-chevron"/>
  </button>)}</div>;
}
