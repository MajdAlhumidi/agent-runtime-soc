import type {EventRecord} from './types';

export type ActivityRange = 'loaded' | '24h' | '7d';
export type ActivityBucket = {start: number; end: number; policy: number; outcomes: number; other: number};

const outcomes = new Set(['llm.outcome', 'tool.outcome', 'memory.outcome']);

/** Both charts count the latest linked decision per ID in the same loaded journal window. */
export function activityBuckets(events: readonly EventRecord[], range: ActivityRange, snapshot: number, bucketCount = 12) {
  const valid = events.filter(event => Number.isFinite(event.occurred_at));
  const timestamps = valid.map(event => event.occurred_at);
  const first = timestamps.length ? Math.min(...timestamps) : snapshot;
  const last = timestamps.length ? Math.max(...timestamps) : snapshot;
  const end = range === 'loaded' ? Math.floor(last / 60) * 60 + 60 : snapshot;
  const start = range === 'loaded' ? Math.min(Math.floor(first / 60) * 60, end - 120) : end - (range === '24h' ? 86400 : 604800);
  const width = (end - start) / bucketCount;
  const buckets: ActivityBucket[] = Array.from({length: bucketCount}, (_, i) => ({
    start: start + i * width, end: start + (i + 1) * width, policy: 0, outcomes: 0, other: 0,
  }));
  const visible = valid.filter(event => event.occurred_at >= start && event.occurred_at <= end);
  const latestDecisions = new Map<string, EventRecord>();
  const recordedOutcomes = new Set<string>();
  for (const event of visible) {
    if (!event.decision_id) continue;
    if (outcomes.has(event.event_type)) recordedOutcomes.add(event.decision_id);
    if (event.event_type !== 'policy.decision' && event.event_type !== 'approval.rejected') continue;
    if (event.decision !== 'ALLOW' && event.decision !== 'DENY' && event.decision !== 'REQUIRE_APPROVAL') continue;
    const previous = latestDecisions.get(event.decision_id);
    if (!previous || previous.seq < event.seq) latestDecisions.set(event.decision_id, event);
  }
  const distribution = {allowed: 0, denied: 0, review: 0, outcomes: 0, total: 0};
  for (const event of visible) {
    const bucket = buckets[Math.min(bucketCount - 1, Math.floor((event.occurred_at - start) / width))];
    if (!bucket) continue;
    if (event.decision_id && latestDecisions.get(event.decision_id) === event) {
      latestDecisions.delete(event.decision_id);
      bucket.policy++;
      distribution.total++;
      if (event.decision === 'ALLOW') distribution.allowed++;
      else if (event.decision === 'DENY') distribution.denied++;
      else distribution.review++;
      if (recordedOutcomes.has(event.decision_id)) distribution.outcomes++;
    } else if (outcomes.has(event.event_type)) {
      bucket.outcomes++;
    } else {
      bucket.other++;
    }
  }
  const totals = buckets.reduce((t, b) => ({policy: t.policy + b.policy, outcomes: t.outcomes + b.outcomes, other: t.other + b.other}), {policy: 0, outcomes: 0, other: 0});
  const peak = Math.max(0, ...buckets.map(b => b.policy + b.outcomes + b.other));
  const ceiling = Math.max(4, Math.ceil(peak / 4) * 4);
  return {buckets, totals, distribution, start, end, ceiling, total: totals.policy + totals.outcomes + totals.other};
}

export function activityTickLabels(start: number, end: number) {
  const ticks = [start, (start + end) / 2, end].map(value => new Date(value * 1000));
  const dates = new Set(ticks.map(tick => tick.toDateString()));
  const years = new Set(ticks.map(tick => tick.getFullYear()));
  const options: Intl.DateTimeFormatOptions = {};
  if (dates.size > 1) Object.assign(options, {day: 'numeric', month: 'short'});
  if (years.size > 1) options.year = 'numeric';
  if (dates.size < ticks.length || end - start <= 86400) Object.assign(options, {hour: '2-digit', minute: '2-digit'});
  const formatter = new Intl.DateTimeFormat('en-GB', options);
  const labels = ticks.map(tick => formatter.format(tick));
  if (new Set(labels).size === ticks.length) return labels;
  // Include the offset when a daylight-saving transition repeats a local hour.
  const precise = new Intl.DateTimeFormat('en-GB', {...options, hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'shortOffset'});
  return ticks.map(tick => precise.format(tick));
}
