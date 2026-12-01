import type {Decision, EventRecord} from './types';

export type ActivityRange = 'loaded' | '24h' | '7d';
export type ActivityBucket = {start: number; end: number; policy: number; outcomes: number; other: number};

/** Exact buckets over the loaded journal. No extrapolation or synthetic traffic. */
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
  for (const event of valid) {
    if (event.occurred_at < start || event.occurred_at > end) continue;
    const bucket = buckets[Math.min(bucketCount - 1, Math.floor((event.occurred_at - start) / width))];
    if (!bucket) continue;
    if (event.event_type === 'policy.decision') bucket.policy++;
    else if (event.event_type.endsWith('.outcome')) bucket.outcomes++;
    else bucket.other++;
  }
  const totals = buckets.reduce((t, b) => ({policy: t.policy + b.policy, outcomes: t.outcomes + b.outcomes, other: t.other + b.other}), {policy: 0, outcomes: 0, other: 0});
  const peak = Math.max(0, ...buckets.map(b => b.policy + b.outcomes + b.other));
  const ceiling = Math.max(4, Math.ceil(peak / 4) * 4);
  return {buckets, totals, start, end, peak, ceiling, total: totals.policy + totals.outcomes + totals.other};
}

export function decisionDistribution(records: readonly Decision[]) {
  const allowed = records.filter(item => item.decision === 'ALLOW').length;
  const denied = records.filter(item => item.decision === 'DENY').length;
  const review = records.filter(item => item.decision === 'REQUIRE_APPROVAL').length;
  const outcomes = records.filter(item => !!item.outcome_status).length;
  return {allowed, denied, review, other: records.length - allowed - denied - review, outcomes, total: records.length};
}
