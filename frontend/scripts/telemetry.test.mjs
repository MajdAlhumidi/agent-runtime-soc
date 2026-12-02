import assert from 'node:assert/strict';
import test from 'node:test';
import {activityBuckets, activityTickLabels} from '../src/telemetry.ts';

const now = Date.UTC(2026, 11, 1, 17) / 1000;
const day = 86400;

function event(seq, event_type, decision_id = null, decision = null, occurred_at = now - 60 + seq) {
  return {seq, event_type, decision_id, decision, occurred_at};
}

test('eight linked evaluations yield seven canonical decisions in both charts', () => {
  const journal = [
    event(1, 'policy.decision', 'discount', 'REQUIRE_APPROVAL'),
    event(2, 'auth.rejected', null, 'DENY'),
    event(3, 'policy.decision', 'denied', 'DENY'),
    event(4, 'policy.decision', null, 'DENY'),
    event(5, 'policy.decision', 'discount', 'ALLOW'),
    event(6, 'tool.outcome', 'discount'),
    ...Array.from({length: 5}, (_, n) => event(n + 7, 'policy.decision', `allowed-${n}`, 'ALLOW')),
  ].reverse();
  for (const range of ['loaded', '24h', '7d']) {
    const result = activityBuckets(journal, range, now);
    assert.deepEqual(result.totals, {policy: 7, outcomes: 1, other: 3});
    assert.deepEqual(result.distribution, {allowed: 6, denied: 1, review: 0, outcomes: 1, total: 7});
    assert.equal(result.buckets.reduce((sum, bucket) => sum + bucket.policy, 0), result.distribution.total);
    assert.equal(result.total, journal.length);
  }
});

test('the range applies to both charts and operator rejection updates the decision', () => {
  const journal = [
    event(1, 'policy.decision', 'old', 'ALLOW', now - day * 2),
    event(2, 'policy.decision', 'rejected', 'REQUIRE_APPROVAL', now - day - 1),
    event(3, 'approval.rejected', 'rejected', 'DENY', now - day),
    event(4, 'tool.outcome', 'old', null),
    event(5, 'policy.decision', 'future', 'ALLOW', now + 1),
  ];
  const recent = activityBuckets(journal, '24h', now);
  assert.deepEqual(recent.totals, {policy: 1, outcomes: 1, other: 0});
  assert.deepEqual(recent.distribution, {allowed: 0, denied: 1, review: 0, outcomes: 0, total: 1});
  const week = activityBuckets(journal, '7d', now);
  assert.deepEqual(week.totals, {policy: 2, outcomes: 1, other: 1});
  assert.deepEqual(week.distribution, {allowed: 1, denied: 1, review: 0, outcomes: 1, total: 2});
});

test('same-day and repeated-date ticks remain distinct', () => {
  const start = new Date(2026, 10, 30, 19).getTime() / 1000;
  const ticks = activityTickLabels(start, start + 27 * 3600);
  assert.equal(new Set(ticks).size, 3);
  assert.match(ticks[1], /1 Dec.*\d\d:\d\d/);
  assert.match(ticks[2], /1 Dec.*\d\d:\d\d/);
  assert.deepEqual(activityTickLabels(start, start + 3600), ['19:00', '19:30', '20:00']);
  assert.equal(new Set(activityTickLabels(start, start + 7 * day)).size, 3);
});
