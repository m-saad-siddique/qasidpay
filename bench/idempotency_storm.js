// S3: the same request (same Idempotency-Key) fired 50 times at once — a client
// retrying aggressively. Correct: exactly ONE transfer; others replay or get 409.
import exec from 'k6/execution';
import { Counter } from 'k6/metrics';
import { F, transfer } from './lib.js';
const created = new Counter('status_201'), conflict = new Counter('status_409'), replay = new Counter('replayed');
// W3 fix: the key must be made ONCE per test run. Top-level code runs in every VU's own
// init, so `Date.now()` there gave each VU (ms apart) a DIFFERENT key - 20-25 distinct keys
// and as many transfers, i.e. the bench no longer tested idempotency. setup() runs once.
export function setup() { return { key: 'storm-' + (__ENV.RUN || Date.now()) }; }
export const options = { scenarios: { storm: { executor: 'per-vu-iterations', vus: 50, iterations: 1 } } };
export default function (data) {
  const r = transfer(F.tokens[0], F.emails[1], 777, data.key);
  if (r.status === 201) { created.add(1); if (r.headers['Idempotent-Replayed'] || r.headers['idempotent-replayed']) replay.add(1); }
  if (r.status === 409) conflict.add(1);
}
