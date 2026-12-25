// W3: P2P transfers at a CONSTANT arrival rate (RATE/s for DUR) - used by
// script/perf/puma_matrix.sh and bin/perf-check. 422 risk_velocity = AML rule, expected.
import { check } from 'k6';
import { F, transfer } from './lib.js';
export const options = {
  scenarios: { c: { executor: 'constant-arrival-rate', rate: Number(__ENV.RATE || 300), timeUnit: '1s', duration: __ENV.DUR || '20s', preAllocatedVUs: 200, maxVUs: 600 } },
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};
export default function () {
  const n = F.tokens.length;
  const a = Math.floor(Math.random() * n); const b = (a + 1 + Math.floor(Math.random() * 2)) % n;   // W8: each user pays 2 regular payees (a random mesh is a mule pattern the behaviour-risk score rightly blocks)
  const r = transfer(F.tokens[a], F.emails[b], 100 + Math.floor(Math.random() * 900));
  check(r, { '201 created': (x) => x.status === 201 });
}
