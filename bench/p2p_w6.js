// S1: steady P2P load across 2,000 wallets. What throughput and latency do we get?
import { check } from 'k6';
import { F, transfer } from './lib.js';
export const options = {
  scenarios: { ramp: { executor: 'ramping-arrival-rate', startRate: 50, timeUnit: '1s', preAllocatedVUs: 200, maxVUs: 600,
    stages: [{ target: 150, duration: '15s' }, { target: 300, duration: '15s' }, { target: 450, duration: '15s' }, { target: 450, duration: '15s' }] } },
  thresholds: { 'http_req_failed{name:transfer}': ['rate<0.01'], 'http_req_duration{name:transfer}': ['p(95)<500'] },
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};
export default function () {
  const n = F.tokens.length;
  const a = Math.floor(Math.random() * n); const b = (a + 1 + Math.floor(Math.random() * 2)) % n;   // W8: each user pays 2 regular payees (a random mesh is a mule pattern the behaviour-risk score rightly blocks)
  const r = transfer(F.tokens[a], F.emails[b], 100 + Math.floor(Math.random() * 900));
  check(r, { '201 created': (x) => x.status === 201 });
  if (r.status !== 201) console.log('FAIL', r.status, r.status ? r.json('error.code') : r.error);
}
