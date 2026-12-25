// W8 bots A/B: what do the bot defences (behaviour score + honeytoken payee check + signature
// check path) cost on the hot P2P transfer path? Same load twice: BOT_DEFENCES=on, then off.
//   docker compose --profile bench run --rm -e LABEL=on k6 run /bench/w8_bots_ab.js
// Fixed sender -> payee pairs (i -> i+1): after the warm-up every payee is known, like real
// users paying people they pay, so the score is computed but nobody is stepped-up.
import { check } from 'k6';
import { F, transfer } from './lib.js';
export const options = {
  scenarios: { steady: { executor: 'constant-arrival-rate', rate: Number(__ENV.RATE || 120), timeUnit: '1s', duration: __ENV.DURATION || '40s',
                         preAllocatedVUs: 100, maxVUs: 300 } },
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};
export default function () {
  const n = Math.min(F.tokens.length, 1000);
  const a = Math.floor(Math.random() * n);
  const r = transfer(F.tokens[a], F.emails[(a + 1) % n], 100 + Math.floor(Math.random() * 400));
  check(r, { '201 created': (x) => x.status === 201 });
}
export function handleSummary(d) {
  const m = d.metrics['http_req_duration{name:transfer}'] || d.metrics.http_req_duration;
  const out = { label: __ENV.LABEL || 'run', rate: Number(__ENV.RATE || 120), reqs: d.metrics.http_reqs.values.count,
                ok_rate: d.metrics.checks ? d.metrics.checks.values.rate : null, ms: m.values };
  return { stdout: JSON.stringify(out) + '\n' };
}
