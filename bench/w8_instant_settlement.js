// W8: instant settlement at a fixed arrival rate (40 / 100 / 130 payments/s), spread over many
// API keys of the instant merchant (no throttle change: each key stays under 50/s and 1500/min).
// No client polling (it would only measure the API, and multiply the request rate by ~4):
// the server-side truth - payment succeeded -> receipt in a final QBFT block - is
// chain_settlements.finality_ms, summarised by chain/bin/measure <since> <name>.
//   docker compose --profile bench run --rm k6 run -e RATE=100 -e DURATION=60s /bench/w8_instant_settlement.js
import http from 'k6/http';
import { check } from 'k6';
import { Counter } from 'k6/metrics';
const BASE = __ENV.BASE || 'http://web:3000';
const F = JSON.parse(open('/bench/w8_chain_fixtures.json'));
const paid = new Counter('payments_paid');
const throttled = new Counter('status_429');
const failed = new Counter('payments_failed');
function uuid() { return 'k6w8-' + Math.random().toString(36).slice(2) + Date.now().toString(36) + Math.random().toString(36).slice(2, 6); }

export const options = {
  scenarios: { pay: { executor: 'constant-arrival-rate', rate: Number(__ENV.RATE || 40), timeUnit: '1s',
                      duration: __ENV.DURATION || '60s', preAllocatedVUs: 200, maxVUs: 800 } },
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
  thresholds: { payments_failed: ['count<1'] },
};

export default function () {
  const key = F.api_keys[(__ITER + __VU) % F.api_keys.length];
  const pi = http.post(`${BASE}/api/v1/payment_intents`, { amount: String(10000 + Math.floor(Math.random() * 90000)), description: 'w8 chain load' },
    { headers: { Authorization: `Bearer ${key}`, 'Idempotency-Key': uuid(), Host: 'web' }, tags: { name: 'create_intent' } });
  if (pi.status === 429) { throttled.add(1); failed.add(1); return; }
  if (pi.status !== 201) { failed.add(1); return; }
  const body = pi.json();
  const tok = F.tokens[Math.floor(Math.random() * F.tokens.length)];
  const r = http.post(`${BASE}/api/v1/payment_intents/${body.id}/confirm`, { client_secret: body.client_secret },
    { headers: { Authorization: `Bearer ${tok}`, 'Idempotency-Key': uuid(), Host: 'web' }, tags: { name: 'confirm' } });
  if (r.status === 429) throttled.add(1);
  if (check(r, { paid: (x) => x.status === 200 })) paid.add(1); else failed.add(1);
}
