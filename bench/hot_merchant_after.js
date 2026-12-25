// S4: every customer pays the SAME merchant -> one hot ledger row (merchant pending).
// Create intent (merchant API) + confirm (customer API) per iteration.
import http from 'k6/http';
import { check } from 'k6';
import { BASE, F, uuid } from './lib.js';
export const options = {
  scenarios: { pay: { executor: 'constant-arrival-rate', rate: Number(__ENV.RATE || 150), timeUnit: '1s', duration: '30s', preAllocatedVUs: 200, maxVUs: 500 } },
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};
export default function () {
  const h = { Authorization: `Bearer ${F.api_key}`, 'Idempotency-Key': uuid(), Host: 'web' };
  const pi = http.post(`${BASE}/api/v1/payment_intents`, { amount: '25000', description: 'bench' }, { headers: h, tags: { name: 'create_intent' } });
  if (pi.status !== 201) return;
  const body = pi.json();
  const c = Math.floor(Math.random() * F.tokens.length);
  const r = http.post(`${BASE}/api/v1/payment_intents/${body.id}/confirm`, { client_secret: body.client_secret },
    { headers: { Authorization: `Bearer ${F.tokens[c]}`, 'Idempotency-Key': uuid(), Host: 'web' }, tags: { name: 'confirm' } });
  check(r, { 'paid': (x) => x.status === 200 });
}
