// W2: instant settlement under load. Every customer pays the instant-settlement
// merchant (Chai Corner, sandbox book); each payment must be settled in the ledger
// AND receipted on QasidChain (QBFT, 4 validators). The client polls the payment
// until its settlement is "final" and records how long that took.
// Server-side truth (payment succeeded -> receipt in a block) comes from
// chain_settlements.finality_ms and is summarised by chain/bin/measure.
//   bin/bench instant_settlement            (RATE=40 DURATION=60s by default)
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Trend, Counter } from 'k6/metrics';
import { BASE, F, uuid } from './lib.js';

const finality = new Trend('settlement_final_ms', true);   // confirm response -> client sees "final"
const notFinal = new Counter('settlement_not_final');
const paid = new Counter('payments_paid');
// W3: count throttled answers explicitly (W2's 100/s run: 84% "failed" were these 429s -
// one API key creating 100 intents/s AND polling ~4x/s per open payment, against the
// production per-key limit of 50/s). Run the bench with the limit raised for the bench key
// (script/perf/bench_suite.sh does THROTTLE_API_PER_SECOND=1000), never by weakening prod.
const throttled = new Counter('status_429');
const notModified = new Counter('poll_304_not_modified');

export const options = {
  scenarios: { pay: { executor: 'constant-arrival-rate', rate: Number(__ENV.RATE || 40), timeUnit: '1s',
                      duration: __ENV.DURATION || '60s', preAllocatedVUs: 150, maxVUs: 600 } },
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
  thresholds: { settlement_final_ms: ['p(95)<2500'], http_req_failed: ['rate<0.01'] },
};

export default function () {
  const mh = { Authorization: `Bearer ${F.api_key}`, 'Idempotency-Key': uuid(), Host: 'web' };
  const pi = http.post(`${BASE}/api/v1/payment_intents`, { amount: String(10000 + Math.floor(Math.random() * 90000)), description: 'bench instant' },
    { headers: mh, tags: { name: 'create_intent' } });
  if (pi.status === 429) throttled.add(1);
  if (pi.status !== 201) return;
  const body = pi.json();
  const c = Math.floor(Math.random() * F.tokens.length);
  const r = http.post(`${BASE}/api/v1/payment_intents/${body.id}/confirm`, { client_secret: body.client_secret },
    { headers: { Authorization: `Bearer ${F.tokens[c]}`, 'Idempotency-Key': uuid(), Host: 'web' }, tags: { name: 'confirm' } });
  if (!check(r, { 'paid': (x) => x.status === 200 })) return;
  paid.add(1);
  const t0 = Date.now();
  let etag = null;
  for (let i = 0; i < 40; i++) {           // up to 10 s
    sleep(0.25);
    // W3: conditional GET - a 304 (no body, no JSON render) until the payment changes
    const ph = { Authorization: `Bearer ${F.api_key}`, Host: 'web' };
    if (etag) ph['If-None-Match'] = etag;
    const g = http.get(`${BASE}/api/v1/payment_intents/${body.id}`, { headers: ph, tags: { name: 'poll_settlement' },
                                                                      responseCallback: http.expectedStatuses(200, 304) });
    if (g.status === 429) throttled.add(1);
    if (g.status === 304) { notModified.add(1); continue; }
    if (g.status === 200) etag = g.headers['Etag'] || g.headers['ETag'] || etag;
    const s = g.status === 200 ? g.json('settlement') : null;
    if (s && s.chain && s.chain.status === 'final') { finality.add(Date.now() - t0); return; }
  }
  notFinal.add(1);
}
