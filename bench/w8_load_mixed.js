// W8 load: mixed money traffic for the soak / spike / chaos / burst drills (redteam/load/*.sh).
//   P2P transfers (fixed pairs i -> i+1: known payees, like real users)  ~40 %
//   merchant payments to the INSTANT merchant (create intent + customer confirm) ~30 %
//   partial refunds (Rs 20) of a payment this VU made earlier              ~4 %
//   reads (customer balance, merchant payment lookup)                      ~26 %
// Every money request carries an Idempotency-Key "w8L-<RUN>-..." and is RETRIED WITH THE SAME KEY
// on a network error / timeout / 5xx / 429 / 409-in-progress (what a correct client does). The
// result of every attempt and every acknowledged (2xx) money operation is printed as one log line,
// which the host-side oracle (redteam/load/oracle.rb) checks against the ledger:
//   W8L R <epoch_ms> <kind> <status> <ms> <try>
//   W8L A <kind> <public_id> <amount> <idem_key> <tries> <replayed>       acknowledged money op
//   W8L F <kind> <idem_key> <last_status> <tries> <error_code>             gave up / refused
// PROFILE=const (RATE, DUR) | spike (BASE_RATE, PEAK_RATE, PRE, HOLD, POST) | burst (VUS, ITERS)
//   docker compose --profile bench run --rm k6 run --log-format raw -e RUN=soak -e RATE=40 -e DUR=30m /bench/w8_load_mixed.js
import http from 'k6/http';
import { sleep } from 'k6';
import { Counter } from 'k6/metrics';

const BASE = __ENV.BASE || 'http://web:3000';
const F = JSON.parse(open('/bench/w8_load_fixtures.json'));
const RUN = __ENV.RUN || 'run';
const MAX_TRIES = Number(__ENV.MAX_TRIES || 6);
const TIMEOUT = __ENV.TIMEOUT || '15s';
const W = { transfer: Number(__ENV.W_TRANSFER || 0.40), pay: Number(__ENV.W_PAY || 0.30), refund: Number(__ENV.W_REFUND || 0.04) };
const acked = new Counter('money_acked');
const gaveUp = new Counter('money_gave_up');
const refused = new Counter('money_refused_4xx');
const retries = new Counter('retries');
const s5xx = new Counter('status_5xx');
const s429 = new Counter('status_429');
const s0 = new Counter('status_0_network');

const kinds = ['transfer', 'pay_create', 'pay_confirm', 'refund', 'read_balance', 'read_pi'];
const thresholds = {};
for (const k of kinds) thresholds[`http_req_duration{name:${k}}`] = ['max>=0'];

function scenario() {
  const p = __ENV.PROFILE || 'const';
  if (p === 'spike') {
    const b = Number(__ENV.BASE_RATE || 30), pk = Number(__ENV.PEAK_RATE || 240);
    return { executor: 'ramping-arrival-rate', startRate: b, timeUnit: '1s', preAllocatedVUs: 200, maxVUs: Number(__ENV.MAXVUS || 1500),
      stages: [{ target: b, duration: __ENV.PRE || '90s' }, { target: pk, duration: '5s' }, { target: pk, duration: __ENV.HOLD || '60s' },
               { target: b, duration: '5s' }, { target: b, duration: __ENV.POST || '120s' }] };
  }
  if (p === 'burst') return { executor: 'per-vu-iterations', vus: Number(__ENV.VUS || 500), iterations: Number(__ENV.ITERS || 4), maxDuration: '10m' };
  return { executor: 'constant-arrival-rate', rate: Number(__ENV.RATE || 40), timeUnit: '1s', duration: __ENV.DUR || '60s',
           preAllocatedVUs: 100, maxVUs: Number(__ENV.MAXVUS || 800) };
}
export const options = { scenarios: { mix: scenario() }, summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'], thresholds,
                         discardResponseBodies: false };

let seq = 0;
function key(kind) { seq += 1; return `w8L-${RUN}-${kind[0]}${__VU}x${seq}x${Math.random().toString(36).slice(2, 8)}`; }
function retryable(r) {
  if (r.status === 0 || r.status >= 500 || r.status === 429) return true;
  if (r.status === 409) { try { return r.json('error.type') === 'idempotency_error'; } catch (e) { return false; } }
  return false;
}
function count(r) {
  if (r.status === 0) s0.add(1); else if (r.status >= 500) s5xx.add(1); else if (r.status === 429) s429.add(1);
}
// One money operation with retries on the SAME key and the SAME body.
function money(kind, url, body, headers) {
  let r; let t = 0;
  for (t = 1; t <= MAX_TRIES; t++) {
    r = http.post(url, body, { headers, tags: { name: kind }, timeout: TIMEOUT });
    console.log(`W8L R ${Date.now()} ${kind} ${r.status} ${Math.round(r.timings.duration)} ${t}`);
    count(r);
    if (!retryable(r)) break;
    if (t < MAX_TRIES) { retries.add(1); sleep(Math.min(0.3 * 2 ** (t - 1), 4)); }
  }
  return [r, Math.min(t, MAX_TRIES)];
}
function code(r) { try { return r.json('error.code') || r.json('error.type') || '-'; } catch (e) { return '-'; } }
function done(kind, r, tries, k, amount, okStatus) {
  if (r.status === okStatus) {
    let id = '-'; try { id = r.json('id'); } catch (e) { /* */ }
    console.log(`W8L A ${kind} ${id} ${amount} ${k} ${tries} ${r.headers['Idempotent-Replayed'] === 'true' ? 1 : 0}`);
    acked.add(1); return id;
  }
  console.log(`W8L F ${kind} ${k} ${r.status} ${tries} ${code(r)}`);
  if (retryable(r)) gaveUp.add(1); else refused.add(1);
  return null;
}
function read(kind, url, headers) {
  const r = http.get(url, { headers, tags: { name: kind }, timeout: TIMEOUT });
  console.log(`W8L R ${Date.now()} ${kind} ${r.status} ${Math.round(r.timings.duration)} 1`);
  count(r);
}

const paid = [];   // this VU's paid intents (refund candidates)
const n = F.tokens.length;
export default function () {
  const x = Math.random();
  const a = Math.floor(Math.random() * n);
  const tok = F.tokens[a];
  const mkey = F.api_keys[Math.floor(Math.random() * F.api_keys.length)];
  if (x < W.transfer) {
    const amount = 1000 + Math.floor(Math.random() * 9000);
    const k = key('transfer');
    const [r, t] = money('transfer', `${BASE}/api/v1/transfers`, { to: F.emails[(a + 1) % n], amount: String(amount), mode: 'test', note: `w8L-${RUN}` },
      { Authorization: `Bearer ${tok}`, 'Idempotency-Key': k, Host: 'web' });
    done('transfer', r, t, k, amount, 201);
  } else if (x < W.transfer + W.pay) {
    const amount = 10000 + Math.floor(Math.random() * 50000);
    const k1 = key('create');
    const [c, t1] = money('pay_create', `${BASE}/api/v1/payment_intents`, { amount: String(amount), description: `w8L-${RUN}` },
      { Authorization: `Bearer ${mkey}`, 'Idempotency-Key': k1, Host: 'web' });
    if (c.status !== 201) { done('pay_create', c, t1, k1, amount, 201); return; }
    const pi = c.json();
    const k2 = key('pay');
    const [r, t2] = money('pay_confirm', `${BASE}/api/v1/payment_intents/${pi.id}/confirm`, { client_secret: pi.client_secret },
      { Authorization: `Bearer ${tok}`, 'Idempotency-Key': k2, Host: 'web' });
    const id = done('payment', r, t2, k2, amount, 200);
    if (id) paid.push(id);
  } else if (x < W.transfer + W.pay + W.refund && paid.length > 0) {
    const id = paid.shift();
    const k = key('refund');
    const [r, t] = money('refund', `${BASE}/api/v1/payment_intents/${id}/refund`, { amount: '2000', reason: 'requested_by_customer', note: `w8L-${RUN}` },
      { Authorization: `Bearer ${mkey}`, 'Idempotency-Key': k, Host: 'web' });
    done('refund', r, t, k, 2000, 201);
  } else if (Math.random() < 0.6 || paid.length === 0) {
    read('read_balance', `${BASE}/api/v1/balance?mode=test`, { Authorization: `Bearer ${tok}`, Host: 'web' });
  } else {
    read('read_pi', `${BASE}/api/v1/payment_intents/${paid[paid.length - 1]}`, { Authorization: `Bearer ${mkey}`, Host: 'web' });
  }
}
