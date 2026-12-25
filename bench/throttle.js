// S5: one API key sends 200 req/s for 10 s; the limit is 50 req/s per key.
import http from 'k6/http';
import { Counter } from 'k6/metrics';
import { BASE, F } from './lib.js';
const allowed = new Counter('allowed'), limited = new Counter('throttled_429');
export const options = { scenarios: { flood: { executor: 'constant-arrival-rate', rate: 200, timeUnit: '1s', duration: '10s', preAllocatedVUs: 50, maxVUs: 200 } } };
export default function () {
  const r = http.get(`${BASE}/api/v1/balance`, { headers: { Authorization: `Bearer ${F.api_key}`, Host: 'web' } });
  if (r.status === 429) limited.add(1); else if (r.status === 200) allowed.add(1);
}
