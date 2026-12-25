// S2: 50 simultaneous Rs 100 transfers from a wallet holding exactly Rs 500.
// Correct system: exactly 5 x 201, 45 x 402 insufficient funds, balance = 0, never negative.
import { check } from 'k6';
import exec from 'k6/execution';
import { Counter } from 'k6/metrics';
import { F, transfer } from './lib.js';
const ok = new Counter('transfers_ok'), nsf = new Counter('transfers_nsf'), other = new Counter('transfers_other');
export const options = { scenarios: { burst: { executor: 'per-vu-iterations', vus: 50, iterations: 1 } } };
export default function () {
  const r = transfer(F.victim_token, F.emails[exec.vu.idInTest % F.emails.length], 10000);
  if (r.status === 201) ok.add(1); else if (r.status === 402) nsf.add(1); else { other.add(1); console.log('other', r.status, r.json('error.code')); }
  check(r, { 'no 5xx': (x) => x.status < 500 });
}
