import http from 'k6/http';
export const BASE = __ENV.BASE || 'http://web:3000';
export const F = JSON.parse(open('/bench/fixtures.json'));
export function uuid() { return 'k6-' + Math.random().toString(36).slice(2) + Date.now().toString(36) + Math.random().toString(36).slice(2, 6); }
export function transfer(token, to, amount, key) {
  return http.post(`${BASE}/api/v1/transfers`, { to, amount: String(amount), mode: 'test' },
    { headers: { Authorization: `Bearer ${token}`, 'Idempotency-Key': key || uuid(), Host: 'web' }, tags: { name: 'transfer' } });
}
