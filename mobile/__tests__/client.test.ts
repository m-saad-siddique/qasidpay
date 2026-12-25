// ApiClient behaviour with a fake signer + fake server: every request signed, presence retry keeps
// the SAME Idempotency-Key and body, skew self-heals, expired tokens refresh once (single flight),
// revocation wipes the session.
import {ApiClient, ApiError, Signer, uuidFromBytes, b64urlToBytes} from '../src/api/client';
import {canonicalString, PRESENCE_VERSION} from '../src/security/canonical';

type Call = {url: string; method: string; headers: Record<string, string>; body?: string};

function fakeSigner(log: string[]): Signer {
  let n = 0;
  return {
    signDevice: async p => { log.push('device'); return 'dev:' + p.length; },
    signPresence: async (p, reason) => { log.push('presence:' + reason); return 'pres:' + p.split('\n')[0]; },
    nonce: async () => 'nonce' + String(++n).padStart(20, '0'),
  };
}

function server(responses: Array<(c: Call) => {status: number; body?: any; headers?: Record<string, string>}>) {
  const calls: Call[] = [];
  const fetchImpl = async (url: string, init: any) => {
    const c = {url, method: init.method, headers: init.headers, body: init.body};
    calls.push(c);
    const r = responses.shift()!(c);
    const h = r.headers ?? {};
    return {status: r.status, headers: {get: (k: string) => h[k] ?? null}, text: async () => (r.body === undefined ? '' : JSON.stringify(r.body))};
  };
  return {calls, fetchImpl};
}

const err = (status: number, code: string, message = code) => ({status, body: {error: {type: 'x', code, message}}});

function client(responses: any[], log: string[] = []) {
  const s = server(responses);
  const c = new ApiClient('https://localhost:8443', fakeSigner(log), s.fetchImpl as any, () => 1_797_824_847_000);
  c.deviceId = 'mdev_1';
  c.setTokens('qpat_A', 300);
  return {c, ...s, log};
}

test('signed request carries all QP headers and a canonical-string signature', async () => {
  const {c, calls} = client([() => ({status: 200, body: {ok: 1}})]);
  await c.get('/api/v1/mobile/home');
  const h = calls[0].headers;
  expect(h.Authorization).toBe('Bearer qpat_A');
  expect(h['QP-Device']).toBe('mdev_1');
  expect(h['QP-Timestamp']).toBe('1797824847');
  expect(h['QasidPay-Version']).toBe('2026-12-19');
  const expected = canonicalString({method: 'GET', pathWithQuery: '/api/v1/mobile/home', body: '', timestamp: 1797824847, nonce: h['QP-Nonce'], deviceId: 'mdev_1', accessToken: 'qpat_A'});
  expect(h['QP-Signature']).toBe('dev:' + expected.length);
});

test('presence_required -> one retry with the biometric key, same body and Idempotency-Key, new nonce', async () => {
  const {c, calls, log} = client([() => err(403, 'presence_required', 'Approve Rs 20,000.00'), () => ({status: 201, body: {id: 'tr_1'}})]);
  const r = await c.post('/api/v1/mobile/transfers', {to: 'bilal', amount_minor: 2_000_000}, {idempotencyKey: 'K1'});
  expect(r.id).toBe('tr_1');
  expect(calls[1].headers['Idempotency-Key']).toBe('K1');
  expect(calls[1].body).toBe(calls[0].body);
  expect(calls[1].headers['QP-Nonce']).not.toBe(calls[0].headers['QP-Nonce']);
  expect(calls[1].headers['QP-Presence-Signature']).toBe('pres:' + PRESENCE_VERSION);
  expect(log).toContain('presence:Approve Rs 20,000.00');
});

test('presence cancelled by the user surfaces as an error, nothing is retried', async () => {
  const s = server([() => err(403, 'presence_required')]);
  const signer = fakeSigner([]);
  signer.signPresence = async () => { throw new Error('presence_cancelled'); };
  const c = new ApiClient('https://x', signer, s.fetchImpl as any);
  c.deviceId = 'mdev_1';
  c.setTokens('qpat_A', 300);
  await expect(c.post('/p', {a: 1}, {idempotencyKey: 'K'})).rejects.toThrow('presence_cancelled');
  expect(s.calls).toHaveLength(1);
});

test('timestamp_skew -> adopts QP-Server-Time and retries once', async () => {
  const {c, calls} = client([
    () => ({...err(401, 'timestamp_skew'), headers: {'QP-Server-Time': '1797825000'}}),
    () => ({status: 200, body: {}}),
  ]);
  await c.get('/api/v1/mobile/home');
  expect(calls[1].headers['QP-Timestamp']).toBe('1797825000');
});

test('token_expired -> refresh handler runs once (single flight) for parallel requests', async () => {
  let refreshes = 0;
  const {c, calls} = client([() => err(401, 'token_expired'), () => err(401, 'token_expired'), () => ({status: 200, body: {a: 1}}), () => ({status: 200, body: {a: 2}})]);
  c.refreshHandler = async () => { refreshes++; c.setTokens('qpat_B', 300); };
  const [a, b] = await Promise.all([c.get('/a'), c.get('/b')]);
  expect([a.a, b.a].sort()).toEqual([1, 2]);
  expect(refreshes).toBe(1);
  expect(calls.slice(2).every(x => x.headers.Authorization === 'Bearer qpat_B')).toBe(true);
});

test('refresh is signed without a bearer token (ath "-")', async () => {
  const {c, calls} = client([() => ({status: 200, body: {access_token: 'qpat_N', access_expires_in: 300, refresh_token: 'qprt_N', refresh_expires_in: 1}})]);
  c.setTokens(null);
  await c.refresh('qprt_old');
  expect(calls[0].headers.Authorization).toBeUndefined();
  expect(c.hasAccess()).toBe(true);
});

test('refresh_token_reused / device_revoked wipe the in-memory session and notify', async () => {
  const lost: string[] = [];
  const {c} = client([() => err(401, 'device_revoked')]);
  c.onSessionLost = code => lost.push(code);
  await expect(c.get('/x')).rejects.toBeInstanceOf(ApiError);
  expect(lost).toEqual(['device_revoked']);
  expect(c.deviceId).toBeNull();
  expect(c.hasAccess()).toBe(false);
});

test('304 Not Modified keeps what the screen has', async () => {
  const {c, calls} = client([() => ({status: 304, headers: {ETag: 'W/"1"'}})]);
  const r = await c.request('GET', '/api/v1/mobile/home', {etag: 'W/"1"'});
  expect(r.notModified).toBe(true);
  expect(calls[0].headers['If-None-Match']).toBe('W/"1"');
});

test('uuid v4 from random bytes', () => {
  const u = uuidFromBytes(b64urlToBytes('AAECAwQFBgcICQoLDA0ODw'));
  expect(u).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
});
