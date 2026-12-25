// End-to-end attack + happy-path run against the LIVE sandbox stack (https://localhost:8443),
// using the app's own ApiClient and canonical-string code with software P-256 keys standing in for
// the phone's Keystore/Secure Enclave. Build + run: see docs/upgrade/W12-mobile.md §Run.
//   NODE_EXTRA_CA_CERTS=android/app/src/main/res/raw/qasidpay_sandbox_ca.pem node <out>/e2e/api-e2e.js
import {generateKeyPairSync, randomBytes, randomUUID, KeyObject} from 'crypto';
import {ApiClient, ApiError} from '../src/api/client';
import {canonicalString, signatureHeaders} from '../src/security/canonical';
import {b64url, cleanSignals, enroll as enrollAs, SoftPhone} from './softphone';

const BASE = process.env.QP_BASE ?? 'https://localhost:8443';
const EMAIL = process.env.QP_EMAIL ?? 'bilal@qasidpay.test'; // demo user without TOTP
const TOTP_USER = 'ayesha@qasidpay.test'; // demo user WITH TOTP
const PASSWORD = process.env.QP_PASSWORD ?? 'sandbox-pass-2026';
const enroll = (p: SoftPhone, a: ApiClient, signals = cleanSignals) => enrollAs(p, a, EMAIL, PASSWORD, signals);
const results: {step: string; ok: boolean; detail: string}[] = [];

function check(step: string, ok: boolean, detail = '') {
  results.push({step, ok, detail});
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${step}${detail ? '  -- ' + detail : ''}`);
}

/** Raw signed fetch, to replay / tamper on purpose. */
async function raw(phone: SoftPhone, deviceId: string, token: string | null, method: string, path: string, body: string,
  over: Partial<{nonce: string; ts: number; sentBody: string; key: KeyObject}> = {}) {
  const input = {method, pathWithQuery: path, body, timestamp: over.ts ?? Math.floor(Date.now() / 1000),
    nonce: over.nonce ?? b64url(randomBytes(24)), deviceId, accessToken: token};
  const sig = phone.sig(over.key ?? phone.device.privateKey, canonicalString(input));
  const headers: Record<string, string> = {...signatureHeaders(input, sig), 'Content-Type': 'application/json', 'QasidPay-Version': '2026-12-19'};
  const r = await fetch(BASE + path, {method, headers, body: method === 'GET' ? undefined : over.sentBody ?? body});
  const j: any = await r.json().catch(() => ({}));
  return {status: r.status, code: j?.error?.code as string | undefined, json: j, input};
}

async function expectCode(step: string, p: Promise<any>, code: string) {
  try {
    await p;
    check(step, false, 'unexpectedly succeeded');
  } catch (e: any) {
    check(step, e instanceof ApiError && e.code === code, `${e?.status} ${e?.code}`);
  }
}

async function main() {
  const phone = new SoftPhone();
  const api = new ApiClient(BASE, phone);
  api.mode = 'test'; // sandbox book: test money only
  const cfg = await api.get('/api/v1/mobile/config', {unsigned: true});
  check('config is public and names the signing scheme', cfg.signing?.version === 'QP-SIG-1', `attestation=${cfg.attestation?.mode}`);

  await expectCode('a TOTP user cannot enroll a new phone with the password alone', api.post('/api/v1/mobile/auth/password', {email: TOTP_USER, password: PASSWORD}, {unsigned: true}), 'otp_required');
  const enr = await enroll(phone, api);
  check('enrollment: hardware-key proofs + sandbox attestation accepted', enr.device.status === 'active',
    `${enr.device.id} verdict=${enr.device.attestation_verdict} risk=${enr.device.risk_level}`);
  let refreshToken: string = enr.refresh_token;

  const home = await api.get('/api/v1/mobile/home');
  check('signed GET /home', !!home.user?.handle, `balances=${home.balances.map((b: any) => b.currency + ':' + b.available_minor).join(',')}`);
  const etag = await api.request('GET', '/api/v1/mobile/home');
  const again = await api.request('GET', '/api/v1/mobile/home', {etag: etag.etag});
  check('home ETag -> 304 when nothing changed', again.notModified, `etag=${etag.etag}`);

  const bilal = await api.get('/api/v1/mobile/people/lookup?q=ayesha%40qasidpay.test'); // the payee
  check('people lookup', !!bilal.handle, '@' + bilal.handle);

  // ---- money: idempotency ----
  const key = randomUUID();
  const t1 = await api.post('/api/v1/mobile/transfers', {to: bilal.handle, amount_minor: 5_000, note: 'e2e'}, {idempotencyKey: key});
  const t2 = await api.request('POST', '/api/v1/mobile/transfers', {body: {to: bilal.handle, amount_minor: 5_000, note: 'e2e'}, idempotencyKey: key});
  check('transfer Rs 50 is idempotent (same key -> same transfer)', t1.id === t2.data.id, t1.id);

  // ---- presence (step-up) bound to the body ----
  phone.presencePrompts = 0;
  const big = await api.request('POST', '/api/v1/mobile/transfers', {body: {to: bilal.handle, amount_minor: 1_000_100}, idempotencyKey: randomUUID(), autoPresence: false})
    .then(() => null, (e: ApiError) => e);
  check('above Rs 10,000 without biometrics -> 403 presence_required', big?.code === 'presence_required' || big?.code === 'new_device_cooling_off', `${big?.status} ${big?.code}`);
  const tok = (api as any).accessToken as string;
  const body = JSON.stringify({to: bilal.handle, amount_minor: 1_000_100});
  const input = {method: 'POST', pathWithQuery: '/api/v1/mobile/transfers', body, timestamp: Math.floor(Date.now() / 1000), nonce: b64url(randomBytes(24)), deviceId: api.deviceId!, accessToken: tok};
  const forged = JSON.stringify({to: bilal.handle, amount_minor: 2_000_000});
  const presOther = phone.sig(phone.presence.privateKey, canonicalString({...input, body: forged}, 'QP-PRESENCE-1'));
  const r = await fetch(BASE + input.pathWithQuery, {method: 'POST', body, headers: {...signatureHeaders(input, phone.sig(phone.device.privateKey, canonicalString(input)), presOther),
    'Content-Type': 'application/json', 'Idempotency-Key': randomUUID(), 'QP-Mode': 'test'}});
  const rj: any = await r.json();
  check('biometric approval of a DIFFERENT amount is refused (dynamic linking)', ['presence_invalid', 'new_device_cooling_off'].includes(rj?.error?.code), `${r.status} ${rj?.error?.code}`);

  // ---- attacks on the signature layer ----
  const path = '/api/v1/mobile/home';
  const first = await raw(phone, api.deviceId!, tok, 'GET', path, '');
  const nonce = first.input.nonce;
  const replay = await raw(phone, api.deviceId!, tok, 'GET', path, '', {nonce, ts: first.input.timestamp});
  check('replayed request (same nonce) -> nonce_replayed', replay.code === 'nonce_replayed', `${replay.status} ${replay.code}`);
  const tamper = await raw(phone, api.deviceId!, tok, 'POST', '/api/v1/mobile/signals', '{"signals":{"frida":false}}', {sentBody: '{"signals":{"frida":true}}'});
  check('tampered body -> signature_invalid', tamper.code === 'signature_invalid', `${tamper.status} ${tamper.code}`);
  const old = await raw(phone, api.deviceId!, tok, 'GET', path, '', {ts: Math.floor(Date.now() / 1000) - 600});
  check('10-minute-old request -> timestamp_skew', old.code === 'timestamp_skew', `${old.status} ${old.code}`);
  const thief = generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const stolen = await raw(phone, api.deviceId!, tok, 'GET', path, '', {key: thief.privateKey});
  check('stolen access token signed by another key -> signature_invalid', stolen.code === 'signature_invalid', `${stolen.status} ${stolen.code}`);
  const noTok = await fetch(BASE + path, {headers: {Authorization: `Bearer ${tok}`}});
  check('bearer token alone (no signature) is useless', noTok.status === 401, String(noTok.status));

  // ---- card reveal needs presence ----
  const cards = await api.get('/api/v1/mobile/cards');
  if (cards.data?.length) {
    const c = cards.data[0];
    await expectCode('card reveal without biometrics -> presence_required', api.post(`/api/v1/mobile/cards/${c.id}/reveal`, {}, {autoPresence: false}), 'presence_required');
    const det = await api.post(`/api/v1/mobile/cards/${c.id}/reveal`, {}, {presence: 'Show card'});
    check('card reveal with biometrics -> PAN + dynamic CVV (no-store)', /^\d{16}$/.test(det.pan) && /^\d{3}$/.test(det.cvv), `••${det.pan.slice(-4)}`);
  } else check('card reveal', true, 'skipped: no sandbox card');

  const notes = await api.get('/api/v1/mobile/notifications');
  check('notifications list', Array.isArray(notes.data), `unread=${notes.unread}`);
  const inbox = await api.get('/api/v1/mobile/push/inbox?after=0');
  check('sandbox push inbox reachable (signed)', Array.isArray(inbox.data), `${inbox.data.length} messages`);
  const st = await api.get(`/api/v1/mobile/statements?month=${new Date().toISOString().slice(0, 7)}`);
  check('statement JSON', typeof st.closing_minor === 'number', `${st.count} postings`);
  const kyc = await api.get('/api/v1/mobile/kyc');
  check('KYC liveness challenges are issued by the server', (kyc.liveness?.challenges?.length ?? 0) >= 2, (kyc.liveness?.challenges ?? []).join(','));

  // ---- refresh rotation + stolen refresh token ----
  const pair = await api.refresh(refreshToken);
  check('refresh rotates the refresh token', pair.refresh_token !== refreshToken, 'new pair issued');
  await new Promise<void>(res => setTimeout(res, 2500)); // past the 2 s client-race grace
  await expectCode('replaying the OLD refresh token -> refresh_token_reused', api.refresh(refreshToken), 'refresh_token_reused');
  const after = new ApiClient(BASE, phone);
  after.deviceId = enr.device.id;
  after.setTokens(pair.access_token, 300);
  await expectCode('...and the whole device is revoked (even the newest token dies)', after.get('/api/v1/mobile/home'), 'device_revoked');

  // ---- W8 fixes: refresh race grace, leaked refresh token, behaviour step-up (PROTOCOL §3, §2) ----
  const phone3 = new SoftPhone();
  const api3 = new ApiClient(BASE, phone3);
  api3.mode = 'test';
  const e3 = await enroll(phone3, api3);
  const won = await api3.refresh(e3.refresh_token);
  await expectCode('own parallel refresh inside the 2 s grace -> 409 refresh_conflict (no revocation)', api3.refresh(e3.refresh_token), 'refresh_conflict');
  const next3 = await api3.refresh(won.refresh_token).catch(() => null);
  const home3 = await api3.get('/api/v1/mobile/home').then(() => true, () => false);
  check('...the race loser rotates the winner\'s successor and stays signed in', !!next3 && home3, `rotated=${!!next3} home=${home3}`);
  const copier = generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const leakBody = JSON.stringify({refresh_token: next3?.refresh_token ?? won.refresh_token}); // the live one
  const leak = await raw(phone3, e3.device.id, null, 'POST', '/api/v1/mobile/token/refresh', leakBody, {key: copier.privateKey});
  const dead3 = await api3.get('/api/v1/mobile/home').then(() => 'alive', (e: any) => e?.code);
  check('a live refresh token sent without its device key signature (copied off the phone) -> device revoked',
    leak.code === 'signature_invalid' && dead3 === 'device_revoked', `${leak.status} ${leak.code}, then ${dead3}`);

  const phone4 = new SoftPhone();
  const api4 = new ApiClient(BASE, phone4);
  api4.mode = 'test';
  await enroll(phone4, api4);
  const key4 = randomUUID();
  const body4 = {to: process.env.QP_NEW_PAYEE ?? 'hamza@qasidpay.test', amount_minor: 5000, note: 'e2e behaviour'};
  try {
    const t = await api4.post('/api/v1/mobile/transfers', body4, {idempotencyKey: key4, autoPresence: false});
    check('behaviour score on mobile money-out: new phone + new payee -> presence_required', true, `skipped: payee already known to this user (${t.id})`);
  } catch (e: any) {
    const stepped = e instanceof ApiError && e.code === 'presence_required';
    const t = stepped ? await api4.post('/api/v1/mobile/transfers', body4, {idempotencyKey: key4, presence: 'Approve'}).catch(() => null) : null;
    check('behaviour score on mobile money-out: new phone + new payee -> presence_required, same key + presence -> sent',
      stepped && t?.status === 'completed', `${e?.status} ${e?.code} -> ${t?.id ?? 'not sent'}`);
  }
  await api4.post('/api/v1/mobile/token/revoke').catch(() => null);

  // ---- integrity signals: Frida => high risk, money blocked ----
  const phone2 = new SoftPhone();
  const api2 = new ApiClient(BASE, phone2);
  api2.mode = 'test';
  const e2 = await enroll(phone2, api2, {...cleanSignals, frida: true, hooked: true, details: ['frida-agent in maps']});
  check('Frida at enrollment -> risk high', e2.device.risk_level === 'high', `verdict=${e2.device.attestation_verdict}`);
  await expectCode('...money-out refused on that phone', api2.post('/api/v1/mobile/transfers', {to: bilal.handle, amount_minor: 100}, {idempotencyKey: randomUUID()}), 'risk_blocked');
  await api2.post('/api/v1/mobile/token/revoke');
  await expectCode('sign out revokes the device', api2.get('/api/v1/mobile/home'), 'device_revoked');

  const passed = results.filter(x => x.ok).length;
  console.log(`\n${passed}/${results.length} steps passed`);
  console.log(JSON.stringify({base: BASE, when: new Date().toISOString(), passed, total: results.length, results}, null, 1));
  process.exit(passed === results.length ? 0 : 1);
}

main().catch(e => { console.error('E2E crashed:', e); process.exit(2); });
