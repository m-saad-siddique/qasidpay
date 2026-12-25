// Records REAL responses from the live sandbox API (signed requests, software keys) so the RN-web
// preview (web/) can render every screen with true server data. Card PANs are never recorded: the
// reveal response is replaced by a masked placeholder. The recording device is revoked at the end.
import {writeFileSync} from 'fs';
import {ApiClient} from '../src/api/client';
import {enroll, SoftPhone} from './softphone';

const BASE = process.env.QP_BASE ?? 'https://localhost:8443';
const EMAIL = process.env.QP_EMAIL ?? 'bilal@qasidpay.test';
const PASSWORD = process.env.QP_PASSWORD ?? 'sandbox-pass-2026';
const OUT = process.argv[2] ?? 'web/fixtures.json';

async function main() {
  const phone = new SoftPhone();
  const api = new ApiClient(BASE, phone);
  const enr = await enroll(phone, api, EMAIL, PASSWORD);
  const month = new Date().toISOString().slice(0, 7);
  const paths = ['/api/v1/mobile/config', '/api/v1/mobile/home', '/api/v1/mobile/activity?limit=25', '/api/v1/mobile/cards',
    '/api/v1/mobile/notifications', `/api/v1/mobile/statements?month=${month}`, '/api/v1/mobile/devices', '/api/v1/mobile/requests',
    '/api/v1/mobile/receive', '/api/v1/mobile/kyc', '/api/v1/mobile/push/inbox?after=0'];
  const fx: Record<string, unknown> = {};
  for (const p of paths) fx[p.split('?')[0]] = await api.get(p, p.endsWith('/config') ? {unsigned: true} : {});
  const home: any = fx['/api/v1/mobile/home'];
  const person = home.people?.[0];
  if (person) fx['/api/v1/mobile/people/lookup'] = await api.get(`/api/v1/mobile/people/lookup?q=${encodeURIComponent(person.handle)}`);
  // masked: the preview shows the reveal UI, never a real PAN
  fx['/api/v1/mobile/cards/reveal'] = {pan: '4242420000004242', exp_month: 12, exp_year: 2030, cvv: '•••', cvv_expires_at: 0, masked_for_preview: true};
  fx['/api/v1/mobile/token/refresh'] = {access_token: 'qpat_preview', access_expires_in: 300, refresh_token: 'qprt_preview', refresh_expires_in: 2592000};
  fx._meta = {recorded_at: new Date().toISOString(), base: BASE, user: EMAIL, device: enr.device.id};
  await api.post('/api/v1/mobile/token/revoke');
  writeFileSync(OUT, JSON.stringify(fx, null, 1));
  console.log(`recorded ${Object.keys(fx).length - 1} responses -> ${OUT} (device ${enr.device.id} revoked)`);
}
main().catch(e => { console.error(e); process.exit(1); });
