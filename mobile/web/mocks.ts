// RN-web PREVIEW ONLY (screenshots). Replaces the hardware module with an in-memory stand-in and
// replays responses RECORDED from the live sandbox API (web/fixtures.json, e2e/record-fixtures.ts).
// Never shipped: the Android/iOS builds use the real QasidSecurity Turbo Module and network.
import fixtures from './fixtures.json';

const fx: Record<string, any> = fixtures as any;
const q = new URLSearchParams(globalThis.location?.search ?? '');
(globalThis as any).__QP_PREVIEW__ = {phase: q.get('phase') ?? 'locked'};

(globalThis as any).fetch = async (url: string, init: {method: string}) => {
  const path = new URL(url).pathname;
  let body: any =
    fx[path] ??
    (path.endsWith('/reveal') ? fx['/api/v1/mobile/cards/reveal'] : undefined) ??
    (init.method !== 'GET' ? {ok: true} : undefined);
  const status = body === undefined ? 404 : 200;
  if (body === undefined) body = {error: {code: 'not_found', message: 'not recorded'}};
  return {status, headers: {get: (h: string) => (h === 'QP-Server-Time' ? String(Math.floor(Date.now() / 1000)) : null)}, text: async () => JSON.stringify(body)};
};
