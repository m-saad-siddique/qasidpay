// Local, display-only classification of a scanned QR. The SERVER (POST /mobile/qr/resolve) decides
// what a code means; this only refuses obvious junk early and never trusts foreign hosts.
export type QrKind =
  | {type: 'user'; handle: string; signedAmount?: string}
  | {type: 'merchant'; merchantId: string}
  | {type: 'request'; token: string}
  | {type: 'unknown'};

export const OWN_HOSTS = ['localhost', 'localhost:8443'];

export function classifyQr(payload: string, ownHosts: string[] = OWN_HOSTS): QrKind {
  const p = payload.trim();
  if (p.length > 2048) return {type: 'unknown'};
  const handle = /^@?([a-z0-9_.]{3,20})$/i.exec(p);
  if (handle) return {type: 'user', handle: handle[1].toLowerCase()};
  const m = /^https:\/\/([^/?#]+)(\/[^?#]*)?(?:\?([^#]*))?/i.exec(p);
  if (!m || !ownHosts.includes(m[1].toLowerCase())) return {type: 'unknown'};
  const path = m[2] ?? '/';
  const query = new Map((m[3] ?? '').split('&').filter(Boolean).map(kv => {
    const [k, v = ''] = kv.split('=');
    return [decodeURIComponent(k), decodeURIComponent(v)] as [string, string];
  }));
  let r: RegExpExecArray | null;
  if ((r = /^\/to\/([a-z0-9_.]{3,20})$/i.exec(path))) return {type: 'user', handle: r[1].toLowerCase(), signedAmount: query.get('a') || undefined};
  if ((r = /^\/m\/([A-Za-z0-9_]{6,40})$/.exec(path))) return {type: 'merchant', merchantId: r[1]};
  if ((r = /^\/r\/([A-Za-z0-9_-]{8,64})$/.exec(path))) return {type: 'request', token: r[1]};
  return {type: 'unknown'};
}
