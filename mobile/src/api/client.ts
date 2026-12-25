// Signed API client (PROTOCOL §2-§3). Pure TypeScript with injected crypto, so the app (native
// hardware keys), the Jest tests (fake signer) and the Node e2e client (software keys) share it.
import {canonicalString, signatureHeaders, PRESENCE_VERSION, CanonicalInput} from '../security/canonical';

export const API_VERSION = '2026-12-19';

export interface Signer {
  signDevice(payload: string): Promise<string>;
  /** Shows the biometric prompt (hardware presence key). `reason` is the prompt text. */
  signPresence(payload: string, reason: string): Promise<string>;
  nonce(): Promise<string>;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    public type: string,
    message: string,
    public body?: unknown,
  ) {
    super(message);
  }
}

export type RequestOpts = {
  body?: unknown;
  /** true / reason text: sign with the presence key up front (biometric prompt). */
  presence?: boolean | string;
  /** Money-moving POST: an Idempotency-Key is required; pass a stable one to retry safely. */
  idempotencyKey?: string;
  /** Unsigned endpoints (config, auth, enrollment). */
  unsigned?: boolean;
  /** Signed but without the access token (only /token/refresh). */
  noToken?: boolean;
  etag?: string;
  /** Answer 403 presence_required by retrying once with a biometric prompt (default true). */
  autoPresence?: boolean;
};

export type ApiResponse<T> = {status: number; data: T; etag?: string; notModified: boolean};

export type TokenPair = {
  access_token: string;
  access_expires_in: number;
  refresh_token: string;
  refresh_expires_in: number;
};

type FetchLike = (url: string, init: {method: string; headers: Record<string, string>; body?: string}) => Promise<{
  status: number;
  headers: {get(name: string): string | null};
  text(): Promise<string>;
}>;

export class ApiClient {
  deviceId: string | null = null;
  mode: 'live' | 'test' = 'live';
  private accessToken: string | null = null;
  private accessExpiresAt = 0;
  private clockOffset = 0; // server - local, seconds
  private refreshing: Promise<void> | null = null;
  /** Set by the session layer: obtains a fresh token pair (rotation) and calls setTokens. */
  refreshHandler: (() => Promise<void>) | null = null;
  onSessionLost: ((code: string) => void) | null = null;

  constructor(
    public baseUrl: string,
    private signer: Signer,
    private fetchImpl: FetchLike = (globalThis as any).fetch,
    private now: () => number = () => Date.now(),
  ) {}

  setTokens(accessToken: string | null, expiresIn = 0) {
    this.accessToken = accessToken;
    this.accessExpiresAt = accessToken ? this.now() + expiresIn * 1000 : 0;
  }
  hasAccess = () => !!this.accessToken && this.now() < this.accessExpiresAt - 15_000;
  clear() {
    this.setTokens(null);
    this.deviceId = null;
  }

  private ts = () => Math.floor(this.now() / 1000) + this.clockOffset;

  async ensureAccess(): Promise<void> {
    if (this.hasAccess()) return;
    if (!this.refreshHandler) throw new ApiError(401, 'locked', 'authentication_error', 'Signed out');
    this.refreshing ??= this.refreshHandler().finally(() => (this.refreshing = null)); // single flight
    await this.refreshing;
  }

  async request<T = any>(method: string, path: string, opts: RequestOpts = {}, attempt = 0): Promise<ApiResponse<T>> {
    const body = opts.body === undefined ? '' : JSON.stringify(opts.body);
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'QasidPay-Version': API_VERSION,
      'QP-Mode': this.mode,
    };
    if (body) headers['Content-Type'] = 'application/json';
    if (opts.idempotencyKey) headers['Idempotency-Key'] = opts.idempotencyKey;
    if (opts.etag) headers['If-None-Match'] = opts.etag;

    if (!opts.unsigned) {
      if (!this.deviceId) throw new ApiError(401, 'device_unknown', 'authentication_error', 'This phone is not enrolled');
      if (!opts.noToken) await this.ensureAccess();
      const input: CanonicalInput = {
        method,
        pathWithQuery: path,
        body,
        timestamp: this.ts(),
        nonce: await this.signer.nonce(),
        deviceId: this.deviceId,
        accessToken: opts.noToken ? null : this.accessToken,
      };
      const canonical = canonicalString(input);
      const sig = await this.signer.signDevice(canonical);
      let presence: string | null = null;
      if (opts.presence) {
        const reason = typeof opts.presence === 'string' ? opts.presence : 'Confirm it is you';
        presence = await this.signer.signPresence(canonicalString(input, PRESENCE_VERSION), reason);
      }
      Object.assign(headers, signatureHeaders(input, sig, presence));
    }

    const sentToken = opts.unsigned || opts.noToken ? null : this.accessToken;
    const res = await this.fetchImpl(this.baseUrl + path, {method, headers, body: body || undefined});
    const serverTime = Number(res.headers.get('QP-Server-Time'));
    if (serverTime > 0) this.clockOffset = serverTime - Math.floor(this.now() / 1000);
    const etag = res.headers.get('ETag') ?? undefined;
    if (res.status === 304) return {status: 304, data: undefined as any, etag, notModified: true};

    const text = await res.text();
    let data: any = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = {raw: text};
    }
    if (res.status < 400) return {status: res.status, data, etag, notModified: false};

    const err = data?.error ?? {};
    const code: string = err.code ?? err.type ?? `http_${res.status}`;
    // Retries are safe: each one is re-signed with a NEW nonce and the SAME Idempotency-Key.
    if (attempt === 0) {
      if (code === 'timestamp_skew') return this.request(method, path, opts, 1);
      if (code === 'token_expired' && !opts.noToken) {
        // Only drop the token that failed: a parallel request may already have refreshed it.
        if (this.accessToken === sentToken) this.setTokens(null);
        return this.request(method, path, opts, 1);
      }
      if (code === 'presence_required' && !opts.presence && opts.autoPresence !== false) {
        return this.request(method, path, {...opts, presence: err.message || true}, 1);
      }
    }
    if (['device_revoked', 'device_unknown', 'refresh_token_reused', 'refresh_token_expired', 'refresh_token_invalid'].includes(code)) {
      this.clear();
      this.onSessionLost?.(code);
    }
    throw new ApiError(res.status, code, err.type ?? 'api_error', err.message ?? `HTTP ${res.status}`, data);
  }

  get = <T = any>(path: string, opts: RequestOpts = {}) => this.request<T>('GET', path, opts).then(r => r.data);
  post = <T = any>(path: string, body?: unknown, opts: RequestOpts = {}) => this.request<T>('POST', path, {...opts, body}).then(r => r.data);
  patch = <T = any>(path: string, body?: unknown, opts: RequestOpts = {}) => this.request<T>('PATCH', path, {...opts, body}).then(r => r.data);
  del = <T = any>(path: string, opts: RequestOpts = {}) => this.request<T>('DELETE', path, opts).then(r => r.data);

  /** Rotation: signed by the device key, no bearer. `presence` = unlock after the idle window. */
  async refresh(refreshToken: string, presence?: string): Promise<TokenPair> {
    const pair = await this.post<TokenPair>('/api/v1/mobile/token/refresh', {refresh_token: refreshToken}, {
      noToken: true,
      presence,
      autoPresence: true,
    });
    this.setTokens(pair.access_token, pair.access_expires_in);
    return pair;
  }
}

/** RFC 4122 v4 from secure random bytes (base64url from the native RNG). */
export function uuidFromBytes(b: Uint8Array): string {
  const h = Array.from(b.slice(0, 16), x => x.toString(16).padStart(2, '0'));
  h[6] = '4' + h[6][1];
  h[8] = ((parseInt(h[8], 16) & 0x3f) | 0x80).toString(16);
  return `${h.slice(0, 4).join('')}-${h.slice(4, 6).join('')}-${h.slice(6, 8).join('')}-${h.slice(8, 10).join('')}-${h.slice(10).join('')}`;
}

export function b64urlToBytes(s: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const clean = s.replace(/=+$/, '');
  const out: number[] = [];
  let buf = 0, bits = 0;
  for (const ch of clean) {
    const v = alphabet.indexOf(ch === '+' ? '-' : ch === '/' ? '_' : ch);
    if (v < 0) throw new Error('bad base64');
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buf >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}
