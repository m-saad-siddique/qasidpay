// QP-SIG-1 canonical request string (mobile/docs/PROTOCOL.md §2). Pure TS - no React Native imports,
// so the same file is used by the app, the Jest tests and the Node e2e signing client.
import {sha256Hex} from './sha256';

export const SIG_VERSION = 'QP-SIG-1';
export const PRESENCE_VERSION = 'QP-PRESENCE-1';
export const NONCE_RE = /^[A-Za-z0-9_-]{22,64}$/;

export type CanonicalInput = {
  method: string;
  pathWithQuery: string;
  body: string; // exact bytes sent (UTF-8), '' for none
  timestamp: number; // unix seconds
  nonce: string;
  deviceId: string;
  accessToken?: string | null;
};

export function canonicalString(i: CanonicalInput, version: string = SIG_VERSION): string {
  if (!NONCE_RE.test(i.nonce)) throw new Error('nonce must be 22-64 base64url chars');
  if (!Number.isInteger(i.timestamp) || i.timestamp <= 0) throw new Error('timestamp must be unix seconds');
  if (!i.pathWithQuery.startsWith('/')) throw new Error('path must start with /');
  return [
    version,
    i.method.toUpperCase(),
    i.pathWithQuery,
    sha256Hex(i.body),
    String(i.timestamp),
    i.nonce,
    i.deviceId,
    i.accessToken ? sha256Hex(i.accessToken) : '-',
  ].join('\n');
}

/** The enrollment proof each key signs (PROTOCOL §4). */
export function enrollmentPayload(challenge: string, publicKeyB64: string): string {
  return ['QP-ENROLL-1', challenge, sha256Hex(publicKeyB64)].join('\n');
}

export type SignedHeaders = Record<string, string>;

export function signatureHeaders(
  i: CanonicalInput,
  signature: string,
  presenceSignature?: string | null,
): SignedHeaders {
  const h: SignedHeaders = {
    'QP-Device': i.deviceId,
    'QP-Timestamp': String(i.timestamp),
    'QP-Nonce': i.nonce,
    'QP-Signature': signature,
  };
  if (i.accessToken) h.Authorization = `Bearer ${i.accessToken}`;
  if (presenceSignature) h['QP-Presence-Signature'] = presenceSignature;
  return h;
}
