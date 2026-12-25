// Session lifecycle (PROTOCOL §3-§4): enrollment with hardware keys + attestation, biometric unlock
// proven to the server (presence-signed refresh after the idle window), auto-lock, sign out.
// Secrets live only in the native secure store; the access token only in memory.
import {Platform} from 'react-native';
import Native from '../native/NativeQasidSecurity';
import {ApiClient, ApiError, Signer, TokenPair, uuidFromBytes, b64urlToBytes} from '../api/client';
import {enrollmentPayload} from '../security/canonical';
import {rotateWithRaceRetry} from '../api/refreshRace';
import {sha256Hex} from '../security/sha256';

export const BASE_URL = 'https://localhost:8443'; // adb reverse tcp:8443 tcp:8443 (cert is for localhost)
export const AUTO_LOCK_MS = 2 * 60_000; // app locks after 2 min in the background or idle
const K_DEVICE = 'device_id';
const K_REFRESH = 'refresh_token';
const K_MODE = 'mode';

export const nativeSigner: Signer = {
  signDevice: p => Native.signDevice(p),
  signPresence: (p, reason) => Native.signPresence(p, 'Approve with QasidPay', reason),
  nonce: () => Native.randomBytesB64Url(24),
};

export const api = new ApiClient(BASE_URL, nativeSigner);

let refreshToken: string | null = null;
let lastActive = Date.now();
let locked = true;

async function storePair(pair: TokenPair) {
  refreshToken = pair.refresh_token;
  api.setTokens(pair.access_token, pair.access_expires_in);
  await Native.secureSet(K_REFRESH, pair.refresh_token, false);
}

// Rotation while unlocked: no prompt. A 409 refresh_conflict means another context of this app
// (e.g. a background task) won a parallel refresh with the same token and stored its successor.
// Never present the old token again (after the 2 s grace that is theft => revoke): wait a moment,
// pick up the successor the winner stored, and rotate THAT one (PROTOCOL §3 "Refresh race").
api.refreshHandler = async () => {
  if (locked || !refreshToken) throw new ApiError(401, 'locked', 'authentication_error', 'Locked');
  await storePair(await rotateWithRaceRetry(refreshToken, rt => api.refresh(rt), () => Native.secureGet(K_REFRESH, false, '')));
};

export type BootState = 'new' | 'locked';

export async function boot(): Promise<BootState> {
  const id = await Native.secureGet(K_DEVICE, false, '');
  const keys = await Native.getKeyInfo();
  if (!id || !keys.hasDeviceKey) return 'new';
  api.deviceId = id;
  api.mode = ((await Native.secureGet(K_MODE, false, '')) as 'live' | 'test') || 'live';
  return 'locked';
}

/** Biometric unlock: the refresh is signed by the presence key, so the server sees the unlock. */
export async function unlock(): Promise<void> {
  const rt = await Native.secureGet(K_REFRESH, false, '');
  if (!rt) throw new ApiError(401, 'refresh_token_invalid', 'authentication_error', 'Sign in again');
  await storePair(await api.refresh(rt, 'Unlock QasidPay'));
  locked = false;
  lastActive = Date.now();
}

export function lock() {
  locked = true;
  api.setTokens(null);
}
export const isLocked = () => locked;
export const touch = () => (lastActive = Date.now());
export const shouldAutoLock = () => !locked && Date.now() - lastActive > AUTO_LOCK_MS;

export async function setMode(mode: 'live' | 'test') {
  api.mode = mode;
  await Native.secureSet(K_MODE, mode, false);
}

export type Credentials = {email: string; password: string; otp?: string};

/** Full enrollment of THIS phone; returns the server's device record. */
export async function enroll(ticket: {enrollment_token: string; challenge: string}) {
  const keys = await Native.generateKeys(ticket.challenge);
  const signals = await Native.collectSignals();
  const cfg = await api.get('/api/v1/mobile/config', {unsigned: true});
  const integrity = await Native.requestIntegrityToken(
    sha256Hex('enroll|' + ticket.challenge),
    String(cfg?.attestation?.android?.cloud_project_number ?? '0'),
  );
  const proof = await Native.signDevice(enrollmentPayload(ticket.challenge, keys.devicePublicKey));
  const presenceProof = await Native.signPresence(
    enrollmentPayload(ticket.challenge, keys.presencePublicKey),
    'Set up QasidPay',
    'Confirm with your fingerprint or face to finish setting up this phone',
  );
  const push = await Native.getPushToken().catch(() => null);
  const res = await api.post(
    '/api/v1/mobile/devices',
    {
      enrollment_token: ticket.enrollment_token,
      platform: Platform.OS,
      model: signals.model,
      os_version: signals.osVersion,
      app_version: '1.0.0',
      device_public_key: keys.devicePublicKey,
      presence_public_key: keys.presencePublicKey,
      key_attestation: {device: keys.deviceAttestation, presence: keys.presenceAttestation},
      integrity: {provider: integrity.provider, token: integrity.token, key_id: integrity.keyId},
      signals: toWireSignals(signals),
      proof,
      presence_proof: presenceProof,
      push: push ?? {provider: 'sandbox', token: 'inbox'},
    },
    {unsigned: true},
  );
  api.deviceId = res.device.id;
  await Native.secureSet(K_DEVICE, res.device.id, false);
  await storePair(res);
  locked = false;
  lastActive = Date.now();
  return res.device;
}

export async function signInWithPassword(c: Credentials) {
  return api.post('/api/v1/mobile/auth/password', c, {unsigned: true});
}

export async function signInWithPasskey() {
  const opts = await api.post('/api/v1/mobile/auth/passkey/options', {}, {unsigned: true});
  const credential = await Native.passkeyGet(typeof opts.request_json === 'string' ? opts.request_json : JSON.stringify(opts.request_json));
  return api.post('/api/v1/mobile/auth/passkey', {passkey_state: opts.passkey_state, credential_json: credential}, {unsigned: true});
}

/** Sign out = revoke this device server-side, then destroy the keys and the secure store. */
export async function signOut() {
  try {
    if (!locked) await api.post('/api/v1/mobile/token/revoke');
  } catch {}
  await wipeLocal();
}
export async function wipeLocal() {
  refreshToken = null;
  locked = true;
  api.clear();
  await Native.secureWipe();
}

export function toWireSignals(s: any) {
  return {
    rooted: s.rooted, emulator: s.emulator, debugger: s.debugger, debuggable: s.debuggable, hooked: s.hooked,
    frida: s.frida, adb_enabled: s.adbEnabled, dev_options: s.devOptions, installer: s.installer,
    signature_sha256: s.signatureSha256, os_version: s.osVersion, security_patch: s.securityPatch, model: s.model,
    details: s.details,
  };
}

/** Re-send integrity signals (app start / resume); the server can only raise the risk level. */
export async function reportSignals() {
  const s = await Native.collectSignals();
  return api.post('/api/v1/mobile/signals', {signals: toWireSignals(s)});
}

export async function newIdempotencyKey(): Promise<string> {
  const raw = await Native.randomBytesB64Url(16);
  return uuidFromBytes(b64urlToBytes(raw));
}
