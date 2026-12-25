// Software stand-in for the phone's Keystore/Secure Enclave keys (e2e + fixture recording only).
import {generateKeyPairSync, randomBytes, sign, KeyObject} from 'crypto';
import {ApiClient, Signer} from '../src/api/client';
import {enrollmentPayload} from '../src/security/canonical';
import {sha256Hex} from '../src/security/sha256';

export const b64url = (b: Buffer) => b.toString('base64url');

export class SoftPhone implements Signer {
  device = generateKeyPairSync('ec', {namedCurve: 'P-256'});
  presence = generateKeyPairSync('ec', {namedCurve: 'P-256'});
  presencePrompts = 0;
  spki = (k: KeyObject) => (k.export({type: 'spki', format: 'der'}) as Buffer).toString('base64');
  sig = (k: KeyObject, data: string) => b64url(sign('sha256', Buffer.from(data, 'utf8'), {key: k, dsaEncoding: 'der'}));
  signDevice = async (p: string) => this.sig(this.device.privateKey, p);
  signPresence = async (p: string) => { this.presencePrompts++; return this.sig(this.presence.privateKey, p); };
  nonce = async () => b64url(randomBytes(24));
  sandboxToken(requestHash: string) {
    const json = b64url(Buffer.from(JSON.stringify({v: 1, platform: 'android', request_hash: requestHash, package: 'app.qasidpay.sandbox',
      signature_sha256: 'e2e', nonce: b64url(randomBytes(12)), ts: Math.floor(Date.now() / 1000)})));
    return json + '.' + this.sig(this.device.privateKey, json);
  }
}

export const cleanSignals = {rooted: false, emulator: false, debugger: false, debuggable: false, hooked: false, frida: false,
  adb_enabled: false, dev_options: false, installer: 'com.android.vending', signature_sha256: 'e2e', os_version: '15',
  security_patch: '2026-11-01', model: 'e2e-softphone', details: [] as string[]};

export async function enroll(phone: SoftPhone, api: ApiClient, email: string, password: string, signals = cleanSignals) {
  const t = await api.post('/api/v1/mobile/auth/password', {email, password, otp: process.env.QP_OTP || undefined}, {unsigned: true});
  const dpk = phone.spki(phone.device.publicKey), ppk = phone.spki(phone.presence.publicKey);
  const res = await api.post('/api/v1/mobile/devices', {
    enrollment_token: t.enrollment_token, platform: 'android', model: 'e2e-softphone', os_version: '15', app_version: '1.0.0',
    device_public_key: dpk, presence_public_key: ppk, key_attestation: {device: [], presence: []},
    integrity: {provider: 'sandbox', token: phone.sandboxToken(sha256Hex('enroll|' + t.challenge))}, signals,
    proof: phone.sig(phone.device.privateKey, enrollmentPayload(t.challenge, dpk)),
    presence_proof: phone.sig(phone.presence.privateKey, enrollmentPayload(t.challenge, ppk)),
    push: {provider: 'sandbox', token: 'inbox'},
  }, {unsigned: true});
  api.deviceId = res.device.id;
  api.setTokens(res.access_token, res.access_expires_in);
  return res;
}

