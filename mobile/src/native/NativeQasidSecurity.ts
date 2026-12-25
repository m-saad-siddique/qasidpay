// Codegen spec for the QasidSecurity Turbo Native Module (Android: Kotlin, iOS: ObjC++ -> Swift).
// Contract: mobile/docs/PROTOCOL.md. Every secret stays inside the native side; JS only ever sees
// public keys, signatures, attestation blobs and opaque tokens it must forward to the server.
import type { TurboModule } from 'react-native';
import { TurboModuleRegistry } from 'react-native';

export type KeyInfo = {
  hasDeviceKey: boolean;
  hasPresenceKey: boolean;
  securityLevel: string; // 'strongbox' | 'tee' | 'secure_enclave' | 'software' | 'none'
};

export type GeneratedKeys = {
  devicePublicKey: string; // base64 SPKI DER
  presencePublicKey: string; // base64 SPKI DER
  deviceAttestation: string[]; // base64 DER certs, leaf first (Android key attestation; [] on iOS)
  presenceAttestation: string[];
  securityLevel: string;
};

export type BiometricStatus = {
  available: boolean;
  enrolled: boolean;
  type: string; // 'fingerprint' | 'face' | 'iris' | 'multiple' | 'none'
};

export type IntegritySignals = {
  rooted: boolean;
  emulator: boolean;
  debugger: boolean;
  debuggable: boolean;
  hooked: boolean;
  frida: boolean;
  adbEnabled: boolean;
  devOptions: boolean;
  installer: string | null;
  signatureSha256: string;
  osVersion: string;
  securityPatch: string;
  model: string;
  details: string[];
};

export type IntegrityToken = {
  provider: string; // 'play_integrity' | 'app_attest' | 'sandbox'
  token: string;
  keyId: string | null; // App Attest key id (iOS)
};

export type LivenessResult = {
  selfieJpegB64: string;
  passed: string[];
  score: number; // 0..1
  faceCount: number;
  detector: string; // 'mlkit-face' | 'apple-vision' | 'guided'
};

export type PushToken = {provider: string; token: string};

export interface Spec extends TurboModule {
  // ---- hardware-backed keys (PROTOCOL §1) ----
  getKeyInfo(): Promise<KeyInfo>;
  generateKeys(attestationChallengeB64: string): Promise<GeneratedKeys>;
  deleteKeys(): Promise<void>;
  /** ECDSA P-256 SHA-256 with qp_device_v1, DER, base64url (no padding). */
  signDevice(payload: string): Promise<string>;
  /** Same with qp_presence_v1: shows the system biometric prompt; rejects 'presence_cancelled'. */
  signPresence(payload: string, title: string, subtitle: string): Promise<string>;

  // ---- secure storage (Keystore AES-GCM / Keychain) ----
  secureSet(key: string, value: string, requireAuth: boolean): Promise<void>;
  /** requireAuth=true decrypts with qp_unlock_v1 behind a biometric prompt (CryptoObject). */
  secureGet(key: string, requireAuth: boolean, promptTitle: string): Promise<string | null>;
  secureDelete(key: string): Promise<void>;
  secureWipe(): Promise<void>;

  // ---- platform helpers ----
  randomBytesB64Url(length: number): Promise<string>;
  biometricStatus(): Promise<BiometricStatus>;
  collectSignals(): Promise<IntegritySignals>;
  /** Play Integrity standard request / App Attest; falls back to a sandbox token signed by the device key. */
  requestIntegrityToken(requestHashHex: string, cloudProjectNumber: string): Promise<IntegrityToken>;
  /** FLAG_SECURE on Android; a privacy overlay + capture detection on iOS. */
  setSecureScreen(enabled: boolean): void;
  /** Copies text marked sensitive (Android 13+ EXTRA_IS_SENSITIVE) and clears it after clearAfterMs. */
  copySensitive(text: string, clearAfterMs: number): void;

  // ---- camera flows (native screens, FLAG_SECURE) ----
  scanQr(): Promise<string | null>;
  captureLiveness(challenges: string[]): Promise<LivenessResult>;
  captureDocument(side: string): Promise<string>; // JPEG base64

  // ---- notifications / passkeys ----
  showLocalNotification(id: string, title: string, body: string): void;
  getPushToken(): Promise<PushToken | null>;
  passkeyGet(requestJson: string): Promise<string>;
  passkeyCreate(requestJson: string): Promise<string>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('QasidSecurity');
