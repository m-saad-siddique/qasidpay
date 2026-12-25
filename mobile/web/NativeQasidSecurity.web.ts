// Preview stand-in for the native module (see mocks.ts). Signatures are placeholders: the
// recorded responses do not check them. Real signing happens only in Kotlin / Swift.
const enrolled = () => (globalThis as any).__QP_PREVIEW__?.phase !== 'new';
const store: Record<string, string> = {};
const Native = {
  getKeyInfo: async () => ({hasDeviceKey: enrolled(), hasPresenceKey: enrolled(), securityLevel: 'strongbox'}),
  generateKeys: async () => ({devicePublicKey: '', presencePublicKey: '', deviceAttestation: [], presenceAttestation: [], securityLevel: 'strongbox'}),
  deleteKeys: async () => {},
  signDevice: async () => 'preview',
  signPresence: async () => 'preview',
  secureSet: async (k: string, v: string) => { store[k] = v; },
  secureGet: async (k: string) => store[k] ?? (k === 'device_id' && enrolled() ? 'mdev_preview' : k === 'refresh_token' && enrolled() ? 'qprt_preview' : null),
  secureDelete: async (k: string) => { delete store[k]; },
  secureWipe: async () => {},
  randomBytesB64Url: async (n: number) => 'p'.repeat(Math.max(22, Math.ceil((n * 4) / 3))),
  biometricStatus: async () => ({available: true, enrolled: true, type: 'fingerprint'}),
  collectSignals: async () => ({rooted: false, emulator: false, debugger: false, debuggable: false, hooked: false, frida: false, adbEnabled: false, devOptions: false, installer: null, signatureSha256: '', osVersion: 'web', securityPatch: '', model: 'preview', details: []}),
  requestIntegrityToken: async () => ({provider: 'sandbox', token: '', keyId: null}),
  setSecureScreen: () => {},
  copySensitive: () => {},
  scanQr: async () => null,
  captureLiveness: async () => null,
  captureDocument: async () => null,
  showLocalNotification: () => {},
  getPushToken: async () => null,
  passkeyGet: async () => '',
  passkeyCreate: async () => '',
};
export default Native;
