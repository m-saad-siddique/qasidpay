// SHA-256 (NIST FIPS 180-4 vectors) + QP-SIG-1 canonical string. The golden canonical vectors were
// produced by the SERVER implementation (Mobile::Signature in the running Rails app), so this test
// proves app and backend build byte-identical strings - including non-ASCII bodies.
import {sha256Hex, utf8} from '../src/security/sha256';
import {canonicalString, enrollmentPayload, signatureHeaders, PRESENCE_VERSION} from '../src/security/canonical';

describe('sha256', () => {
  test('NIST vectors', () => {
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
    expect(sha256Hex('a'.repeat(1_000_000))).toBe('cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
  });
  test('padding boundaries 55/56/63/64 bytes', () => {
    expect(sha256Hex('a'.repeat(55))).toBe('9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318');
    expect(sha256Hex('a'.repeat(56))).toBe('b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a');
    expect(sha256Hex('a'.repeat(64))).toBe('ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb');
  });
  test('utf8 encodes BMP + astral characters like the server', () => {
    expect(Array.from(utf8('ü☕'))).toEqual([0xc3, 0xbc, 0xe2, 0x98, 0x95]);
    expect(Array.from(utf8('😀'))).toEqual([0xf0, 0x9f, 0x98, 0x80]);
  });
});

describe('QP-SIG-1 canonical string', () => {
  const input = {
    method: 'post', pathWithQuery: '/api/v1/mobile/transfers?x=1',
    body: '{"to":"bilal","amount_minor":125050,"note":"chai ☕ ünï"}',
    timestamp: 1797824847, nonce: 'AbCdEfGhIjKlMnOpQrStUvWx', deviceId: 'mdev_test123', accessToken: 'qpat_abc',
  };
  test('matches the server byte for byte (golden vector from Mobile::Signature.canonical)', () => {
    const c = canonicalString(input);
    expect(c).toBe('QP-SIG-1\nPOST\n/api/v1/mobile/transfers?x=1\neaa14b020c5ea433938d10092da20a41add5b6ec4ef031d4d30ffd924906226b\n1797824847\nAbCdEfGhIjKlMnOpQrStUvWx\nmdev_test123\necd44ce57a706b583a8731b568c9d382949460c46805e9d90a88b37fc6099f66');
    expect(sha256Hex(c)).toBe('3bb6918e9db22c0928ea229775c88dbc0b767d98886b395fd57c8d24eea6231f');
  });
  test('presence variant only changes the first line', () => {
    const a = canonicalString(input).split('\n');
    const b = canonicalString(input, PRESENCE_VERSION).split('\n');
    expect(b[0]).toBe('QP-PRESENCE-1');
    expect(b.slice(1)).toEqual(a.slice(1));
  });
  test('no access token -> ath "-" (refresh)', () => {
    expect(canonicalString({...input, accessToken: null}).split('\n')[7]).toBe('-');
  });
  test('any change to amount, payee or path changes the signed string', () => {
    const base = canonicalString(input);
    expect(canonicalString({...input, body: input.body.replace('125050', '125051')})).not.toBe(base);
    expect(canonicalString({...input, pathWithQuery: '/api/v1/mobile/transfers'})).not.toBe(base);
  });
  test('rejects bad nonce / timestamp / path', () => {
    expect(() => canonicalString({...input, nonce: 'short'})).toThrow();
    expect(() => canonicalString({...input, nonce: 'has space has space has space'})).toThrow();
    expect(() => canonicalString({...input, timestamp: 1797824847.5})).toThrow();
    expect(() => canonicalString({...input, pathWithQuery: 'api/v1'})).toThrow();
  });
  test('enrollment proof payload matches the server', () => {
    expect(enrollmentPayload('chal_XYZ', 'MFkwEw==')).toBe('QP-ENROLL-1\nchal_XYZ\n6f559ccc5858ace17339a2901a79f9da6c841e4b7239d02a04d125d194148fe3');
  });
  test('headers', () => {
    const h = signatureHeaders(input, 'sig', 'psig');
    expect(h).toEqual({'QP-Device': 'mdev_test123', 'QP-Timestamp': '1797824847', 'QP-Nonce': 'AbCdEfGhIjKlMnOpQrStUvWx', 'QP-Signature': 'sig', Authorization: 'Bearer qpat_abc', 'QP-Presence-Signature': 'psig'});
  });
});
