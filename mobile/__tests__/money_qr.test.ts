import {formatMinor, keypadInput, parseAmount} from '../src/util/money';
import {classifyQr} from '../src/util/qr';

describe('money: integer minor units only', () => {
  test('format', () => {
    expect(formatMinor(125050)).toBe('Rs 1,250.50');
    expect(formatMinor(100_000_000, 'PKR', {compact: true})).toBe('Rs 1,000,000');
    expect(formatMinor(-5)).toBe('-Rs 0.05');
    expect(formatMinor(1999, 'USD')).toBe('$19.99');
    expect(formatMinor(250, 'PKR', {signed: true})).toBe('+Rs 2.50');
    expect(() => formatMinor(1.5)).toThrow();
  });
  test('parse without floats (0.1 + 0.2 style bugs impossible)', () => {
    expect(parseAmount('1,250.5')).toBe(125050);
    expect(parseAmount('0.29')).toBe(29);
    expect(parseAmount('19.99')).toBe(1999);
    expect(parseAmount('999999999999.99')).toBe(99999999999999);
    for (const bad of ['', '0', '0.00', '-1', '1.234', '1e5', 'abc', '1.2.3', ' . ']) expect(parseAmount(bad)).toBeNull();
  });
  test('keypad keeps at most 2 decimals and 12 digits', () => {
    let s = '';
    for (const k of ['0', '1', '.', '5', '0', '9', 'back']) s = keypadInput(s, k);
    expect(s).toBe('1.5');
    expect(keypadInput('.', '.')).toBe('.');
    expect(keypadInput('', '.')).toBe('0.');
    expect(keypadInput('123456789012', '3')).toBe('123456789012');
  });
});

describe('QR classification (display only; the server decides)', () => {
  test('own links', () => {
    expect(classifyQr('https://localhost:8443/to/bilal?a=xyz%3D')).toEqual({type: 'user', handle: 'bilal', signedAmount: 'xyz='});
    expect(classifyQr('https://localhost:8443/m/mch_eKYax1JyfzAKVF')).toEqual({type: 'merchant', merchantId: 'mch_eKYax1JyfzAKVF'});
    expect(classifyQr('https://localhost:8443/r/S8qaQoPIaiOhoEIqXKNUlJu2')).toEqual({type: 'request', token: 'S8qaQoPIaiOhoEIqXKNUlJu2'});
    expect(classifyQr('@Ayesha_K')).toEqual({type: 'user', handle: 'ayesha_k'});
  });
  test('foreign hosts, http, lookalikes and junk are unknown', () => {
    for (const p of ['https://evil.example/m/mch_eKYax1JyfzAKVF', 'http://localhost:8443/m/mch_eKYax1JyfzAKVF',
      'https://localhost.evil.example/to/bilal', 'https://localhost:8443/admin', 'javascript:alert(1)', 'x'.repeat(3000)]) {
      expect(classifyQr(p).type).toBe('unknown');
    }
  });
});
