import {useCallback, useEffect, useRef, useState} from 'react';
import Native from '../native/NativeQasidSecurity';
import {ApiError} from '../api/client';
import {useNav} from '../ui/nav';

/** Load data from the API; keeps the ETag so a refresh answers 304 cheaply (W6 §9 advice). */
export function useLoad<T>(fn: () => Promise<T>, deps: any[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const reload = useCallback(async () => {
    setLoading(true);
    try {
      const d = await fnRef.current();
      if (d !== undefined) setData(d);
      setError(null);
    } catch (e: any) {
      setError(messageFor(e));
    } finally {
      setLoading(false);
    }
  }, []);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { reload(); }, deps);
  return {data, error, loading, reload, setData};
}

/** Run an action; errors become a toast with a human message. Returns the result or null. */
export function useAction() {
  const nav = useNav();
  const [busy, setBusy] = useState(false);
  const run = useCallback(async <T,>(fn: () => Promise<T>, ok?: string): Promise<T | null> => {
    setBusy(true);
    try {
      const r = await fn();
      if (ok) nav.toast(ok, 'ok');
      return r;
    } catch (e: any) {
      if (e?.message !== 'presence_cancelled' && e?.code !== 'presence_cancelled') nav.toast(messageFor(e), 'bad');
      return null;
    } finally {
      setBusy(false);
    }
  }, [nav]);
  return {busy, run};
}

const FRIENDLY: Record<string, string> = {
  insufficient_funds: 'Not enough money in your wallet.',
  presence_invalid: 'The biometric approval did not match this payment. Try again.',
  presence_cancelled: 'Cancelled.',
  new_device_cooling_off: 'This phone is new: large payments unlock 24 h after setup.',
  risk_blocked: 'Payments are paused on this phone because its security checks failed.',
  nonce_replayed: 'That request was already sent.',
  device_revoked: 'This phone was signed out.',
  refresh_token_reused: 'Your sign-in was used somewhere else. This phone was signed out for safety.',
  key_invalidated: 'Your fingerprints or face changed. Sign in again to set up this phone.',
};

export function messageFor(e: any): string {
  if (e instanceof ApiError) return FRIENDLY[e.code] ?? e.message;
  const code = String(e?.code ?? e?.message ?? '');
  return FRIENDLY[code] ?? (code.startsWith('Network') ? 'No connection to QasidPay.' : 'Something went wrong. Try again.');
}

/** FLAG_SECURE / iOS capture shield while a sensitive screen is visible. */
export function useSecureScreen(on = true) {
  useEffect(() => {
    if (!on) return;
    Native.setSecureScreen(true);
    return () => Native.setSecureScreen(false);
  }, [on]);
}
