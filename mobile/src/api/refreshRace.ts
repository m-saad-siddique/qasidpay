// PROTOCOL §3 "Refresh race" (client side). Pure, so it is unit-tested without the native module.
import {ApiError, TokenPair} from './client';

export async function rotateWithRaceRetry(
  sent: string,
  refresh: (rt: string) => Promise<TokenPair>,
  readStored: () => Promise<string | null>,
  wait: (ms: number) => Promise<void> = ms => new Promise(r => setTimeout(r, ms)),
): Promise<TokenPair> {
  try {
    return await refresh(sent);
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== 'refresh_conflict') throw e;
    for (const ms of [150, 400, 800]) {
      await wait(ms);
      const stored = await readStored();
      if (stored && stored !== sent) return refresh(stored);
    }
    throw e; // winner never stored a successor: the user unlocks again (no reuse of the old token)
  }
}
