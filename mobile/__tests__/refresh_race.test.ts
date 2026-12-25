import {ApiError, TokenPair} from '../src/api/client';
import {rotateWithRaceRetry} from '../src/api/refreshRace';

const pair = (rt: string): TokenPair => ({access_token: 'qpat_x', access_expires_in: 300, refresh_token: rt, refresh_expires_in: 100});
const conflict = () => new ApiError(409, 'refresh_conflict', 'invalid_request', 'just used');
const noWait = async () => {};

test('a lost refresh race rotates the successor the winner stored, never the old token again', async () => {
  const sent: string[] = [];
  const refresh = async (rt: string) => {
    sent.push(rt);
    if (rt === 'qprt_old') throw conflict();
    return pair('qprt_next');
  };
  let reads = 0;
  const readStored = async () => (++reads < 2 ? 'qprt_old' : 'qprt_winner');
  const out = await rotateWithRaceRetry('qprt_old', refresh, readStored, noWait);
  expect(out.refresh_token).toBe('qprt_next');
  expect(sent).toEqual(['qprt_old', 'qprt_winner']);
});

test('if the winner never stored a successor the conflict surfaces (no reuse of the old token)', async () => {
  const sent: string[] = [];
  const refresh = async (rt: string) => {
    sent.push(rt);
    throw conflict();
  };
  await expect(rotateWithRaceRetry('qprt_old', refresh, async () => 'qprt_old', noWait)).rejects.toMatchObject({code: 'refresh_conflict'});
  expect(sent).toEqual(['qprt_old']);
});

test('other errors (reuse => signed out) are not retried', async () => {
  const refresh = async () => {
    throw new ApiError(401, 'refresh_token_reused', 'authentication_error', 'signed out');
  };
  await expect(rotateWithRaceRetry('qprt_old', refresh, async () => 'qprt_new', noWait)).rejects.toMatchObject({code: 'refresh_token_reused'});
});
