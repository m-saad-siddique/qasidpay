// Money out: send (keypad, recent people), scan & pay (native camera, server-resolved QR),
// receive QR, requests. Each payment carries ONE Idempotency-Key for all its retries; amounts
// above the step-up threshold are approved with the biometric presence key over the exact body.
import React, {useEffect, useMemo, useRef, useState} from 'react';
import {Pressable, View} from 'react-native';
import {Amount, Avatar, Badge, Button, Callout, Card, Empty, Field, Icon, Keypad, QrView, Row, Screen, Section, T} from '../ui/kit';
import {radius, space, useTheme} from '../ui/theme';
import {useNav} from '../ui/nav';
import {api, newIdempotencyKey} from '../state/session';
import {useAction, useLoad} from './hooks';
import {formatMinor, keypadInput, parseAmount} from '../util/money';
import {classifyQr} from '../util/qr';
import Native from '../native/NativeQasidSecurity';

export const STEP_UP_MINOR = 1_000_000; // Rs 10,000 (server is the authority: GET /mobile/config)

type Person = {handle: string; name: string; initials?: string};

export function Send({params}: {params?: {to?: Person}}) {
  const nav = useNav();
  const t = useTheme();
  const [q, setQ] = useState('');
  const {run, busy} = useAction();
  const home = useLoad(() => api.get('/api/v1/mobile/home'));
  useEffect(() => {
    if (params?.to) nav.replace('amount', {to: params.to});
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  async function find() {
    const p = await run(() => api.get(`/api/v1/mobile/people/lookup?q=${encodeURIComponent(q.trim())}`));
    if (p) nav.push('amount', {to: p});
  }
  return (
    <Screen testID="send" title="Send money" sub="To a QasidPay @handle, email or phone" onBack={nav.back}>
      <Card>
        <Field testID="send-to" label="Who to pay" value={q} onChangeText={setQ} autoCapitalize="none" placeholder="@bilal" onSubmitEditing={find} returnKeyType="search" />
        <Button testID="send-find" label="Continue" onPress={find} busy={busy} disabled={q.trim().length < 3} />
      </Card>
      <Section title="Recent people">
        <Card style={{paddingVertical: space.s}}>
          {(home.data?.people ?? []).length ? home.data.people.map((p: Person) => (
            <Row key={p.handle} title={p.name} sub={`@${p.handle}`} left={<Avatar name={p.name} />} right={<Icon name="chevron-right" color={t.ink3} />} onPress={() => nav.push('amount', {to: p})} />
          )) : <Empty icon="users" title="No one yet" text="People you pay appear here for one-tap repeats." />}
        </Card>
      </Section>
    </Screen>
  );
}

/** Keypad amount entry -> confirm sheet. `fixed` = amount set by a signed QR (cannot be edited). */
export function AmountScreen({params}: {params: {to?: Person; merchant?: {merchant_id: string; name: string}; fixed?: number; signedAmount?: string; note?: string}}) {
  const nav = useNav();
  const t = useTheme();
  const [text, setText] = useState(params.fixed ? String(params.fixed / 100) : '');
  const [note, setNote] = useState(params.note ?? '');
  const minor = params.fixed ?? parseAmount(text);
  const payee = params.to?.name ?? params.merchant?.name ?? '';
  return (
    <Screen testID="amount" title={params.merchant ? `Pay ${payee}` : `Send to ${payee.split(' ')[0]}`} sub={params.to ? `@${params.to.handle}` : 'Shop QR'} onBack={nav.back}>
      <View style={{alignItems: 'center', gap: 4, paddingVertical: space.l}} accessible accessibilityLabel={`Amount ${minor ? formatMinor(minor) : 'empty'}`}>
        <T kind="label" color={t.ink3}>Amount</T>
        <T kind="hero">{minor ? formatMinor(minor) : 'Rs 0'}</T>
        {params.fixed ? <Badge tone="info" text="Amount set by the QR code" /> : null}
        {minor && minor > STEP_UP_MINOR ? <Badge tone="warn" text="You’ll approve this with your fingerprint or face" /> : null}
      </View>
      {!params.fixed ? <Keypad onKey={k => setText(c => keypadInput(c, k))} /> : null}
      {params.to ? <Field label="Note (optional)" value={note} onChangeText={setNote} maxLength={140} /> : null}
      <Button testID="amount-next" label={minor ? `Review ${formatMinor(minor)}` : 'Enter an amount'} disabled={!minor} onPress={() => nav.push('confirm', {...params, amount: minor, note})} />
    </Screen>
  );
}

export function Confirm({params}: {params: any}) {
  const nav = useNav();
  const t = useTheme();
  const {run, busy} = useAction();
  const key = useRef<Promise<string>>(newIdempotencyKey()); // one key for this payment, reused on retry
  const payee = params.to?.name ?? params.merchant?.name ?? params.request?.requester?.name;
  const big = params.amount > STEP_UP_MINOR;
  async function pay() {
    const idempotencyKey = await key.current;
    const presence = big ? `Approve ${formatMinor(params.amount)} to ${payee}` : undefined;
    const r = await run(async () => {
      if (params.request) return api.post(`/api/v1/mobile/requests/${params.request.token}/pay`, {}, {idempotencyKey, presence});
      if (params.merchant) return api.post('/api/v1/mobile/qr/pay', {merchant_id: params.merchant.merchant_id, amount_minor: params.amount}, {idempotencyKey, presence});
      return api.post('/api/v1/mobile/transfers', {to: params.to.handle, amount_minor: params.amount, note: params.note || undefined, signed_amount: params.signedAmount}, {idempotencyKey, presence});
    });
    if (r) nav.replace('receipt', {payee, amount: params.amount, result: r});
  }
  return (
    <Screen testID="confirm" title="Check and pay" onBack={nav.back}>
      <Card>
        <View style={{alignItems: 'center', gap: space.s}}>
          <Avatar name={payee ?? '?'} size={64} square={!!params.merchant} />
          <T kind="h2">{payee}</T>
          <Amount minor={params.amount} size="hero" />
          {params.note ? <T kind="small" color={t.ink3}>“{params.note}”</T> : null}
        </View>
      </Card>
      <Callout tone={big ? 'warn' : 'info'} icon={big ? 'passkey' : 'shield'}
        text={big ? 'Large payment: your fingerprint or face signs exactly this amount and payee inside the phone’s secure hardware.' : 'Signed by this phone’s hardware key. Nobody can replay or change it on the way.'} />
      <Button testID="pay" label={`${params.merchant ? 'Pay' : 'Send'} ${formatMinor(params.amount)} to ${payee?.split(' ')[0]}`} onPress={pay} busy={busy} icon={big ? 'passkey' : undefined} />
    </Screen>
  );
}

export function Receipt({params}: {params: any}) {
  const nav = useNav();
  const t = useTheme();
  return (
    <Screen testID="receipt">
      <View style={{alignItems: 'center', gap: space.m, marginTop: space.xxl}}>
        <View style={{backgroundColor: t.posSoft, borderRadius: 48, padding: 22}}><Icon name="check" color={t.pos} size={44} /></View>
        <T kind="h1">Paid</T>
        <Amount minor={params.amount} size="hero" />
        <T color={t.ink3}>to {params.payee}</T>
        <Badge tone="ok" text={params.result?.status ?? 'completed'} />
        <T kind="small" color={t.ink3}>Reference {params.result?.id}</T>
      </View>
      <Button label="Done" onPress={() => nav.tab('home')} />
    </Screen>
  );
}

/** Pay tab: native QR scanner (FLAG_SECURE, ML Kit on-device) -> server resolves -> amount/confirm. */
export function Scan() {
  const nav = useNav();
  const t = useTheme();
  const {run, busy} = useAction();
  const [manual, setManual] = useState('');
  async function handle(payload: string | null) {
    if (!payload) return;
    if (classifyQr(payload).type === 'unknown') return nav.toast('That isn’t a QasidPay code.', 'bad');
    const r = await run(() => api.post('/api/v1/mobile/qr/resolve', {payload}));
    if (!r) return;
    if (r.type === 'user') nav.push('amount', {to: {handle: r.handle, name: r.name}, fixed: r.amount_minor ?? undefined, signedAmount: r.signed_amount, note: r.note});
    else if (r.type === 'merchant') nav.push('amount', {merchant: r});
    else if (r.type === 'request') r.mine ? nav.toast('That is your own request.', 'info') : nav.push('confirm', {request: r, amount: r.amount_minor});
  }
  return (
    <Screen testID="scan" title="Scan & pay" sub="Shop codes, people and payment requests">
      <Card>
        <View style={{alignItems: 'center', gap: space.m, paddingVertical: space.l}}>
          <View style={{backgroundColor: t.brandSoft, borderRadius: radius.l, padding: 26}}><Icon name="scan" color={t.brand} size={56} /></View>
          <T kind="small" color={t.ink3} style={{textAlign: 'center'}}>The camera opens in a secure screen. Codes are read on the phone and checked by QasidPay before you pay.</T>
        </View>
        <Button testID="scan-open" label="Open the camera" icon="scan" onPress={() => run(() => Native.scanQr()).then(handle)} busy={busy} />
      </Card>
      <Section title="No camera?">
        <Card>
          <Field label="Paste a QasidPay link or @handle" value={manual} onChangeText={setManual} autoCapitalize="none" />
          <Button kind="subtle" label="Continue" disabled={manual.trim().length < 3} onPress={() => handle(manual)} />
        </Card>
      </Section>
      <View style={{flexDirection: 'row', gap: space.s}}>
        <View style={{flex: 1}}><Button kind="subtle" icon="qr" label="My QR" onPress={() => nav.push('receive')} /></View>
        <View style={{flex: 1}}><Button kind="subtle" icon="send" label="Send" onPress={() => nav.push('send')} /></View>
      </View>
    </Screen>
  );
}

export function Receive() {
  const nav = useNav();
  const t = useTheme();
  const [text, setText] = useState('');
  const amount = parseAmount(text);
  const {data, reload} = useLoad(() => api.get(`/api/v1/mobile/receive${amount ? `?amount_minor=${amount}` : ''}`), [amount]);
  return (
    <Screen testID="receive" title="Receive" sub="Anyone with QasidPay can scan this" onBack={nav.back}>
      <Card>
        {data ? <QrView value={data.payload} /> : <View style={{height: 240}} />}
        <View style={{alignItems: 'center', gap: 2}}>
          <T kind="h2">{data?.name}</T>
          <T color={t.ink3}>@{data?.handle}</T>
          {data?.amount_minor ? <Badge tone="info" text={`Fixed amount ${formatMinor(data.amount_minor)} · signed`} /> : null}
        </View>
      </Card>
      <Field label="Ask for a fixed amount (optional)" value={text} onChangeText={setText} keyboardType="decimal-pad" placeholder="e.g. 1500" />
      <Button kind="subtle" icon="refresh" label="Refresh code" onPress={reload} />
    </Screen>
  );
}

export function Requests() {
  const nav = useNav();
  const t = useTheme();
  const {data, reload, loading} = useLoad(() => api.get('/api/v1/mobile/requests'));
  const {run} = useAction();
  return (
    <Screen testID="requests" title="Requests" onBack={nav.back} refreshing={loading} onRefresh={reload}
      right={<Button kind="ghost" label="New" onPress={() => nav.push('new_request')} />}>
      <Section title="Waiting for you">
        <Card style={{paddingVertical: space.s}}>
          {data?.incoming?.length ? data.incoming.map((r: any) => (
            <View key={r.token} style={{gap: 6, paddingVertical: 6}}>
              <Row title={r.requester?.name ?? 'Someone'} sub={r.note || 'Payment request'} left={<Avatar name={r.requester?.name ?? '?'} />} right={<Amount minor={r.amount_minor} />} />
              {r.status === 'open' ? (
                <View style={{flexDirection: 'row', gap: space.s}}>
                  <View style={{flex: 1}}><Button label={`Pay ${formatMinor(r.amount_minor, 'PKR', {compact: true})}`} onPress={() => nav.push('confirm', {request: r, amount: r.amount_minor})} /></View>
                  <View style={{flex: 1}}><Button kind="subtle" label="Decline" onPress={async () => { await run(() => api.post(`/api/v1/mobile/requests/${r.token}/decline`), 'Declined'); reload(); }} /></View>
                </View>
              ) : <Badge text={r.status} />}
            </View>
          )) : <Empty icon="users" title="No requests for you" />}
        </Card>
      </Section>
      <Section title="You asked">
        <Card style={{paddingVertical: space.s}}>
          {data?.outgoing?.length ? data.outgoing.map((r: any) => (
            <Row key={r.token} title={r.payer?.name ?? 'Anyone with the link'} sub={`${r.note || 'Request'} · ${r.status}`} right={<Amount minor={r.amount_minor} />} />
          )) : <T kind="small" color={t.ink3}>Nothing yet.</T>}
        </Card>
      </Section>
    </Screen>
  );
}

export function NewRequest() {
  const nav = useNav();
  const [text, setText] = useState('');
  const [from, setFrom] = useState('');
  const [note, setNote] = useState('');
  const [made, setMade] = useState<any>(null);
  const {run, busy} = useAction();
  const minor = parseAmount(text);
  const body = useMemo(() => ({amount_minor: minor, from: from.trim() || undefined, note: note || undefined}), [minor, from, note]);
  if (made) {
    return (
      <Screen title="Request ready" sub="Show or share this code" onBack={nav.back}>
        <Card><QrView value={made.payload} /><View style={{alignItems: 'center'}}><Amount minor={made.amount_minor} size="h2" /></View></Card>
        <Button label="Done" onPress={nav.back} />
      </Screen>
    );
  }
  return (
    <Screen testID="new-request" title="Request money" onBack={nav.back}>
      <Card>
        <Field label="Amount (Rs)" value={text} onChangeText={setText} keyboardType="decimal-pad" />
        <Field label="From (optional @handle)" value={from} onChangeText={setFrom} autoCapitalize="none" />
        <Field label="What for (optional)" value={note} onChangeText={setNote} maxLength={80} />
        <Button label={minor ? `Request ${formatMinor(minor)}` : 'Enter an amount'} disabled={!minor} busy={busy}
          onPress={async () => setMade(await run(() => api.post('/api/v1/mobile/requests', body)))} />
      </Card>
    </Screen>
  );
}

export function PressableCard({onPress, children}: {onPress: () => void; children: React.ReactNode}) {
  return <Pressable onPress={onPress}>{children}</Pressable>;
}
