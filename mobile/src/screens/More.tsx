// More hub: notifications, statements, security & devices, biometric KYC, theme and mode, sign out.
import React, {useState} from 'react';
import {View} from 'react-native';
import {Amount, Badge, Button, Callout, Card, Empty, Field, Icon, Row, Screen, Section, T} from '../ui/kit';
import {space, useTheme} from '../ui/theme';
import {useNav} from '../ui/nav';
import {api, setMode, signOut} from '../state/session';
import {useAction, useLoad, useSecureScreen} from './hooks';
import {formatMinor} from '../util/money';
import Native from '../native/NativeQasidSecurity';

export function More({theme, setTheme, onSignedOut}: {theme: string; setTheme: (v: string) => void; onSignedOut: () => void}) {
  const nav = useNav();
  const t = useTheme();
  const [mode, setM] = useState(api.mode);
  const items: [string, string, string, string][] = [
    ['notifications', 'Notifications', 'bell', 'Payments, security alerts, KYC'],
    ['statements', 'Statements', 'receipt', 'Monthly summary and PDF'],
    ['requests', 'Requests', 'users', 'Ask for money, pay what you owe'],
    ['devices', 'Security & devices', 'shield', 'Phones that can use your account'],
    ['kyc', 'Verify identity', 'verified', 'NADRA biometric check for higher limits'],
  ];
  return (
    <Screen testID="more" title="More">
      <Card style={{paddingVertical: space.s}}>
        {items.map(([route, title, icon, sub]) => (
          <Row key={route} testID={`more-${route}`} title={title} sub={sub} left={<Icon name={icon} color={t.brand} />} right={<Icon name="chevron-right" color={t.ink3} />} onPress={() => nav.push(route)} />
        ))}
      </Card>
      <Section title="Appearance">
        <View style={{flexDirection: 'row', gap: space.s}}>
          {['system', 'light', 'dark'].map(v => (
            <View key={v} style={{flex: 1}}><Button kind={theme === v ? 'primary' : 'subtle'} label={v[0].toUpperCase() + v.slice(1)} onPress={() => setTheme(v)} /></View>
          ))}
        </View>
      </Section>
      <Section title="Book">
        <View style={{flexDirection: 'row', gap: space.s}}>
          {(['live', 'test'] as const).map(v => (
            <View key={v} style={{flex: 1}}>
              <Button kind={mode === v ? 'primary' : 'subtle'} label={v === 'live' ? 'Live' : 'Sandbox'} onPress={async () => { await setMode(v); setM(v); nav.toast(v === 'test' ? 'Sandbox book: test money only' : 'Live book', 'info'); }} />
            </View>
          ))}
        </View>
      </Section>
      <Button kind="danger" icon="logout" label="Sign out and remove this phone" onPress={async () => { await signOut(); onSignedOut(); }} />
      <T kind="small" color={t.ink3} style={{textAlign: 'center'}}>QasidPay sandbox 1.0.0 · keys never leave this phone’s secure hardware</T>
    </Screen>
  );
}

export function Notifications() {
  const nav = useNav();
  const t = useTheme();
  const {data, reload, loading} = useLoad(() => api.get('/api/v1/mobile/notifications'));
  const {run} = useAction();
  return (
    <Screen testID="notifications" title="Notifications" onBack={nav.back} refreshing={loading} onRefresh={reload}
      right={<Button kind="ghost" label="Mark read" onPress={async () => { await run(() => api.post('/api/v1/mobile/notifications/read_all')); reload(); }} />}>
      <Card style={{paddingVertical: space.s}}>
        {data?.data?.length ? data.data.map((n: any) => (
          <Row key={n.id} title={n.title} sub={n.body ?? new Date(n.created * 1000).toLocaleString()}
            left={<Icon name={n.kind === 'security' ? 'shield' : n.kind === 'kyc' ? 'verified' : 'bell'} color={n.read ? t.ink3 : t.brand} />}
            right={n.read ? null : <View style={{width: 8, height: 8, borderRadius: 4, backgroundColor: t.brand}} />} />
        )) : <Empty icon="bell" title="You’re all caught up" />}
      </Card>
    </Screen>
  );
}

function monthsBack(n: number) {
  const out: string[] = [];
  const d = new Date();
  for (let i = 0; i < n; i++) {
    const m = new Date(d.getFullYear(), d.getMonth() - i, 1);
    out.push(`${m.getFullYear()}-${String(m.getMonth() + 1).padStart(2, '0')}`);
  }
  return out;
}

export function Statements() {
  const nav = useNav();
  const t = useTheme();
  const months = monthsBack(6);
  const [month, setMonth] = useState(months[0]);
  const {data, loading} = useLoad(() => api.get(`/api/v1/mobile/statements?month=${month}`), [month]);
  return (
    <Screen testID="statements" title="Statements" sub="From the ledger, never from a cache" onBack={nav.back}>
      <View style={{flexDirection: 'row', flexWrap: 'wrap', gap: space.s}}>
        {months.map(m => <Button key={m} kind={m === month ? 'primary' : 'subtle'} label={m} onPress={() => setMonth(m)} />)}
      </View>
      {data ? (
        <Card>
          {[['Opening balance', data.opening_minor], ['Money in', data.money_in_minor], ['Money out', -Math.abs(data.money_out_minor)], ['Closing balance', data.closing_minor]].map(([k, v]: any) => (
            <View key={k} style={{flexDirection: 'row'}}><T style={{flex: 1}} color={t.ink2}>{k}</T><Amount minor={v} /></View>
          ))}
          <T kind="small" color={t.ink3}>{data.count} postings{data.truncated ? ' (first 500 shown; the PDF has all)' : ''}</T>
        </Card>
      ) : null}
      <Card style={{paddingVertical: space.s}}>
        {loading ? <T color={t.ink3}>Loading…</T> : data?.rows?.length ? data.rows.map((r: any) => (
          <Row key={r.id} title={r.description} sub={`${r.date} · balance ${formatMinor(r.balance_minor)}`} right={<Amount minor={r.amount_minor} signed />} />
        )) : <Empty icon="receipt" title="No postings this month" />}
      </Card>
    </Screen>
  );
}

export function Devices() {
  const nav = useNav();
  const t = useTheme();
  const {data, reload, loading} = useLoad(() => api.get('/api/v1/mobile/devices'));
  const {run} = useAction();
  return (
    <Screen testID="devices" title="Security & devices" sub="Each phone has its own hardware key" onBack={nav.back} refreshing={loading} onRefresh={reload}>
      <Callout tone="info" icon="shield" text="A new phone needs your second factor and alerts you here and on the web. Revoking a phone kills its keys’ access at once." />
      <Card style={{paddingVertical: space.s}}>
        {data?.data?.map((d: any) => (
          <View key={d.id} style={{paddingVertical: 6, gap: 6}}>
            <Row title={`${d.label}${d.current ? ' (this phone)' : ''}`} sub={`${d.security_level} keys · attestation ${d.attestation_verdict} · last seen ${d.last_seen ? new Date(d.last_seen * 1000).toLocaleString() : 'never'}`}
              left={<Icon name="phone" color={d.current ? t.brand : t.ink2} />} right={<Badge tone={d.risk_level === 'low' ? 'ok' : d.risk_level === 'medium' ? 'warn' : 'bad'} text={`risk ${d.risk_level}`} />} />
            {!d.current ? <Button kind="danger" label={`Sign out ${d.label}`} onPress={async () => { await run(() => api.del(`/api/v1/mobile/devices/${d.id}`, {presence: `Remove ${d.label}`}), 'Phone removed'); reload(); }} /> : null}
          </View>
        )) ?? <T color={t.ink3}>Loading…</T>}
      </Card>
    </Screen>
  );
}

/** Biometric KYC (sandbox NADRA BVS): identity -> liveness challenges -> CNIC photos -> presence-signed submit. */
export function Kyc() {
  const nav = useNav();
  const t = useTheme();
  useSecureScreen(true);
  const {data, reload} = useLoad(() => api.get('/api/v1/mobile/kyc'));
  const [f, setF] = useState<any>({full_name: '', father_name: '', cnic: '', date_of_birth: '', address: '', cnic_issue_date: '', occupation: '', source_of_funds: 'salary'});
  const [live, setLive] = useState<any>(null);
  const [front, setFront] = useState<string | null>(null);
  const [back, setBack] = useState<string | null>(null);
  const {run, busy} = useAction();
  const app = data?.application;
  if (app && ['submitted', 'pending_review', 'pending_approval', 'approved', 'rejected'].includes(app.status)) {
    return (
      <Screen title="Verify identity" onBack={nav.back}>
        <Card>
          <Row title={`Application ${app.id}`} sub={`NADRA ${app.nadra_status ?? '—'} · biometric ${app.bvs_status ?? '—'}${app.bvs_score ? ` (${app.bvs_score})` : ''}`} right={<Badge tone={app.status === 'approved' ? 'ok' : app.status === 'rejected' ? 'bad' : 'warn'} text={app.status.replace('_', ' ')} />} />
          {app.rejection_reason ? <Callout tone="bad" text={app.rejection_reason} /> : null}
          <T kind="small" color={t.ink3}>Approved applications are checked by two different ops people (maker-checker) before your tier changes.</T>
        </Card>
        {app.status === 'rejected' ? <Button label="Start again" onPress={() => { data.application = null; reload(); }} /> : null}
      </Screen>
    );
  }
  const set = (k: string) => (v: string) => setF((p: any) => ({...p, [k]: v}));
  const ready = f.full_name && /^\d{5}-\d{7}-\d$/.test(f.cnic) && /^\d{4}-\d{2}-\d{2}$/.test(f.date_of_birth) && live && front;
  return (
    <Screen testID="kyc" title="Verify identity" sub={`Tier ${data?.tier ?? '…'} → ${(data?.tier ?? 0) + 1}`} onBack={nav.back}>
      <Callout tone="info" icon="shield" text="Your selfie and CNIC photos go only to the NADRA biometric check. QasidPay keeps the result and a fingerprint (hash) of each image, never the images." />
      <Section title="1 · Your details (as on your CNIC)">
        <Card>
          <Field label="Full name" value={f.full_name} onChangeText={set('full_name')} />
          <Field label="Father’s name" value={f.father_name} onChangeText={set('father_name')} />
          <Field label="CNIC (35202-1234567-1)" value={f.cnic} onChangeText={set('cnic')} keyboardType="numbers-and-punctuation" />
          <Field label="Date of birth (YYYY-MM-DD)" value={f.date_of_birth} onChangeText={set('date_of_birth')} />
          <Field label="CNIC issue date (YYYY-MM-DD)" value={f.cnic_issue_date} onChangeText={set('cnic_issue_date')} />
          <Field label="Address" value={f.address} onChangeText={set('address')} />
          <Field label="Occupation" value={f.occupation} onChangeText={set('occupation')} />
        </Card>
      </Section>
      <Section title="2 · Liveness">
        <Card>
          <T kind="small" color={t.ink3}>Follow the prompts: {(data?.liveness?.challenges ?? []).map((c: string) => c.replace('_', ' ')).join(', ')}. Face detection runs on the phone.</T>
          {live ? <Badge tone={live.passed.length >= (data?.liveness?.challenges?.length ?? 3) ? 'ok' : 'warn'} text={`${live.passed.length} of ${data?.liveness?.challenges?.length} passed · score ${live.score.toFixed(2)}`} /> : null}
          <Button testID="kyc-liveness" kind={live ? 'subtle' : 'primary'} icon="user" label={live ? 'Redo the selfie' : 'Take the liveness selfie'} onPress={async () => setLive(await run(() => Native.captureLiveness(data.liveness.challenges)))} />
        </Card>
      </Section>
      <Section title="3 · CNIC photos">
        <View style={{flexDirection: 'row', gap: space.s}}>
          <View style={{flex: 1}}><Button kind={front ? 'subtle' : 'primary'} icon="id" label={front ? 'Front ✓' : 'Front'} onPress={async () => setFront(await run(() => Native.captureDocument('front')))} /></View>
          <View style={{flex: 1}}><Button kind="subtle" icon="id" label={back ? 'Back ✓' : 'Back'} onPress={async () => setBack(await run(() => Native.captureDocument('back')))} /></View>
        </View>
      </Section>
      <Button testID="kyc-submit" label="Submit for verification" icon="passkey" disabled={!ready} busy={busy} onPress={async () => {
        const r = await run(() => api.post('/api/v1/mobile/kyc', {
          identity: f, liveness_session: data.liveness.session,
          biometrics: {selfie_jpeg_b64: live.selfieJpegB64, document_front_jpeg_b64: front, document_back_jpeg_b64: back ?? undefined,
            liveness: {passed: live.passed, score: live.score, detector: live.detector, face_count: live.faceCount}},
        }, {presence: 'Submit your identity check'}), 'Sent for verification');
        if (r) reload();
      }} />
    </Screen>
  );
}

export function NotFound() {
  return <Screen title="Not found"><Field label="—" editable={false} value="" /></Screen>;
}
