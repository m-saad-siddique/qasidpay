// Cards: details are revealed only after a biometric presence signature (server-verified, audited),
// on a FLAG_SECURE screen, hidden again after 30 s or when the app leaves the foreground.
// Freeze is one tap; unfreezing and raising a limit need presence (server-enforced).
import React, {useEffect, useState} from 'react';
import {AppState, Switch, View} from 'react-native';
import {Badge, Button, Callout, Card, Empty, Field, Icon, Row, Screen, Section, T} from '../ui/kit';
import {radius, space, useTheme} from '../ui/theme';
import {useNav} from '../ui/nav';
import {api} from '../state/session';
import {useAction, useLoad, useSecureScreen} from './hooks';
import {formatMinor, parseAmount} from '../util/money';
import Native from '../native/NativeQasidSecurity';

const REVEAL_MS = 30_000;

function CardFace({c, details}: {c: any; details?: any}) {
  const t = useTheme();
  const frozen = c.status === 'frozen';
  const pan = details ? details.pan.replace(/(\d{4})(?=\d)/g, '$1 ') : `•••• •••• •••• ${c.last4}`;
  return (
    <View accessible accessibilityLabel={`${c.label} card ending ${c.last4}${frozen ? ', frozen' : ''}`}
      style={{backgroundColor: frozen ? t.surface3 : t.brand, borderRadius: radius.l, padding: space.xl, gap: space.l, aspectRatio: 1.586}}>
      <View style={{flexDirection: 'row', alignItems: 'center'}}>
        <T kind="h2" color={frozen ? t.ink : t.onBrand} style={{flex: 1}}>{c.label}</T>
        {frozen ? <Icon name="snowflake" color={t.ink} /> : <T kind="small" color={t.onBrand}>Sandbox Visa</T>}
      </View>
      <View style={{flex: 1}} />
      <T kind="h2" color={frozen ? t.ink : t.onBrand} style={{letterSpacing: 2, fontVariant: ['tabular-nums']}}>{pan}</T>
      <View style={{flexDirection: 'row', gap: space.xl}}>
        <T kind="small" color={frozen ? t.ink2 : t.onBrand}>EXP {String(c.exp_month).padStart(2, '0')}/{String(c.exp_year).slice(-2)}</T>
        <T kind="small" color={frozen ? t.ink2 : t.onBrand}>CVV {details ? details.cvv : '•••'}</T>
      </View>
    </View>
  );
}

export function Cards() {
  const nav = useNav();
  const {data, loading, reload} = useLoad(() => api.get('/api/v1/mobile/cards'));
  return (
    <Screen testID="cards" title="Cards" refreshing={loading} onRefresh={reload}>
      {data?.data?.length ? data.data.map((c: any) => (
        <Card key={c.id} onPress={() => nav.push('card', {card: c})} label={`Open ${c.label} card`}>
          <CardFace c={c} />
          <Row title={c.label} sub={`${c.kind.replace('_', ' ')} · spent today ${formatMinor(c.spent_today_minor)}`} right={<Badge tone={c.status === 'active' ? 'ok' : 'warn'} text={c.status} />} />
        </Card>
      )) : <Empty icon="card" title="No cards yet" text="Issue a virtual card on the web app (Cards)." />}
    </Screen>
  );
}

export function CardDetail({params}: {params: {card: any}}) {
  const nav = useNav();
  const t = useTheme();
  const [c, setC] = useState(params.card);
  const [details, setDetails] = useState<any>(null);
  const [limit, setLimit] = useState(c.daily_limit_minor ? String(c.daily_limit_minor / 100) : '');
  const {run, busy} = useAction();
  useSecureScreen(true); // no screenshots / recordings / recents thumbnail of card data

  useEffect(() => {
    if (!details) return;
    const timer = setTimeout(() => setDetails(null), REVEAL_MS);
    const sub = AppState.addEventListener('change', s => s !== 'active' && setDetails(null));
    return () => { clearTimeout(timer); sub.remove(); };
  }, [details]);

  const reveal = async () => setDetails(await run(() => api.post(`/api/v1/mobile/cards/${c.id}/reveal`, {}, {presence: 'Show your card details'})));
  const toggleFreeze = async () => {
    const frozen = c.status === 'frozen';
    const r = await run(() => api.post(`/api/v1/mobile/cards/${c.id}/${frozen ? 'unfreeze' : 'freeze'}`, {}, frozen ? {presence: 'Unfreeze your card'} : {}), frozen ? 'Card unfrozen' : 'Card frozen');
    if (r) setC(r);
  };
  const save = async (patch: any) => {
    const r = await run(() => api.patch(`/api/v1/mobile/cards/${c.id}`, patch), 'Saved');
    if (r) setC(r);
  };

  return (
    <Screen testID="card-detail" title={c.label} sub={`Card ending ${c.last4}`} onBack={nav.back}>
      <CardFace c={c} details={details} />
      {details ? (
        <View style={{gap: space.s}}>
          <Callout tone="info" icon="clock" text="Details hide again in 30 seconds. Copying marks the number as sensitive and clears the clipboard after 45 seconds." />
          <Button kind="subtle" icon="copy" label="Copy card number" onPress={() => { Native.copySensitive(details.pan, 45_000); nav.toast('Copied - clears in 45 s', 'ok'); }} />
        </View>
      ) : (
        <Button testID="reveal" icon="eye" label="Show card details" onPress={reveal} busy={busy} />
      )}
      <Button testID="freeze" kind={c.status === 'frozen' ? 'primary' : 'danger'} icon="snowflake" label={c.status === 'frozen' ? 'Unfreeze card' : 'Freeze card'} onPress={toggleFreeze} busy={busy} />
      <Section title="Controls">
        <Card>
          {[['online_enabled', 'Online payments'], ['atm_enabled', 'ATM withdrawals'], ['contactless_enabled', 'Contactless']].map(([k, label]) => (
            <View key={k} style={{flexDirection: 'row', alignItems: 'center', minHeight: 48}}>
              <T style={{flex: 1}}>{label}</T>
              <Switch accessibilityLabel={label} value={!!c[k]} onValueChange={v => save({[k]: v})} trackColor={{true: t.brand, false: t.line2}} />
            </View>
          ))}
          <Field label="Daily limit (Rs, empty = tier limit)" value={limit} onChangeText={setLimit} keyboardType="decimal-pad" />
          <Button kind="subtle" label="Save daily limit" onPress={() => {
            const minor = parseAmount(limit);
            const raising = !c.daily_limit_minor || (minor ?? 0) > c.daily_limit_minor;
            run(() => api.patch(`/api/v1/mobile/cards/${c.id}`, {daily_limit_minor: minor}, raising ? {presence: 'Raise your card limit'} : {}), 'Limit saved').then(r => r && setC(r));
          }} />
        </Card>
      </Section>
    </Screen>
  );
}
