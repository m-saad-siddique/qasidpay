// Home: multi-currency balances (server-confirmed, refetched with ETag - never cached on disk),
// 4 one-tap actions, "pay again" people, recent activity. Activity: keyset-paginated history.
import React, {useCallback, useRef, useState} from 'react';
import {Pressable, ScrollView, View} from 'react-native';
import {Amount, Avatar, Badge, Callout, Card, Empty, Icon, Row, Screen, Section, T, Button} from '../ui/kit';
import {radius, space, useTheme} from '../ui/theme';
import {useNav} from '../ui/nav';
import {api} from '../state/session';
import {useLoad} from './hooks';
import {formatMinor} from '../util/money';

export type ActivityItem = {id: string; kind: string; title: string; subtitle: string; amount_minor: number; currency: string; status?: string; created: number};

function when(ts: number) {
  const d = new Date(ts * 1000);
  return d.toLocaleDateString(undefined, {day: 'numeric', month: 'short'}) + ' · ' + d.toLocaleTimeString(undefined, {hour: '2-digit', minute: '2-digit'});
}

export function ActivityRow({a}: {a: ActivityItem}) {
  const t = useTheme();
  const inbound = a.amount_minor > 0;
  return (
    <Row
      title={a.title}
      sub={`${a.subtitle} · ${when(a.created)}`}
      left={<View style={{width: 44, height: 44, borderRadius: 22, backgroundColor: inbound ? t.posSoft : t.surface2, alignItems: 'center', justifyContent: 'center'}}>
        <Icon name={inbound ? 'receive' : 'send'} color={inbound ? t.pos : t.ink2} size={20} />
      </View>}
      right={<Amount minor={a.amount_minor} currency={a.currency} signed />}
    />
  );
}

export function Home() {
  const t = useTheme();
  const nav = useNav();
  const etag = useRef<string | undefined>(undefined);
  const {data, error, loading, reload} = useLoad(async () => {
    const r = await api.request('GET', '/api/v1/mobile/home', {etag: etag.current});
    if (r.notModified) return undefined; // keep what is on screen
    etag.current = r.etag;
    return r.data;
  });
  const [slide, setSlide] = useState(0);
  const onRefresh = useCallback(() => reload(), [reload]);
  const h: any = data;

  return (
    <Screen
      testID="home"
      refreshing={loading}
      onRefresh={onRefresh}
      title={h ? `Hi ${h.user.first_name}` : 'QasidPay'}
      sub={h?.mode === 'test' ? 'Sandbox book' : undefined}
      right={
        <Pressable accessibilityRole="button" accessibilityLabel={`Notifications, ${h?.unread_notifications ?? 0} unread`} onPress={() => nav.push('notifications')} hitSlop={10}>
          <Icon name="bell" color={t.ink} />
          {h?.unread_notifications ? <View style={{position: 'absolute', right: -4, top: -4, backgroundColor: t.neg, borderRadius: 9, minWidth: 18, height: 18, alignItems: 'center', justifyContent: 'center'}}>
            <T kind="small" color="#fff" style={{fontSize: 11, fontWeight: '700'}}>{h.unread_notifications}</T>
          </View> : null}
        </Pressable>
      }>
      {h?.mode === 'test' ? <View style={{height: 4, borderRadius: 2, backgroundColor: t.sandbox}} accessibilityLabel="Sandbox mode" /> : null}
      {error ? <Callout tone="bad" icon="alert" text={error} /> : null}
      {h?.device?.risk_level === 'high' ? <Callout tone="bad" icon="risk" text="Payments are paused on this phone: its security checks failed (rooted or instrumented). Reading your account still works." /> : null}
      {h?.device?.cooling_off_until ? <Callout tone="warn" icon="clock" text={`New phone: payments above ${formatMinor(h.step_up_threshold_minor, 'PKR', {compact: true})} unlock ${new Date(h.device.cooling_off_until).toLocaleString()}.`} /> : null}

      <View>
        <ScrollView horizontal pagingEnabled showsHorizontalScrollIndicator={false}
          onMomentumScrollEnd={e => setSlide(Math.round(e.nativeEvent.contentOffset.x / Math.max(1, e.nativeEvent.layoutMeasurement.width)))}>
          {(h?.balances ?? [{currency: 'PKR', available_minor: 0}]).map((b: any) => (
            <View key={b.currency} style={{width: 358, paddingRight: 8}}>
              <View style={{backgroundColor: t.brand, borderRadius: radius.l, padding: space.xl, gap: 6}} accessible accessibilityLabel={`${b.currency} balance ${formatMinor(b.available_minor, b.currency)}`}>
                <T kind="label" color={t.onBrand} style={{opacity: 0.85}}>{b.currency} balance</T>
                <T kind="hero" color={t.onBrand}>{h ? formatMinor(b.available_minor, b.currency) : '—'}</T>
                <T kind="small" color={t.onBrand} style={{opacity: 0.85}}>{b.currency === 'PKR' ? `Sent today ${formatMinor(h?.limits?.sent_today_minor ?? 0)} of ${formatMinor(h?.limits?.daily_minor ?? 0, 'PKR', {compact: true})}` : 'Held in your multi-currency wallet'}</T>
              </View>
            </View>
          ))}
        </ScrollView>
        {(h?.balances?.length ?? 0) > 1 ? (
          <View style={{flexDirection: 'row', gap: 6, justifyContent: 'center', marginTop: 8}} accessibilityElementsHidden>
            {h.balances.map((b: any, i: number) => <View key={b.currency} style={{width: i === slide ? 18 : 6, height: 6, borderRadius: 3, backgroundColor: i === slide ? t.brand : t.line2}} />)}
          </View>
        ) : null}
      </View>

      <View style={{flexDirection: 'row', gap: space.s}}>
        {[['send', 'Send', 'send'], ['receive', 'Receive', 'receive'], ['scan', 'Scan', 'scan'], ['requests', 'Request', 'users']].map(([route, label, icon]) => (
          <Pressable key={route} testID={`qa-${route}`} accessibilityRole="button" accessibilityLabel={label}
            onPress={() => (route === 'scan' ? nav.tab('pay') : nav.push(route))}
            style={({pressed}) => ({flex: 1, alignItems: 'center', gap: 6, paddingVertical: 14, borderRadius: radius.m, backgroundColor: pressed ? t.surface3 : t.surface, borderWidth: 1, borderColor: t.line})}>
            <View style={{backgroundColor: t.brandSoft, borderRadius: 20, padding: 9}}><Icon name={icon} color={t.brand} size={20} /></View>
            <T kind="small" style={{fontWeight: '600'}}>{label}</T>
          </Pressable>
        ))}
      </View>

      {h?.people?.length ? (
        <Section title="Pay again">
          <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={{gap: space.l}}>
            {h.people.map((p: any) => (
              <Pressable key={p.handle} accessibilityRole="button" accessibilityLabel={`Pay ${p.name}`} onPress={() => nav.push('send', {to: p})} style={{alignItems: 'center', gap: 4, width: 64}}>
                <Avatar name={p.name} size={52} />
                <T kind="small" numberOfLines={1}>{p.name.split(' ')[0]}</T>
              </Pressable>
            ))}
          </ScrollView>
        </Section>
      ) : null}

      <Section title="Recent activity" action={<Button kind="ghost" label="See all" onPress={() => nav.tab('activity')} />}>
        <Card style={{paddingVertical: space.s}}>
          {h?.activity?.length ? h.activity.map((a: ActivityItem) => <ActivityRow key={a.id} a={a} />) : <Empty icon="activity" title="No activity yet" text="Money you send and receive shows up here." />}
        </Card>
      </Section>
      {h?.user?.kyc_tier < 2 ? (
        <Card onPress={() => nav.push('kyc')} label="Raise your limits">
          <Row title="Raise your limits" sub={`KYC tier ${h.user.kyc_tier} · verify with your CNIC and a selfie`} left={<Icon name="verified" color={t.brand} />} right={<Icon name="chevron-right" />} />
        </Card>
      ) : null}
      <View style={{alignItems: 'center'}}><Badge tone="info" text={`Device ${h?.device?.id ?? ''} · risk ${h?.device?.risk_level ?? '…'}`} /></View>
    </Screen>
  );
}

export function Activity() {
  const t = useTheme();
  const [items, setItems] = useState<ActivityItem[]>([]);
  const [more, setMore] = useState(true);
  const {loading, error, reload} = useLoad(async () => {
    const r = await api.get('/api/v1/mobile/activity?limit=25');
    setItems(r.data);
    setMore(r.has_more);
  });
  async function next() {
    const last = items[items.length - 1];
    if (!last) return;
    const r = await api.get(`/api/v1/mobile/activity?limit=25&starting_after=${encodeURIComponent(last.id)}`);
    setItems(prev => [...prev, ...r.data]);
    setMore(r.has_more);
  }
  return (
    <Screen testID="activity" refreshing={loading} onRefresh={reload} title="Activity" sub="Every posting on your wallet, newest first">
      {error ? <Callout tone="bad" icon="alert" text={error} /> : null}
      <Card style={{paddingVertical: space.s}}>
        {items.length ? items.map(a => <ActivityRow key={a.id} a={a} />) : <Empty icon="activity" title="Nothing here yet" />}
      </Card>
      {more && items.length ? <Button kind="subtle" label="Load older" onPress={next} /> : <T kind="small" color={t.ink3} style={{textAlign: 'center'}}>That’s everything.</T>}
    </Screen>
  );
}
