// QasidPay mobile UI kit: the W5 component language (card, list, badge, avatar, amount, keypad,
// one primary button whose label names the outcome) in React Native. Tokens only.
import React, {useMemo} from 'react';
import {
  ActivityIndicator, Pressable, RefreshControl, ScrollView, StyleSheet, Text, TextInput, TextInputProps, View, ViewStyle, StyleProp,
} from 'react-native';
import {SvgXml} from 'react-native-svg';
import {useSafeAreaInsets} from 'react-native-safe-area-context';
import qrcode from 'qrcode-generator';
import {ICONS} from './icons';
import {hue, radius, space, type, useTheme} from './theme';
import {formatMinor} from '../util/money';

export function Icon({name, size = 22, color}: {name: string; size?: number; color?: string}) {
  const t = useTheme();
  const xml = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="${color ?? t.ink2}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] ?? ''}</svg>`;
  return <SvgXml xml={xml} width={size} height={size} />;
}

export function T({children, style, kind = 'body', color, numberOfLines, accessibilityRole}: {
  children: React.ReactNode; style?: any; kind?: keyof typeof type; color?: string; numberOfLines?: number; accessibilityRole?: 'header';
}) {
  const t = useTheme();
  return <Text accessibilityRole={accessibilityRole} numberOfLines={numberOfLines} style={[{color: color ?? t.ink}, type[kind], style]}>{children}</Text>;
}

export function Screen({title, sub, onBack, children, right, scroll = true, testID, refreshing, onRefresh}: {
  title?: string; sub?: string; onBack?: () => void; children: React.ReactNode; right?: React.ReactNode; scroll?: boolean; testID?: string;
  refreshing?: boolean; onRefresh?: () => void;
}) {
  const t = useTheme();
  const ins = useSafeAreaInsets();
  const head = (title || onBack) && (
    <View style={[s.header, {paddingTop: ins.top + space.s}]}>
      {onBack ? (
        <Pressable accessibilityRole="button" accessibilityLabel="Back" onPress={onBack} hitSlop={12} style={s.back}>
          <Icon name="arrow-left" color={t.ink} />
        </Pressable>
      ) : null}
      <View style={{flex: 1}}>
        {title ? <T kind="h1" accessibilityRole="header">{title}</T> : null}
        {sub ? <T kind="small" color={t.ink3}>{sub}</T> : null}
      </View>
      {right}
    </View>
  );
  const body = <View style={{padding: space.l, gap: space.l, paddingBottom: ins.bottom + 110}}>{children}</View>;
  return (
    <View testID={testID} style={{flex: 1, backgroundColor: t.bg}}>
      {head || <View style={{height: ins.top}} />}
      {scroll ? (
        <ScrollView keyboardShouldPersistTaps="handled"
          refreshControl={onRefresh ? <RefreshControl refreshing={!!refreshing} onRefresh={onRefresh} tintColor={t.brand} colors={[t.brand]} /> : undefined}>
          {body}
        </ScrollView>
      ) : body}
    </View>
  );
}

export function Card({children, style, soft, onPress, label}: {
  children: React.ReactNode; style?: StyleProp<ViewStyle>; soft?: boolean; onPress?: () => void; label?: string;
}) {
  const t = useTheme();
  const st = [s.card, {backgroundColor: soft ? t.surface2 : t.surface, borderColor: t.line}, style];
  return onPress ? (
    <Pressable accessibilityRole="button" accessibilityLabel={label} onPress={onPress} style={({pressed}) => [st, pressed && {opacity: 0.85}]}>
      {children}
    </Pressable>
  ) : (
    <View style={st}>{children}</View>
  );
}

export function Button({label, onPress, kind = 'primary', icon, busy, disabled, testID}: {
  label: string; onPress: () => void; kind?: 'primary' | 'subtle' | 'ghost' | 'danger'; icon?: string; busy?: boolean; disabled?: boolean; testID?: string;
}) {
  const t = useTheme();
  const bg = {primary: t.brand, subtle: t.surface2, ghost: 'transparent', danger: t.negSoft}[kind];
  const fg = {primary: t.onBrand, subtle: t.ink, ghost: t.brand, danger: t.neg}[kind];
  return (
    <Pressable
      testID={testID}
      accessibilityRole="button"
      accessibilityLabel={label}
      accessibilityState={{disabled: !!(disabled || busy), busy: !!busy}}
      disabled={disabled || busy}
      onPress={onPress}
      style={({pressed}) => [s.btn, {backgroundColor: bg, opacity: disabled ? 0.45 : pressed ? 0.85 : 1}, kind === 'subtle' && {borderWidth: 1, borderColor: t.line}]}>
      {busy ? <ActivityIndicator color={fg} /> : icon ? <Icon name={icon} color={fg} size={20} /> : null}
      <Text style={[type.body, {color: fg, fontWeight: '600'}]}>{label}</Text>
    </Pressable>
  );
}

export function Field({label, ...p}: TextInputProps & {label: string}) {
  const t = useTheme();
  return (
    <View style={{gap: 6}}>
      <T kind="label" color={t.ink3}>{label}</T>
      <TextInput
        accessibilityLabel={label}
        placeholderTextColor={t.ink3}
        autoCorrect={false}
        {...p}
        style={[s.input, {backgroundColor: t.surface, borderColor: t.line2, color: t.ink}]}
      />
    </View>
  );
}

export function Avatar({name, size = 44, square}: {name: string; size?: number; square?: boolean}) {
  const t = useTheme();
  const [bg, fg] = hue(name, t);
  const ini = name.split(/\s+/).filter(Boolean).slice(0, 2).map(w => w[0]).join('').toUpperCase();
  return (
    <View accessibilityElementsHidden importantForAccessibility="no" style={{width: size, height: size, borderRadius: square ? 12 : size / 2, backgroundColor: bg, alignItems: 'center', justifyContent: 'center'}}>
      <Text style={{color: fg, fontWeight: '700', fontSize: size * 0.36}}>{ini}</Text>
    </View>
  );
}

export function Badge({text, tone = 'info'}: {text: string; tone?: 'ok' | 'warn' | 'bad' | 'info'}) {
  const t = useTheme();
  const [bg, fg] = {ok: [t.posSoft, t.pos], warn: [t.warnSoft, t.warn], bad: [t.negSoft, t.neg], info: [t.brandSoft, t.brandInk]}[tone];
  return (
    <View style={{backgroundColor: bg, borderRadius: radius.pill, paddingHorizontal: 10, paddingVertical: 3, alignSelf: 'flex-start'}}>
      <Text style={{color: fg, fontSize: 12, fontWeight: '600'}}>{text}</Text>
    </View>
  );
}

export function Row({title, sub, left, right, onPress, testID}: {
  title: string; sub?: string; left?: React.ReactNode; right?: React.ReactNode; onPress?: () => void; testID?: string;
}) {
  const t = useTheme();
  const inner = (
    <View style={s.row}>
      {left}
      <View style={{flex: 1, minWidth: 0}}>
        <T numberOfLines={1} style={{fontWeight: '600'}}>{title}</T>
        {sub ? <T kind="small" color={t.ink3} numberOfLines={1}>{sub}</T> : null}
      </View>
      {right}
    </View>
  );
  return onPress ? <Pressable testID={testID} accessibilityRole="button" accessibilityLabel={title} onPress={onPress}>{inner}</Pressable> : inner;
}

export function Amount({minor, currency = 'PKR', signed, size = 'body'}: {minor: number; currency?: string; signed?: boolean; size?: 'body' | 'hero' | 'h2'}) {
  const t = useTheme();
  const color = signed ? (minor > 0 ? t.pos : t.ink) : t.ink;
  return <Text style={[type[size], type.num, {color, fontWeight: size === 'body' ? '600' : '700'}]}>{formatMinor(minor, currency, {signed})}</Text>;
}

export function Section({title, children, action}: {title: string; children: React.ReactNode; action?: React.ReactNode}) {
  const t = useTheme();
  return (
    <View style={{gap: space.s}}>
      <View style={{flexDirection: 'row', alignItems: 'center'}}>
        <T kind="label" color={t.ink3} style={{flex: 1}}>{title}</T>
        {action}
      </View>
      {children}
    </View>
  );
}

export function Callout({tone = 'info', text, icon = 'info'}: {tone?: 'ok' | 'warn' | 'bad' | 'info'; text: string; icon?: string}) {
  const t = useTheme();
  const [bg, fg] = {ok: [t.posSoft, t.pos], warn: [t.warnSoft, t.warn], bad: [t.negSoft, t.neg], info: [t.brandSoft, t.brandInk]}[tone];
  return (
    <View accessibilityRole={tone === 'bad' ? 'alert' : undefined} style={{backgroundColor: bg, borderRadius: radius.m, padding: space.m, flexDirection: 'row', gap: 10, alignItems: 'flex-start'}}>
      <Icon name={icon} color={fg} size={20} />
      <T kind="small" color={fg} style={{flex: 1}}>{text}</T>
    </View>
  );
}

const KEYS = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '.', '0', 'back'];
export function Keypad({onKey}: {onKey: (k: string) => void}) {
  const t = useTheme();
  return (
    <View style={s.keypad}>
      {KEYS.map(k => (
        <Pressable
          key={k}
          testID={`key-${k}`}
          accessibilityRole="keyboardkey"
          accessibilityLabel={k === 'back' ? 'Delete' : k === '.' ? 'Decimal point' : k}
          onPress={() => onKey(k)}
          style={({pressed}) => [s.key, {backgroundColor: pressed ? t.surface3 : 'transparent'}]}>
          {k === 'back' ? <Icon name="backspace" color={t.ink} size={26} /> : <Text style={[type.h1, {color: t.ink}]}>{k}</Text>}
        </Pressable>
      ))}
    </View>
  );
}

/** QR drawn as one SVG path (no image files, no network). */
export function QrView({value, size = 240}: {value: string; size?: number}) {
  const t = useTheme();
  const xml = useMemo(() => {
    const qr = qrcode(0, 'M');
    qr.addData(value);
    qr.make();
    const n = qr.getModuleCount();
    let d = '';
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) d += `M${c + 4} ${r + 4}h1v1h-1z`;
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n + 8} ${n + 8}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#ffffff"/><path d="${d}" fill="#0d1220"/></svg>`;
  }, [value]);
  return (
    <View accessibilityLabel="Your payment QR code" style={{alignSelf: 'center', borderRadius: radius.l, overflow: 'hidden', borderWidth: 1, borderColor: t.line}}>
      <SvgXml xml={xml} width={size} height={size} />
    </View>
  );
}

export function Empty({icon, title, text}: {icon: string; title: string; text?: string}) {
  const t = useTheme();
  return (
    <View style={{alignItems: 'center', padding: space.xl, gap: space.s}}>
      <View style={{backgroundColor: t.surface2, borderRadius: 999, padding: 14}}><Icon name={icon} color={t.ink3} size={28} /></View>
      <T style={{fontWeight: '600'}}>{title}</T>
      {text ? <T kind="small" color={t.ink3} style={{textAlign: 'center'}}>{text}</T> : null}
    </View>
  );
}

const s = StyleSheet.create({
  header: {flexDirection: 'row', alignItems: 'center', gap: space.m, paddingHorizontal: space.l, paddingBottom: space.s},
  back: {width: 40, height: 40, alignItems: 'center', justifyContent: 'center', marginLeft: -8},
  card: {borderRadius: radius.l, borderWidth: StyleSheet.hairlineWidth, padding: space.l, gap: space.m},
  btn: {minHeight: 52, borderRadius: radius.m, paddingHorizontal: space.l, flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 8},
  input: {minHeight: 52, borderRadius: radius.m, borderWidth: 1, paddingHorizontal: space.m, fontSize: 17},
  row: {flexDirection: 'row', alignItems: 'center', gap: space.m, minHeight: 56, paddingVertical: 6},
  keypad: {flexDirection: 'row', flexWrap: 'wrap'},
  key: {width: '33.33%', height: 62, alignItems: 'center', justifyContent: 'center', borderRadius: radius.m},
});
