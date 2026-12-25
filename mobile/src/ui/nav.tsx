// Tiny in-house navigator: a stack per tab + modal-style pushes. No navigation library = fewer
// native dependencies (smaller attack surface, faster builds); BackHandler handles Android back.
import React, {createContext, useCallback, useContext, useEffect, useMemo, useRef, useState} from 'react';
import {BackHandler, Pressable, StyleSheet, Text, View} from 'react-native';
import {useSafeAreaInsets} from 'react-native-safe-area-context';
import {Icon} from './kit';
import {useTheme} from './theme';

export type Route = {name: string; params?: any; key: number};
export type Nav = {
  push: (name: string, params?: any) => void;
  replace: (name: string, params?: any) => void;
  back: () => void;
  tab: (name: TabName) => void;
  toast: (text: string, tone?: 'ok' | 'bad' | 'info') => void;
  current: Route;
};
export type TabName = 'home' | 'cards' | 'pay' | 'activity' | 'more';
export const TABS: {name: TabName; label: string; icon: string}[] = [
  {name: 'home', label: 'Home', icon: 'home'},
  {name: 'cards', label: 'Cards', icon: 'card'},
  {name: 'pay', label: 'Pay', icon: 'scan'},
  {name: 'activity', label: 'Activity', icon: 'activity'},
  {name: 'more', label: 'More', icon: 'more'},
];

const NavContext = createContext<Nav | null>(null);
export const useNav = () => useContext(NavContext)!;

let seq = 1;

export function Navigator({screens, onAnyTouch}: {screens: Record<string, React.ComponentType<{params?: any}>>; onAnyTouch?: () => void}) {
  const t = useTheme();
  const ins = useSafeAreaInsets();
  const [tab, setTab] = useState<TabName>('home');
  const [stacks, setStacks] = useState<Record<TabName, Route[]>>(() =>
    Object.fromEntries(TABS.map(x => [x.name, [{name: x.name, key: seq++}]])) as any,
  );
  const [toastMsg, setToast] = useState<{text: string; tone: string} | null>(null);
  const toastTimer = useRef<any>(null);
  const stack = stacks[tab];
  const current = stack[stack.length - 1];

  const update = useCallback((fn: (s: Route[]) => Route[]) => setStacks(prev => ({...prev, [tab]: fn(prev[tab])})), [tab]);
  const nav: Nav = useMemo(() => ({
    push: (name, params) => update(s => [...s, {name, params, key: seq++}]),
    replace: (name, params) => update(s => [...s.slice(0, -1), {name, params, key: seq++}]),
    back: () => update(s => (s.length > 1 ? s.slice(0, -1) : s)),
    tab: name => {
      if (name === tab) setStacks(prev => ({...prev, [name]: prev[name].slice(0, 1)}));
      setTab(name);
    },
    toast: (text, tone = 'info') => {
      clearTimeout(toastTimer.current);
      setToast({text, tone});
      toastTimer.current = setTimeout(() => setToast(null), 3500);
    },
    current,
  }), [update, tab, current]);

  useEffect(() => {
    const sub = BackHandler.addEventListener('hardwareBackPress', () => {
      if (stack.length > 1) { nav.back(); return true; }
      if (tab !== 'home') { setTab('home'); return true; }
      return false;
    });
    return () => sub.remove();
  }, [stack.length, tab, nav]);

  const Screen = screens[current.name];
  const toneColor = toastMsg?.tone === 'bad' ? t.neg : toastMsg?.tone === 'ok' ? t.pos : t.brand;
  return (
    <NavContext.Provider value={nav}>
      <View style={{flex: 1, backgroundColor: t.bg}} onTouchStart={onAnyTouch}>
        <Screen key={current.key} params={current.params} />
        {toastMsg ? (
          <View accessibilityLiveRegion="polite" accessibilityRole={toastMsg.tone === 'bad' ? 'alert' : undefined}
            style={[st.toast, {top: ins.top + 8, backgroundColor: t.surface, borderColor: toneColor}]}>
            <Icon name={toastMsg.tone === 'bad' ? 'alert' : toastMsg.tone === 'ok' ? 'check' : 'info'} color={toneColor} size={20} />
            <Text style={{color: t.ink, flex: 1, fontSize: 15}}>{toastMsg.text}</Text>
          </View>
        ) : null}
        <View style={[st.bar, {paddingBottom: ins.bottom + 6, backgroundColor: t.surface, borderTopColor: t.line}]}>
          {TABS.map(x => {
            const on = x.name === tab;
            const centre = x.name === 'pay';
            return (
              <Pressable key={x.name} testID={`tab-${x.name}`} accessibilityRole="tab" accessibilityState={{selected: on}} accessibilityLabel={x.label}
                onPress={() => nav.tab(x.name)} style={st.tab}>
                <View style={centre ? [st.centre, {backgroundColor: t.brand}] : null}>
                  <Icon name={x.icon} color={centre ? t.onBrand : on ? t.brand : t.ink3} size={centre ? 26 : 22} />
                </View>
                <Text style={{fontSize: 11.5, color: on ? t.brand : t.ink3, fontWeight: on ? '600' : '400'}}>{x.label}</Text>
              </Pressable>
            );
          })}
        </View>
      </View>
    </NavContext.Provider>
  );
}

const st = StyleSheet.create({
  bar: {position: 'absolute', left: 0, right: 0, bottom: 0, flexDirection: 'row', borderTopWidth: StyleSheet.hairlineWidth, paddingTop: 6},
  tab: {flex: 1, alignItems: 'center', gap: 2, minHeight: 48, justifyContent: 'flex-end'},
  centre: {width: 52, height: 52, borderRadius: 26, alignItems: 'center', justifyContent: 'center', marginTop: -22},
  toast: {position: 'absolute', left: 12, right: 12, borderRadius: 14, borderWidth: 1, padding: 12, flexDirection: 'row', gap: 10, alignItems: 'center', elevation: 6},
});
