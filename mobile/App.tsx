/**
 * QasidPay mobile (W12). Boot -> (new phone: sign in + enrollment) | (enrolled: biometric unlock).
 * Auto-lock after AUTO_LOCK_MS in the background or idle (the server also refuses an idle refresh
 * without a presence signature). Sandbox push: poll the signed inbox while unlocked + foreground
 * and raise local notifications (real FCM/APNs setup: docs/upgrade/W12-mobile.md).
 */
import React, {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {AppState, StatusBar, useColorScheme, View} from 'react-native';
import {SafeAreaProvider} from 'react-native-safe-area-context';
import {dark, light, ThemeContext} from './src/ui/theme';
import {Navigator} from './src/ui/nav';
import {T} from './src/ui/kit';
import {SignIn, Lock} from './src/screens/Auth';
import {Activity, Home} from './src/screens/Home';
import {AmountScreen, Confirm, NewRequest, Receipt, Receive, Requests, Scan, Send} from './src/screens/Pay';
import {CardDetail, Cards} from './src/screens/Cards';
import {Devices, Kyc, More, Notifications, Statements} from './src/screens/More';
import {api, boot, isLocked, lock, reportSignals, shouldAutoLock, touch} from './src/state/session';
import Native from './src/native/NativeQasidSecurity';

type Phase = 'boot' | 'signin' | 'locked' | 'app';

export default function App() {
  const scheme = useColorScheme();
  const [pref, setPref] = useState('system');
  const theme = (pref === 'system' ? scheme : pref) === 'dark' ? dark : light;
  const [phase, setPhase] = useState<Phase>('boot');
  const lastPush = useRef(0);

  useEffect(() => {
    Native.secureGet('theme', false, '').then(v => v && setPref(v)).catch(() => {});
    boot().then(s => setPhase(s === 'new' ? 'signin' : 'locked')).catch(() => setPhase('signin'));
    api.onSessionLost = () => setPhase('signin');
  }, []);
  const setTheme = useCallback((v: string) => {
    setPref(v);
    Native.secureSet('theme', v, false).catch(() => {});
  }, []);

  // Auto-lock: background or idle. The app-switcher snapshot is blanked natively (FLAG_SECURE /
  // iOS privacy overlay) so balances never appear in the recents screen.
  useEffect(() => {
    const sub = AppState.addEventListener('change', s => {
      if (s !== 'active') touch();
      else if (phase === 'app' && shouldAutoLock()) { lock(); setPhase('locked'); }
      else if (phase === 'app') reportSignals().catch(() => {});
    });
    const idle = setInterval(() => {
      if (phase === 'app' && shouldAutoLock()) { lock(); setPhase('locked'); }
    }, 15_000);
    return () => { sub.remove(); clearInterval(idle); };
  }, [phase]);

  // Sandbox push channel: signed GET of the device's inbox, shown as local notifications.
  useEffect(() => {
    if (phase !== 'app') return;
    let stop = false;
    const tick = async () => {
      if (stop || isLocked() || AppState.currentState !== 'active') return;
      try {
        const r = await api.get(`/api/v1/mobile/push/inbox?after=${lastPush.current}`);
        for (const m of r.data ?? []) {
          lastPush.current = Math.max(lastPush.current, Number(m.id));
          Native.showLocalNotification(String(m.id), m.title, m.body ?? '');
        }
      } catch {}
    };
    tick();
    const iv = setInterval(tick, 20_000);
    return () => { stop = true; clearInterval(iv); };
  }, [phase]);

  const screens = useMemo(() => ({
    home: Home, cards: Cards, pay: Scan, activity: Activity,
    more: () => <More theme={pref} setTheme={setTheme} onSignedOut={() => setPhase('signin')} />,
    send: Send, amount: AmountScreen, confirm: Confirm, receipt: Receipt, receive: Receive,
    requests: Requests, new_request: NewRequest, card: CardDetail,
    notifications: Notifications, statements: Statements, devices: Devices, kyc: Kyc,
  }), [pref, setTheme]);

  return (
    <SafeAreaProvider>
      <ThemeContext.Provider value={theme}>
        <StatusBar barStyle={theme.dark ? 'light-content' : 'dark-content'} backgroundColor={theme.bg} />
        <View style={{flex: 1, backgroundColor: theme.bg}}>
          {phase === 'boot' ? <View style={{flex: 1, alignItems: 'center', justifyContent: 'center'}}><T kind="h2">QasidPay</T></View> : null}
          {phase === 'signin' ? <SignIn onDone={() => setPhase('app')} /> : null}
          {phase === 'locked' ? <Lock onUnlocked={() => setPhase('app')} onSignedOut={() => setPhase('signin')} /> : null}
          {phase === 'app' ? <Navigator screens={screens as any} onAnyTouch={touch} /> : null}
        </View>
      </ThemeContext.Provider>
    </SafeAreaProvider>
  );
}
