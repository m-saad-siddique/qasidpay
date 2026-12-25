// Onboarding: sign in (passkey first, password + TOTP as fallback) -> this phone gets its own
// hardware keys, attestation and a biometric confirmation (enrollment). Lock screen = biometric unlock.
import React, {useEffect, useState} from 'react';
import {View} from 'react-native';
import {Button, Callout, Card, Field, Icon, Screen, T} from '../ui/kit';
import {space, useTheme} from '../ui/theme';
import {ApiError} from '../api/client';
import {enroll, signInWithPasskey, signInWithPassword, unlock, wipeLocal} from '../state/session';
import {messageFor} from './hooks';
import Native from '../native/NativeQasidSecurity';

export function SignIn({onDone}: {onDone: () => void}) {
  const t = useTheme();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [otp, setOtp] = useState('');
  const [needOtp, setNeedOtp] = useState(false);
  const [step, setStep] = useState<'form' | 'enrolling'>('form');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [bio, setBio] = useState<{available: boolean; enrolled: boolean} | null>(null);
  useEffect(() => { Native.biometricStatus().then(setBio).catch(() => setBio(null)); }, []);

  async function finish(ticket: any) {
    setStep('enrolling');
    await enroll(ticket);
    onDone();
  }
  async function go(kind: 'password' | 'passkey') {
    setBusy(true);
    setError(null);
    try {
      const ticket = kind === 'passkey'
        ? await signInWithPasskey()
        : await signInWithPassword({email: email.trim(), password, otp: otp || undefined});
      await finish(ticket);
    } catch (e: any) {
      setStep('form');
      if (e instanceof ApiError && e.code === 'otp_required') { setNeedOtp(true); setError('Enter the 6-digit code from your authenticator app.'); }
      else setError(messageFor(e));
    } finally {
      setBusy(false);
    }
  }

  if (step === 'enrolling') {
    return (
      <Screen title="Securing this phone" sub="One moment">
        <Card>
          {['Creating a key inside this phone’s secure hardware', 'Checking the app and device integrity', 'Confirming it’s you with biometrics', 'Registering this phone with QasidPay'].map(s => (
            <View key={s} style={{flexDirection: 'row', gap: 10, alignItems: 'center'}}>
              <Icon name="shield" color={t.brand} /><T kind="small" style={{flex: 1}}>{s}</T>
            </View>
          ))}
        </Card>
      </Screen>
    );
  }

  return (
    <Screen testID="signin">
      <View style={{alignItems: 'center', gap: space.s, marginTop: space.xl}}>
        <View style={{backgroundColor: t.brand, borderRadius: 22, padding: 16}}><Icon name="wallet" color={t.onBrand} size={34} /></View>
        <T kind="h1">QasidPay</T>
        <T kind="small" color={t.ink3} style={{textAlign: 'center'}}>Sandbox wallet. Your sign-in is bound to this phone’s secure hardware.</T>
      </View>
      {bio && !bio.enrolled ? <Callout tone="warn" text="Set up a fingerprint or face unlock on this phone first: QasidPay approves payments with it." /> : null}
      <Button testID="passkey" label="Sign in with a passkey" icon="passkey" onPress={() => go('passkey')} busy={busy} />
      <T kind="small" color={t.ink3} style={{textAlign: 'center'}}>or use your password</T>
      <Card>
        <Field testID="email" label="Email" value={email} onChangeText={setEmail} autoCapitalize="none" keyboardType="email-address" autoComplete="email" textContentType="username" />
        <Field testID="password" label="Password" value={password} onChangeText={setPassword} secureTextEntry autoComplete="password" textContentType="password" />
        {needOtp ? <Field testID="otp" label="Authenticator code" value={otp} onChangeText={setOtp} keyboardType="number-pad" maxLength={6} autoComplete="one-time-code" textContentType="oneTimeCode" /> : null}
        {error ? <Callout tone="bad" icon="alert" text={error} /> : null}
        <Button testID="signin-submit" label="Sign in and set up this phone" kind="subtle" onPress={() => go('password')} busy={busy} disabled={!email || password.length < 12} />
      </Card>
      <T kind="small" color={t.ink3} style={{textAlign: 'center'}}>Sandbox demo: ayesha@qasidpay.test · sandbox-pass-2026</T>
    </Screen>
  );
}

export function Lock({onUnlocked, onSignedOut}: {onUnlocked: () => void; onSignedOut: () => void}) {
  const t = useTheme();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function go() {
    setBusy(true);
    setError(null);
    try {
      await unlock();
      onUnlocked();
    } catch (e: any) {
      const code = e?.code ?? e?.message;
      if (['refresh_token_reused', 'refresh_token_expired', 'refresh_token_invalid', 'device_revoked', 'device_unknown', 'key_invalidated'].includes(code)) {
        await wipeLocal();
        onSignedOut();
      } else if (code !== 'presence_cancelled') setError(messageFor(e));
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => { go(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <Screen testID="lock" scroll={false}>
      <View style={{alignItems: 'center', gap: space.m, marginTop: 120}}>
        <View style={{backgroundColor: t.brandSoft, borderRadius: 40, padding: 22}}><Icon name="lock" color={t.brand} size={40} /></View>
        <T kind="h1">QasidPay is locked</T>
        <T kind="small" color={t.ink3} style={{textAlign: 'center', paddingHorizontal: 30}}>Unlock with your fingerprint or face. The server checks the approval before it opens your account.</T>
      </View>
      {error ? <Callout tone="bad" icon="alert" text={error} /> : null}
      <Button testID="unlock" label="Unlock" icon="passkey" onPress={go} busy={busy} />
    </Screen>
  );
}
