// W5 design tokens (app/assets/stylesheets/application.css) mirrored 1:1 for light + dark.
// Screens use tokens only (t.surface, t.ink3 ...), never raw colours.
import {createContext, useContext} from 'react';

export type Theme = {
  dark: boolean;
  bg: string; surface: string; surface2: string; surface3: string;
  ink: string; ink2: string; ink3: string; line: string; line2: string;
  brand: string; onBrand: string; brandSoft: string; brandInk: string;
  pos: string; posSoft: string; warn: string; warnSoft: string; neg: string; negSoft: string;
  sandbox: string;
};

export const light: Theme = {
  dark: false,
  bg: '#f5f6f8', surface: '#ffffff', surface2: '#f0f2f5', surface3: '#e6e9ee',
  ink: '#0d1220', ink2: '#394155', ink3: '#5b6477', line: '#e3e6eb', line2: '#cfd4dc',
  brand: '#4f46e5', onBrand: '#ffffff', brandSoft: '#eef0ff', brandInk: '#3730a3',
  pos: '#047857', posSoft: '#e6f6ee', warn: '#9a5b05', warnSoft: '#fdf3df', neg: '#c42b2b', negSoft: '#fdeceb',
  sandbox: '#9a5b05',
};

export const dark: Theme = {
  dark: true,
  bg: '#090b10', surface: '#11141b', surface2: '#181c25', surface3: '#222733',
  ink: '#eef0f5', ink2: '#c5cad6', ink3: '#959eb0', line: '#242935', line2: '#353b4a',
  brand: '#8f8aff', onBrand: '#0b0b1c', brandSoft: '#1c1e3b', brandInk: '#c0bdff',
  pos: '#34d399', posSoft: '#0d2a1f', warn: '#fbbf24', warnSoft: '#2b2210', neg: '#f87171', negSoft: '#2e1414',
  sandbox: '#fbbf24',
};

export const space = {xs: 4, s: 8, m: 12, l: 16, xl: 24, xxl: 32};
export const radius = {s: 10, m: 14, l: 20, pill: 999};
export const type = {
  hero: {fontSize: 40, fontWeight: '700' as const, letterSpacing: -1, fontVariant: ['tabular-nums' as const]},
  h1: {fontSize: 26, fontWeight: '700' as const, letterSpacing: -0.4},
  h2: {fontSize: 19, fontWeight: '600' as const},
  body: {fontSize: 16},
  small: {fontSize: 13.5},
  label: {fontSize: 12, fontWeight: '600' as const, letterSpacing: 0.8, textTransform: 'uppercase' as const},
  num: {fontVariant: ['tabular-nums' as const]},
};

// 8 deterministic avatar hues (W5 avatar(name)) as [background, ink] per theme.
const HUES_L = [['#eef0ff', '#3730a3'], ['#e6f6ee', '#047857'], ['#fdf3df', '#9a5b05'], ['#fdeceb', '#c42b2b'], ['#e7f3fb', '#0b5f8a'], ['#f3ecfd', '#6b2fb3'], ['#e9f6f6', '#0e6e6e'], ['#f6efe6', '#7a4b12']];
const HUES_D = [['#1c1e3b', '#c0bdff'], ['#0d2a1f', '#34d399'], ['#2b2210', '#fbbf24'], ['#2e1414', '#f87171'], ['#0f2433', '#7cc8f2'], ['#24163a', '#c9a6ff'], ['#0f2929', '#6fd6d6'], ['#2a1f12', '#e0b27a']];
export function hue(name: string, t: Theme): [string, string] {
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return (t.dark ? HUES_D : HUES_L)[h % 8] as [string, string];
}

export const ThemeContext = createContext<Theme>(light);
export const useTheme = () => useContext(ThemeContext);
