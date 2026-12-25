// Money in the app is ALWAYS integer minor units (paisa / cents), parsed from text with string
// arithmetic - never through a float - and every balance shown comes from the server.
const SYMBOL: Record<string, string> = {PKR: 'Rs', USD: '$', AED: 'AED', GBP: '£', EUR: '€', SAR: 'SAR'};

function group(intPart: string): string {
  return intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

/** 123456 -> "Rs 1,234.56"; whole amounts drop ".00" when `compact`. */
export function formatMinor(minor: number, currency = 'PKR', opts: {compact?: boolean; signed?: boolean} = {}): string {
  if (!Number.isSafeInteger(minor)) throw new Error('amount must be an integer number of minor units');
  const neg = minor < 0;
  const abs = Math.abs(minor);
  const whole = group(String(Math.floor(abs / 100)));
  const cents = String(abs % 100).padStart(2, '0');
  const num = opts.compact && cents === '00' ? whole : `${whole}.${cents}`;
  const sym = SYMBOL[currency] ?? currency;
  const sep = sym.length > 1 && /[A-Za-z]$/.test(sym) ? ' ' : '';
  const sign = neg ? '-' : opts.signed && minor > 0 ? '+' : '';
  return `${sign}${sym}${sep}${num}`;
}

/** "1,250.5" -> 125050. Returns null for anything that is not a positive amount with <= 2 decimals. */
export function parseAmount(text: string): number | null {
  const s = text.replace(/,/g, '').trim();
  const m = /^(\d{1,12})(?:\.(\d{1,2}))?$/.exec(s);
  if (!m) return null;
  const minor = Number(m[1]) * 100 + Number((m[2] ?? '').padEnd(2, '0'));
  return minor > 0 && Number.isSafeInteger(minor) ? minor : null;
}

/** Keypad editing on the text form (what the user sees), keeping at most 2 decimals. */
export function keypadInput(current: string, key: string): string {
  if (key === 'back') return current.slice(0, -1);
  if (key === '.') return current.includes('.') ? current : (current || '0') + '.';
  if (!/^\d$/.test(key)) return current;
  const [, dec] = current.split('.');
  if (dec !== undefined && dec.length >= 2) return current;
  if (current === '0') return key;
  if (current.replace('.', '').length >= 12) return current;
  return current + key;
}
