export const amount = new Intl.NumberFormat(undefined, {
  maximumFractionDigits: 9,
});

export function cpuTime(ns: number) {
  if (ns >= 1e9) return `${amount.format(ns / 1e9)} s`;
  if (ns >= 1e6) return `${amount.format(ns / 1e6)} ms`;
  if (ns >= 1e3) return `${amount.format(ns / 1e3)} µs`;
  return `${ns} ns`;
}
