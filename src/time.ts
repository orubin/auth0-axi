import { AxiError } from "axi-sdk-js";

export function parseTime(v: string, now = Date.now()): number | undefined {
  const rel = /^(\d+)\s*(s|m|h|d)$/.exec(v.trim());
  if (rel) return now - Number(rel[1]) * { s: 1e3, m: 6e4, h: 3.6e6, d: 8.64e7 }[rel[2] as "s"];
  if (/^\d{13}$/.test(v)) return Number(v);
  // Only real dates: Date.parse("5") or Date.parse("2024") would silently mean years ago.
  const iso = v.trim();
  if (!/^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?$/.test(iso)) return undefined;
  // Date.parse rolls 2026-02-30 over to March 2: reject dates that do not exist.
  const [y, mo, d] = iso.slice(0, 10).split("-").map(Number);
  const day = new Date(Date.UTC(y, mo - 1, d));
  if (day.getUTCMonth() !== mo - 1 || day.getUTCDate() !== d) return undefined;
  // A date-time without a zone is UTC, as the output labels say (Date.parse would read it as local time).
  const withT = iso.replace(" ", "T");
  const t = Date.parse(/T/.test(withT) && !/(Z|[+-]\d{2}:?\d{2})$/.test(withT) ? `${withT}Z` : withT);
  return Number.isNaN(t) ? undefined : t;
}

export interface Window {
  start: number;
  end: number;
  label: string;
}

/** --since / --until (and the --start / --end names agents reach for) into a checked window. */
export function windowFrom(flags: Record<string, unknown>, fallback: string, now = Date.now()): Window {
  const pick = (names: string[]) => {
    const given = names.filter((n) => typeof flags[n] === "string").map((n) => [n, flags[n] as string] as const);
    const values = [...new Set(given.map(([, v]) => v))];
    if (values.length > 1) throw new AxiError(`${given.map(([n]) => `--${n}`).join(" and ")} disagree: pass one`, "VALIDATION_ERROR", ["Use --since and --until"]);
    return values[0];
  };
  const since = pick(["since", "start"]);
  const until = pick(["until", "end"]);
  const end = until ? parseTime(until, now) : now;
  // Without --since the window reaches back the default length from its end, not from now.
  const start = since !== undefined ? parseTime(since, now) : end === undefined ? undefined : parseTime(fallback, end);
  if (start === undefined) throw new AxiError(`cannot read --since "${since}"`, "VALIDATION_ERROR", ["Use 15m, 2h, 3d, an ISO time like 2026-01-05T10:00:00Z, or epoch ms"]);
  if (end === undefined) throw new AxiError(`cannot read --until "${until}"`, "VALIDATION_ERROR", ["Use 15m, 2h, 3d, an ISO time, or epoch ms"]);
  if (start >= end) throw new AxiError("the window is empty: --since is not before --until", "VALIDATION_ERROR", ["Swap them, or widen --since"]);
  const iso = (t: number) => new Date(t).toISOString().slice(0, 19).replace("T", " ");
  return { start, end, label: `${iso(start)} to ${iso(end)} UTC` };
}

export const TIME_FLAGS = { since: "string", until: "string", start: "string", end: "string" } as const;
