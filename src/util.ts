/** Cuts `text` to `limit` chars and says how much was left out. */
export function truncate(text: string, limit: number): { text: string; truncated: boolean } {
  if (text.length <= limit) return { text, truncated: false };
  return { text: `${text.slice(0, limit)}... (truncated, ${text.length} chars total)`, truncated: true };
}
