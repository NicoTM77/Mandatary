import { useMemo } from 'react';
import { encode } from 'uqr';

/** White quiet zone around the symbol, in modules. The QR standard asks for four; scanners rely on it. */
const QUIET_ZONE = 4;

/**
 * Pure, local QR encoding (the bundled `uqr` package: no network, no DOM, no dependencies). Returns the symbol as an SVG path
 * of horizontal runs plus the side length in modules, or null when the text cannot be encoded.
 *
 * Error correction M (15 %): enough for a clean on-screen scan, and it keeps the symbol small. The text is encoded exactly as
 * given; nothing is added, shortened or re-ordered.
 */
export function qrPath(text: string): { size: number; path: string } | null {
  try {
    const { data, size } = encode(text, { ecc: 'M', border: 0 });
    let path = '';
    for (let y = 0; y < size; y++) {
      const row = data.at(y);
      if (!row) return null;
      let x = 0;
      while (x < size) {
        if (!row.at(x)) {
          x++;
          continue;
        }
        const start = x;
        while (x < size && row.at(x)) x++;
        path += `M${start + QUIET_ZONE} ${y + QUIET_ZONE}h${x - start}v1h${start - x}z`;
      }
    }
    return { size: size + QUIET_ZONE * 2, path };
  } catch {
    return null;
  }
}

/**
 * A scannable QR code drawn as inline SVG (CSP: no data: or remote images, no inline style).
 *
 * Always black modules on a white field with the standard quiet zone, in BOTH themes: scanners expect dark-on-light, and an
 * inverted code in dark mode is the common reason a scan fails. The white tile is deliberate and is not a theme token. The
 * encoded text is never placed in the DOM as text, an attribute or the accessible name: the label says what the code is for,
 * and the screen-reader alternative is the setup key shown beside it.
 */
export function QrCode({ value, label, className = 'size-56' }: { value: string; label: string; className?: string }) {
  const symbol = useMemo(() => qrPath(value), [value]);
  if (!symbol) return null;
  return (
    <svg viewBox={`0 0 ${symbol.size} ${symbol.size}`} role="img" aria-label={label} shapeRendering="crispEdges" className={`max-w-full rounded-control border border-line-strong ${className}`}>
      <rect width={symbol.size} height={symbol.size} fill="#ffffff" />
      <path d={symbol.path} fill="#000000" />
    </svg>
  );
}
