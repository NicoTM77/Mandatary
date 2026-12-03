import jsQR from 'jsqr';

/**
 * TEST SUPPORT ONLY (imported by *.test.tsx; nothing in the application imports it, so the `jsqr` decoder, a devDependency,
 * never reaches the bundle). Reads a rendered `<QrCode>`: takes the very SVG elements the page draws (the white field and the
 * black path), paints them into a pixel buffer exactly as a browser would at `scale` pixels per module, and decodes that buffer
 * with an independent QR reader. It answers "what would a phone scanning this screen read?".
 */
export function decodeRenderedQr(svg: Element, scale = 6): string | null {
  const viewBox = svg.getAttribute('viewBox')?.split(' ').map(Number);
  const size = viewBox?.[2];
  const path = svg.querySelector('path')?.getAttribute('d');
  const background = svg.querySelector('rect')?.getAttribute('fill');
  if (!size || !Number.isInteger(size) || !path || background !== '#ffffff') return null;
  const side = size * scale;
  const pixels = new Uint8ClampedArray(side * side * 4).fill(255); // opaque white
  for (const match of path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
    const [x, y, width] = [Number(match[1]), Number(match[2]), Number(match[3])];
    for (let py = y * scale; py < (y + 1) * scale; py++) {
      for (let px = x * scale; px < (x + width) * scale; px++) {
        const at = (py * side + px) * 4;
        pixels.fill(0, at, at + 3); // black; alpha stays opaque
      }
    }
  }
  return jsQR(pixels, side, side)?.data ?? null;
}

/** Decodes a PNG screenshot (RGBA already unpacked by the caller) with the same reader. */
export function decodeRgba(pixels: Uint8ClampedArray, width: number, height: number): string | null {
  return jsQR(pixels, width, height)?.data ?? null;
}
