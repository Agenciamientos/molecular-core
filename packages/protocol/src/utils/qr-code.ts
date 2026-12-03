/**
 * Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level M,
 * Versions 1–14 supporting up to 362 UTF-8 bytes) for browser SVG/PNG and terminal QR rendering.
 */

// GF(256) with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255]!;
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a]! + GF_LOG[b]!]!;
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i]!;
    for (let j = 0; j < poly.length; j += 1) {
      next[j] = (next[j] ?? 0) ^ poly[j]!;
      next[j + 1] = (next[j + 1] ?? 0) ^ gfMul(poly[j]!, factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen);
  const res = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i]! ^ res[0]!;
    res.copyWithin(0, 1);
    res[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j += 1) {
        res[j] = (res[j] ?? 0) ^ gfMul(gen[j + 1]!, factor);
      }
    }
  }
  return res;
}

interface QrVersionSpec {
  version: number;
  /** Max byte-mode payload capacity at ECC level M. */
  maxBytes: number;
  totalDataCodewords: number;
  ecPerBlock: number;
  /** Array of [blockCount, dataCodewordsPerBlock]. */
  blocks: Array<[number, number]>;
  alignmentCenters: number[];
}

// ISO/IEC 18004 Table 9 — ECC Level M, Versions 1..14
const QR_SPECS_M: QrVersionSpec[] = [
  { version: 1, maxBytes: 14, totalDataCodewords: 16, ecPerBlock: 10, blocks: [[1, 16]], alignmentCenters: [] },
  { version: 2, maxBytes: 26, totalDataCodewords: 28, ecPerBlock: 16, blocks: [[1, 28]], alignmentCenters: [6, 18] },
  { version: 3, maxBytes: 42, totalDataCodewords: 44, ecPerBlock: 26, blocks: [[1, 44]], alignmentCenters: [6, 22] },
  { version: 4, maxBytes: 62, totalDataCodewords: 64, ecPerBlock: 18, blocks: [[2, 32]], alignmentCenters: [6, 26] },
  { version: 5, maxBytes: 84, totalDataCodewords: 86, ecPerBlock: 24, blocks: [[2, 43]], alignmentCenters: [6, 30] },
  { version: 6, maxBytes: 106, totalDataCodewords: 108, ecPerBlock: 16, blocks: [[4, 27]], alignmentCenters: [6, 34] },
  { version: 7, maxBytes: 122, totalDataCodewords: 124, ecPerBlock: 18, blocks: [[4, 31]], alignmentCenters: [6, 22, 38] },
  { version: 8, maxBytes: 152, totalDataCodewords: 154, ecPerBlock: 22, blocks: [[2, 38], [2, 39]], alignmentCenters: [6, 24, 42] },
  { version: 9, maxBytes: 180, totalDataCodewords: 182, ecPerBlock: 22, blocks: [[3, 36], [2, 37]], alignmentCenters: [6, 26, 46] },
  { version: 10, maxBytes: 213, totalDataCodewords: 216, ecPerBlock: 26, blocks: [[4, 43], [1, 44]], alignmentCenters: [6, 28, 50] },
  { version: 11, maxBytes: 251, totalDataCodewords: 254, ecPerBlock: 30, blocks: [[1, 50], [4, 51]], alignmentCenters: [6, 30, 54] },
  { version: 12, maxBytes: 287, totalDataCodewords: 290, ecPerBlock: 22, blocks: [[6, 36], [2, 37]], alignmentCenters: [6, 32, 58] },
  { version: 13, maxBytes: 331, totalDataCodewords: 334, ecPerBlock: 22, blocks: [[8, 37], [1, 38]], alignmentCenters: [6, 34, 62] },
  { version: 14, maxBytes: 362, totalDataCodewords: 365, ecPerBlock: 24, blocks: [[4, 40], [5, 41]], alignmentCenters: [6, 26, 46, 66] },
];

// Format info bits for ECC Level M (00) + mask patterns 0..7 (pre-masked with 0x5412)
const FORMAT_BITS_M = [
  0x5412, 0x5125, 0x5e7c, 0x5b4b, 0x45f9, 0x40ce, 0x4f97, 0x4aa0,
];

// BCH(18,6) version info bits for versions 7..14 (generator polynomial 0x1f25)
function computeVersionInfoBits(version: number): number {
  let rem = version << 12;
  for (let bit = 17; bit >= 12; bit -= 1) {
    if ((rem >>> bit) & 1) {
      rem ^= 0x1f25 << (bit - 12);
    }
  }
  return (version << 12) | rem;
}

const VERSION_BITS: Record<number, number> = {
  7: computeVersionInfoBits(7),
  8: computeVersionInfoBits(8),
  9: computeVersionInfoBits(9),
  10: computeVersionInfoBits(10),
  11: computeVersionInfoBits(11),
  12: computeVersionInfoBits(12),
  13: computeVersionInfoBits(13),
  14: computeVersionInfoBits(14),
};

function encodeBytePayload(bytes: Uint8Array, spec: QrVersionSpec): Uint8Array {
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };

  // Mode indicator: 0100 (Byte mode)
  pushBits(0b0100, 4);
  // Character count indicator: 8 bits for versions 1..9, 16 bits for version 10+
  pushBits(bytes.length, spec.version >= 10 ? 16 : 8);
  for (const b of bytes) {
    pushBits(b, 8);
  }

  const maxBits = spec.totalDataCodewords * 8;
  const terminatorLen = Math.min(4, maxBits - bits.length);
  pushBits(0, terminatorLen);
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }

  const data = new Uint8Array(spec.totalDataCodewords);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j += 1) {
      val = (val << 1) | bits[i + j]!;
    }
    data[byteIdx++] = val;
  }

  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (byteIdx < spec.totalDataCodewords) {
    data[byteIdx++] = padBytes[padIdx % 2]!;
    padIdx += 1;
  }

  // Split into RS blocks & interleave
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (const [count, blockLen] of spec.blocks) {
    for (let b = 0; b < count; b += 1) {
      const slice = data.subarray(offset, offset + blockLen);
      offset += blockLen;
      dataBlocks.push(slice);
      ecBlocks.push(rsComputeRemainder(slice, spec.ecPerBlock));
    }
  }

  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  const out: number[] = [];
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const block of dataBlocks) {
      if (i < block.length) out.push(block[i]!);
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (const block of ecBlocks) {
      out.push(block[i]!);
    }
  }

  return new Uint8Array(out);
}

function applyMaskCondition(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function penaltyScore(grid: boolean[][]): number {
  const n = grid.length;
  let score = 0;

  for (let r = 0; r < n; r += 1) {
    let runColor = grid[r]![0]!;
    let runLen = 1;
    for (let c = 1; c < n; c += 1) {
      if (grid[r]![c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = grid[r]![c]!;
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let c = 0; c < n; c += 1) {
    let runColor = grid[0]![c]!;
    let runLen = 1;
    for (let r = 1; r < n; r += 1) {
      if (grid[r]![c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = grid[r]![c]!;
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }

  for (let r = 0; r < n - 1; r += 1) {
    for (let c = 0; c < n - 1; c += 1) {
      const v = grid[r]![c]!;
      if (grid[r]![c + 1] === v && grid[r + 1]![c] === v && grid[r + 1]![c + 1] === v) {
        score += 3;
      }
    }
  }

  let dark = 0;
  for (let r = 0; r < n; r += 1) {
    for (let c = 0; c < n; c += 1) {
      if (grid[r]![c]) dark += 1;
    }
  }
  const percent = (dark * 100) / (n * n);
  score += Math.floor(Math.abs(percent - 50) / 5) * 10;

  return score;
}

/**
 * Generates a boolean QR code matrix (`true` = dark module) for `text`.
 */
export function generateQrMatrix(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);
  const spec = QR_SPECS_M.find((s) => bytes.length <= s.maxBytes);
  if (!spec) {
    throw new Error(`QR payload too long (${bytes.length} bytes; max 362 bytes).`);
  }

  const size = 17 + spec.version * 4;
  const grid: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFunction: boolean[][] = Array.from({ length: size }, () =>
    Array<boolean>(size).fill(false),
  );

  const setFn = (r: number, c: number, dark: boolean) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      grid[r]![c] = dark;
      isFunction[r]![c] = true;
    }
  };

  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFn(r, c, inOuter && (isBorder || isCenter));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i += 1) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }

  const centers = spec.alignmentCenters;
  for (let i = 0; i < centers.length; i += 1) {
    for (let j = 0; j < centers.length; j += 1) {
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === centers.length - 1) ||
        (i === centers.length - 1 && j === 0)
      ) {
        continue;
      }
      const cr = centers[i]!;
      const cc = centers[j]!;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFn(cr + dr, cc + dc, dist === 2 || dist === 0);
        }
      }
    }
  }

  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      setFn(8, i, false);
      setFn(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i += 1) {
    setFn(8, size - 1 - i, false);
    setFn(size - 1 - i, 8, false);
  }
  setFn(size - 8, 8, true);

  const verBits = VERSION_BITS[spec.version];
  if (verBits !== undefined) {
    for (let i = 0; i < 18; i += 1) {
      const bit = ((verBits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFn(b, a, bit);
      setFn(a, b, bit);
    }
  }

  const codewords = encodeBytePayload(bytes, spec);
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol = 5;
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc += 1) {
        const c = rightCol - dc;
        if (isFunction[r]![c]) continue;
        let dark = false;
        if (bitIndex < totalBits) {
          const byte = codewords[bitIndex >>> 3]!;
          dark = ((byte >>> (7 - (bitIndex & 7))) & 1) === 1;
          bitIndex += 1;
        }
        grid[r]![c] = dark;
      }
    }
    upward = !upward;
  }

  const writeFormat = (target: boolean[][], mask: number) => {
    const bits = FORMAT_BITS_M[mask]!;
    const coords1: Array<[number, number]> = [
      [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
      [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
    ];
    for (let i = 0; i < 15; i += 1) {
      const bit = ((bits >>> (14 - i)) & 1) === 1;
      const [r1, c1] = coords1[i]!;
      target[r1]![c1] = bit;
      if (i < 8) {
        target[size - 1 - i]![8] = bit;
      } else {
        target[8]![size - 15 + i] = bit;
      }
    }
  };

  let bestScore = Infinity;
  let bestGrid = grid;

  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = grid.map((row, r) =>
      row.map((cell, c) => (isFunction[r]![c] ? cell : applyMaskCondition(mask, r, c) ? !cell : cell)),
    );
    writeFormat(candidate, mask);
    const score = penaltyScore(candidate);
    if (score < bestScore) {
      bestScore = score;
      bestGrid = candidate;
    }
  }
  return bestGrid;
}

/**
 * Renders a compact, scannable Unicode half-block QR code for Linux/macOS terminals.
 * Packs two QR rows per terminal line using `█`, `▀`, `▄`, and ` `.
 * Defaults to `invert: true` so white quiet zones render cleanly on dark terminal themes.
 */
export function renderTerminalQr(
  text: string,
  options?: { margin?: number; invert?: boolean; indent?: string },
): string {
  const matrix = generateQrMatrix(text);
  const margin = Math.max(0, options?.margin ?? 2);
  const invert = options?.invert ?? true;
  const indent = options?.indent ?? '  ';
  const size = matrix.length;
  const total = size + margin * 2;

  const isFilled = (r: number, c: number): boolean => {
    const mr = r - margin;
    const mc = c - margin;
    const isDarkModule =
      mr >= 0 && mr < size && mc >= 0 && mc < size ? Boolean(matrix[mr]![mc]) : false;
    return invert ? !isDarkModule : isDarkModule;
  };

  const lines: string[] = [];
  for (let r = 0; r < total; r += 2) {
    let line = indent;
    for (let c = 0; c < total; c += 1) {
      const top = isFilled(r, c);
      const bottom = r + 1 < total ? isFilled(r + 1, c) : invert;
      if (top && bottom) {
        line += '█';
      } else if (top) {
        line += '▀';
      } else if (bottom) {
        line += '▄';
      } else {
        line += ' ';
      }
    }
    lines.push(line);
  }
  return lines.join('\n');
}
