import { useEffect, useRef, useState } from 'react';
import {
  Check,
  Copy,
  File,
  FileUp,
  FolderOpen,
  FolderUp,
  KeyRound,
  Loader2,
  Lock,
  Type,
} from 'lucide-react';

/* ------------------------------------------------------------------ */
/* Cifrix Core                                                         */
/*                                                                     */
/* Par de claves sobre un anillo de polinomios módulo q: la pública   */
/* es (a, b = a·s + e) con s y e pequeños; recuperar s desde la       */
/* pública es el problema duro que protege cada secreto de sesión.    */
/* Cada cifrado estrena un secreto de sesión aleatorio de 64 bytes,   */
/* protegido coeficiente a coeficiente con la clave pública activa.   */
/* El contenido se cifra en bloques de 32 bytes encadenados, con 32   */
/* rondas no lineales por bloque, sustitución, rotaciones,            */
/* multiplicaciones y difusión entre las ocho palabras del bloque,   */
/* más relleno aleatorio de longitud variable. La salida usa el       */
/* alfabeto propio de Cifrix, sin encabezado ni prefijo.              */
/* ------------------------------------------------------------------ */

const N = 1024;
const Q = 12289;
const ROUNDS = 32;
const BLOCK = 32;

const ALPHABET_SOURCE =
  'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789!#$%&*+?@';
const ALPHABET = Array.from(
  { length: 64 },
  (_, i) => ALPHABET_SOURCE[(i * 37 + 11) % 64],
).join('');

const MIX_CONSTANTS = [
  0x9e3779b9, 0x85ebca6b, 0xc2b2ae35, 0x27d4eb2f,
  0x165667b1, 0xd3a2646c, 0xfd7046c5, 0xb55a4f09,
];
const MIX_MULTIPLIERS = [
  0x9e3779b1, 0x85ebca6b, 0xc2b2ae35, 0x27d4eb2f,
  0x9fb21c65, 0x9e3779b9, 0x85ebca77, 0xc2b2ae3d,
];
const MIX_ROTATIONS = [7, 11, 17, 23, 5, 13, 19, 29];
const POPCOUNT4 = [0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4];

type PublicKey = {
  a: Int32Array;
  b: Int32Array;
  fingerprint: string;
};

type Mode = 'texto' | 'archivo' | 'carpeta';

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += 65536) {
    crypto.getRandomValues(out.subarray(offset, Math.min(length, offset + 65536)));
  }
  return out;
}

function rotl(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function modQ(x: number): number {
  const r = x % Q;
  return r < 0 ? r + Q : r;
}

/** Coeficientes pequeños entre -4 y 4, centrados en cero. */
function smallCoefficients(): Int32Array {
  const bytes = randomBytes(N);
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    out[i] = POPCOUNT4[bytes[i] & 15] - POPCOUNT4[bytes[i] >> 4];
  }
  return out;
}

function uniformCoefficients(): Int32Array {
  const out = new Int32Array(N);
  let filled = 0;
  while (filled < N) {
    const batch = new Uint16Array(2048);
    crypto.getRandomValues(batch);
    for (let i = 0; i < batch.length && filled < N; i++) {
      const value = batch[i] & 0x3fff;
      if (value < Q) out[filled++] = value;
    }
  }
  return out;
}

/** Multiplicación de polinomios en el anillo módulo x^N + 1 y módulo q. */
function polyMultiply(x: Int32Array, y: Int32Array): Int32Array {
  const acc = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const xi = x[i];
    if (xi === 0) continue;
    const split = N - i;
    for (let j = 0; j < split; j++) {
      acc[i + j] += xi * y[j];
    }
    for (let j = split; j < N; j++) {
      acc[i + j - N] -= xi * y[j];
    }
  }
  for (let i = 0; i < N; i++) acc[i] = modQ(acc[i]);
  return acc;
}

function polyAdd(x: Int32Array, y: Int32Array): Int32Array {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) out[i] = modQ(x[i] + y[i]);
  return out;
}

/** Empaqueta coeficientes en bits, del más significativo al menos. */
function packCoefficients(coeffs: Int32Array, bits: number): Uint8Array {
  const out = new Uint8Array(Math.ceil((coeffs.length * bits) / 8));
  let bitPos = 0;
  for (let i = 0; i < coeffs.length; i++) {
    for (let b = bits - 1; b >= 0; b--) {
      if ((coeffs[i] >> b) & 1) {
        out[bitPos >> 3] |= 1 << (7 - (bitPos & 7));
      }
      bitPos++;
    }
  }
  return out;
}

function compressCoefficients(coeffs: Int32Array, bits: number): Int32Array {
  const levels = 1 << bits;
  const out = new Int32Array(coeffs.length);
  for (let i = 0; i < coeffs.length; i++) {
    out[i] = Math.round((coeffs[i] * levels) / Q) % levels;
  }
  return out;
}

function encodeAlphabet(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    let chunk = ALPHABET[b0 >> 2] + ALPHABET[((b0 & 3) << 4) | (b1 >> 4)];
    if (has1) chunk += ALPHABET[((b1 & 15) << 2) | (b2 >> 6)];
    if (has2) chunk += ALPHABET[b2 & 63];
    parts.push(chunk);
  }
  return parts.join('');
}

function wrapLines(text: string, width: number): string {
  const lines: string[] = [];
  for (let i = 0; i < text.length; i += width) {
    lines.push(text.slice(i, i + width));
  }
  return lines.join('\n') + '\n';
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/* Mezcla no lineal de ocho palabras: base de la huella, la marca     */
/* interna y la derivación de claves de ronda.                        */
function mixState(state: Uint32Array, tweak: number): void {
  for (let i = 0; i < 8; i++) {
    const neighbour = state[(i + 1) & 7];
    const across = state[(i + 3) & 7];
    let v = (state[i] ^ rotl(neighbour, MIX_ROTATIONS[i]) ^ (tweak + i * 0x9e3779b9)) >>> 0;
    v = Math.imul(v ^ across, MIX_MULTIPLIERS[i]) >>> 0;
    v = (v ^ (v >>> 13)) >>> 0;
    v = rotl(v, MIX_ROTATIONS[(i + 3) & 7]);
    v = Math.imul(v, 0x85ebca6b) >>> 0;
    v = (v ^ (v >>> 16)) >>> 0;
    state[i] = v;
  }
}

function absorbBlock(state: Uint32Array, bytes: Uint8Array, offset: number, tweak: number): void {
  for (let word = 0; word < 8; word++) {
    const p = offset + word * 4;
    let value = 0;
    for (let k = 0; k < 4; k++) {
      value = ((value << 8) | (p + k < bytes.length ? bytes[p + k] : 0)) >>> 0;
    }
    state[word] = (state[word] ^ value) >>> 0;
  }
  mixState(state, tweak);
  mixState(state, tweak ^ 0x9e3779b9);
}

function stateBytes(state: Uint32Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = (state[i >> 2] >>> (24 - (i & 3) * 8)) & 255;
  }
  return out;
}

function fingerprintOf(a: Int32Array, b: Int32Array): string {
  const state = new Uint32Array(MIX_CONSTANTS);
  absorbBlock(state, packCoefficients(a, 14), 0, 0x43494601);
  const packedA = packCoefficients(a, 14);
  for (let offset = BLOCK; offset < packedA.length; offset += BLOCK) {
    absorbBlock(state, packedA, offset, 0x43494601 + offset);
  }
  const packedB = packCoefficients(b, 14);
  for (let offset = 0; offset < packedB.length; offset += BLOCK) {
    absorbBlock(state, packedB, offset, 0x43494602 + offset);
  }
  for (let i = 0; i < 10; i++) mixState(state, 0x43494603 + i);
  const encoded = encodeAlphabet(stateBytes(state, 6));
  return `${encoded.slice(0, 4)}-${encoded.slice(4, 8)}`;
}

function wordsOf(bytes: Uint8Array): Uint32Array {
  const words = new Uint32Array(bytes.length / 4);
  for (let i = 0; i < words.length; i++) {
    const p = i * 4;
    words[i] = ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) >>> 0;
  }
  return words;
}

function deriveMaterial(secret: Uint8Array): { roundKeys: Uint32Array; iv: Uint32Array } {
  const secretWords = wordsOf(secret);
  const state = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    state[i] = (secretWords[i] ^ secretWords[i + 8] ^ MIX_CONSTANTS[i]) >>> 0;
  }
  const iv = new Uint32Array(8);
  const roundKeys = new Uint32Array(ROUNDS * 4);
  for (let block = 0; block < 2 + ROUNDS; block++) {
    for (let iter = 0; iter < 4; iter++) {
      mixState(state, (block * 4 + iter) ^ secretWords[(block + iter) & 15]);
    }
    const target = block < 2 ? iv : roundKeys;
    const base = block < 2 ? block * 4 : (block - 2) * 4;
    for (let i = 0; i < 4; i++) {
      target[base + i] = (state[i] ^ secretWords[(block + i + 4) & 15]) >>> 0;
    }
  }
  return { roundKeys, iv };
}

/** Marca interna de 8 bytes ligada al secreto, al modo y al contenido. */
async function internalTag(
  secret: Uint8Array,
  modeByte: number,
  data: Uint8Array,
  onProgress?: (percent: number) => void,
): Promise<Uint8Array> {
  const secretWords = wordsOf(secret);
  const state = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    state[i] = (secretWords[i] ^ secretWords[i + 8] ^ MIX_CONSTANTS[7 - i] ^ 0x54414721) >>> 0;
  }
  const prefix = new Uint8Array(BLOCK);
  prefix[0] = modeByte;
  prefix[4] = (data.length >>> 24) & 255;
  prefix[5] = (data.length >>> 16) & 255;
  prefix[6] = (data.length >>> 8) & 255;
  prefix[7] = data.length & 255;
  absorbBlock(state, prefix, 0, 0x54414701);
  const blocks = Math.max(1, Math.ceil(data.length / BLOCK));
  for (let block = 0; block < blocks; block++) {
    absorbBlock(state, data, block * BLOCK, 0x54414702 + block);
    if (block > 0 && block % 8192 === 0) {
      onProgress?.(Math.round((block / blocks) * 100));
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
  for (let i = 0; i < 12; i++) mixState(state, 0x54414703 + i);
  state[0] = (state[0] ^ secretWords[0]) >>> 0;
  state[1] = (state[1] ^ secretWords[8]) >>> 0;
  return stateBytes(state, 8);
}

function substituteByte(x: number): number {
  let t = x ^ 0xa6;
  t = (t * 167) & 255;
  t ^= t >> 4;
  t = ((t << 5) | (t >> 3)) & 255;
  t = (t + 0x3d) & 255;
  t ^= (t << 3) & 255;
  return t;
}

function substituteWord(x: number): number {
  return (
    ((substituteByte((x >>> 24) & 255) << 24) |
      (substituteByte((x >>> 16) & 255) << 16) |
      (substituteByte((x >>> 8) & 255) << 8) |
      substituteByte(x & 255)) >>>
    0
  );
}

/** Bloques de 32 bytes encadenados; 32 rondas no lineales por bloque. */
async function encryptBlocks(
  plain: Uint8Array,
  roundKeys: Uint32Array,
  iv: Uint32Array,
  onProgress?: (percent: number) => void,
): Promise<Uint8Array> {
  const out = new Uint8Array(plain.length);
  const previous = new Uint32Array(iv);
  const blocks = plain.length / BLOCK;
  for (let block = 0; block < blocks; block++) {
    const p = block * BLOCK;
    const words = new Uint32Array(8);
    for (let i = 0; i < 8; i++) {
      const q = p + i * 4;
      words[i] =
        (((plain[q] << 24) | (plain[q + 1] << 16) | (plain[q + 2] << 8) | plain[q + 3]) >>>
          0) ^
        previous[i];
    }
    let l0 = words[0], l1 = words[1], l2 = words[2], l3 = words[3];
    let r0 = words[4], r1 = words[5], r2 = words[6], r3 = words[7];
    for (let round = 0; round < ROUNDS; round++) {
      const k = round * 4;
      let a = (r0 ^ roundKeys[k]) >>> 0;
      let b = (r1 ^ roundKeys[k + 1]) >>> 0;
      let c = (r2 ^ roundKeys[k + 2]) >>> 0;
      let d = (r3 ^ roundKeys[k + 3]) >>> 0;
      a = Math.imul(rotl((a ^ b) >>> 0, 7), 0x9e3779b1) >>> 0;
      a = (a ^ (a >>> 13)) >>> 0;
      b = Math.imul(rotl((b ^ c) >>> 0, 11), 0x85ebca6b) >>> 0;
      b = (b ^ (b >>> 16)) >>> 0;
      c = Math.imul(rotl((c ^ d) >>> 0, 17), 0xc2b2ae35) >>> 0;
      c = (c ^ (c >>> 13)) >>> 0;
      d = Math.imul(rotl((d ^ a) >>> 0, 23), 0x27d4eb2f) >>> 0;
      d = (d ^ (d >>> 15)) >>> 0;
      a = (a ^ rotl(c, 9)) >>> 0;
      b = (b ^ rotl(d, 13)) >>> 0;
      c = (c ^ rotl(a, 19)) >>> 0;
      d = (d ^ rotl(b, 5)) >>> 0;
      a = substituteWord(a);
      const n0 = (l0 ^ a) >>> 0;
      const n1 = (l1 ^ b) >>> 0;
      const n2 = (l2 ^ c) >>> 0;
      const n3 = (l3 ^ d) >>> 0;
      l0 = r0; l1 = r1; l2 = r2; l3 = r3;
      r0 = n0; r1 = n1; r2 = n2; r3 = n3;
    }
    const cipherWords = [l0, l1, l2, l3, r0, r1, r2, r3];
    for (let i = 0; i < 8; i++) {
      const value = cipherWords[i] >>> 0;
      previous[i] = value;
      const q = p + i * 4;
      out[q] = (value >>> 24) & 255;
      out[q + 1] = (value >>> 16) & 255;
      out[q + 2] = (value >>> 8) & 255;
      out[q + 3] = value & 255;
    }
    if (block > 0 && block % 8192 === 0) {
      onProgress?.(Math.round((block / blocks) * 100));
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
  return out;
}

async function cifrixEncrypt(
  data: Uint8Array,
  modeByte: number,
  publicKey: PublicKey,
  onProgress?: (percent: number) => void,
): Promise<Uint8Array> {
  const secret = randomBytes(64);
  const tag = await internalTag(secret, modeByte, data, (p) =>
    onProgress?.(Math.round(p * 0.35)),
  );

  const extraPadding = randomBytes(1)[0];
  const alignment = (BLOCK - ((data.length + tag.length + 2) % BLOCK)) % BLOCK;
  const paddingLength = alignment + extraPadding;
  const plain = new Uint8Array(data.length + tag.length + paddingLength + 2);
  plain.set(data, 0);
  plain.set(tag, data.length);
  plain.set(randomBytes(paddingLength), data.length + tag.length);
  plain[plain.length - 2] = (paddingLength >> 8) & 255;
  plain[plain.length - 1] = paddingLength & 255;

  // Secreto de sesión y modo, coeficiente a coeficiente, con la pública.
  const messageBytes = new Uint8Array(N / 8);
  messageBytes.set(secret, 0);
  messageBytes[64] = modeByte;
  messageBytes.set(randomBytes(N / 8 - 65), 65);
  const message = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const bit = (messageBytes[i >> 3] >> (7 - (i & 7))) & 1;
    message[i] = bit ? Q >> 1 : 0;
  }
  const r = smallCoefficients();
  const u = polyAdd(polyMultiply(publicKey.a, r), smallCoefficients());
  const v = polyAdd(
    polyAdd(polyMultiply(publicKey.b, r), smallCoefficients()),
    message,
  );
  const protectedSecret = concatBytes([
    packCoefficients(compressCoefficients(u, 9), 9),
    packCoefficients(compressCoefficients(v, 6), 6),
  ]);

  const { roundKeys, iv } = deriveMaterial(secret);
  const cipher = await encryptBlocks(plain, roundKeys, iv, (p) =>
    onProgress?.(35 + Math.round(p * 0.65)),
  );
  return concatBytes([protectedSecret, cipher]);
}

function generateKeyPair(): { publicKey: PublicKey; privateFile: string } {
  const a = uniformCoefficients();
  const s = smallCoefficients();
  const e = smallCoefficients();
  const b = polyAdd(polyMultiply(a, s), e);
  const fingerprint = fingerprintOf(a, b);

  const privateBytes = new Uint8Array(N / 2);
  for (let i = 0; i < N; i += 2) {
    privateBytes[i / 2] = ((s[i] + 4) << 4) | (s[i + 1] + 4);
  }
  const privateFile =
    'CIFRIX\n' +
    'Clave privada\n' +
    `Huella: ${fingerprint}\n` +
    'Cifrix Core · n=1024 · q=12289 · u=9 · v=6 · rondas=32\n\n' +
    wrapLines(encodeAlphabet(privateBytes), 64);

  return { publicKey: { a, b, fingerprint }, privateFile };
}

/** Paquete interno de archivo y carpeta: rutas relativas y contenido. */
function buildPackage(entries: { path: string; data: Uint8Array }[]): Uint8Array {
  const encoder = new TextEncoder();
  const parts: Uint8Array[] = [];
  const count = new Uint8Array(4);
  count[0] = (entries.length >>> 24) & 255;
  count[1] = (entries.length >>> 16) & 255;
  count[2] = (entries.length >>> 8) & 255;
  count[3] = entries.length & 255;
  parts.push(count);
  for (const entry of entries) {
    const pathBytes = encoder.encode(entry.path);
    const header = new Uint8Array(6);
    header[0] = (pathBytes.length >> 8) & 255;
    header[1] = pathBytes.length & 255;
    header[2] = (entry.data.length >>> 24) & 255;
    header[3] = (entry.data.length >>> 16) & 255;
    header[4] = (entry.data.length >>> 8) & 255;
    header[5] = entry.data.length & 255;
    parts.push(header, pathBytes, entry.data);
  }
  return concatBytes(parts);
}

function downloadText(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let value = bytes / 1024;
  let unit = units[0];
  for (let i = 1; i < units.length && value >= 1024; i++) {
    value /= 1024;
    unit = units[i];
  }
  return `${value.toLocaleString('es-ES', { maximumFractionDigits: 1 })} ${unit}`;
}

function outputName(name: string): string {
  const base = name.replace(/\.[^.]+$/, '') || name;
  return `${base}.cifrix`;
}

/* Logo: el mismo dibujo, con su marco completo, en la web y el favicon. */
const LOGO_ARC = 'M43.5 22.5 A14.5 14.5 0 1 0 43.5 41.5';
const LOGO_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">' +
  '<rect x="3" y="3" width="58" height="58" rx="18" fill="#14171a" stroke="#d9a441" stroke-width="3"/>' +
  '<rect x="8" y="8" width="48" height="48" rx="14" fill="none" stroke="#d9a441" stroke-opacity="0.35" stroke-width="1"/>' +
  `<path d="${LOGO_ARC}" fill="none" stroke="#ece9e2" stroke-width="6.5" stroke-linecap="round"/>` +
  '<rect x="28.25" y="28.25" width="7.5" height="7.5" rx="1.6" transform="rotate(45 32 32)" fill="#d9a441"/>' +
  '</svg>';

function Logo() {
  return (
    <svg viewBox="0 0 64 64" className="h-[60px] w-[60px] shrink-0" aria-hidden="true">
      <rect x="3" y="3" width="58" height="58" rx="18" fill="#14171a" stroke="#d9a441" strokeWidth="3" />
      <rect x="8" y="8" width="48" height="48" rx="14" fill="none" stroke="#d9a441" strokeOpacity="0.35" strokeWidth="1" />
      <path d={LOGO_ARC} fill="none" stroke="#ece9e2" strokeWidth="6.5" strokeLinecap="round" />
      <rect x="28.25" y="28.25" width="7.5" height="7.5" rx="1.6" transform="rotate(45 32 32)" fill="#d9a441" />
    </svg>
  );
}

const MODE_TITLES: Record<Mode, string> = {
  texto: 'Cifrar texto',
  archivo: 'Cifrar archivo',
  carpeta: 'Cifrar carpeta',
};

export default function App() {
  const [publicKey, setPublicKey] = useState<PublicKey | null>(null);
  const [keyNotice, setKeyNotice] = useState<string | null>(null);
  const [confirmRegenerate, setConfirmRegenerate] = useState(false);
  const [highlightKey, setHighlightKey] = useState(false);
  const [mode, setMode] = useState<Mode>('texto');
  const [original, setOriginal] = useState('');
  const [result, setResult] = useState('');
  const [copied, setCopied] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [folder, setFolder] = useState<{ name: string; files: File[]; total: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'warn'; text: string } | null>(null);

  const keyCardRef = useRef<HTMLDivElement>(null);
  const resultRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.title = 'Cifrix';
    let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    if (!link) {
      link = document.createElement('link');
      link.rel = 'icon';
      document.head.appendChild(link);
    }
    link.type = 'image/svg+xml';
    link.href = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(LOGO_SVG)}`;
  }, []);

  useEffect(() => {
    folderInputRef.current?.setAttribute('webkitdirectory', '');
    folderInputRef.current?.setAttribute('directory', '');
  }, []);

  function handleGenerateKey() {
    const generated = generateKeyPair();
    downloadText('cifrix-clave-privada.txt', generated.privateFile);
    setPublicKey(generated.publicKey);
    setKeyNotice('Clave privada descargada. Guárdala fuera de Cifrix.');
    setConfirmRegenerate(false);
    setHighlightKey(false);
    setResult('');
    setCopied(false);
    setNotice(null);
  }

  function requireKey(): PublicKey | null {
    if (publicKey) return publicKey;
    setNotice({ kind: 'warn', text: 'Genera primero tu clave privada.' });
    setHighlightKey(true);
    keyCardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    return null;
  }

  function changeMode(next: Mode) {
    setMode(next);
    setNotice(null);
    setCopied(false);
  }

  async function handleEncryptText() {
    const key = requireKey();
    if (!key) return;
    if (original.length === 0) {
      setNotice({ kind: 'warn', text: 'Escribe un texto primero.' });
      return;
    }
    setBusy(true);
    setProgress(0);
    setNotice(null);
    try {
      const cipher = await cifrixEncrypt(
        new TextEncoder().encode(original),
        1,
        key,
        setProgress,
      );
      setResult(encodeAlphabet(cipher));
      setCopied(false);
    } catch {
      setNotice({ kind: 'warn', text: 'No se ha podido cifrar. Inténtalo de nuevo.' });
    } finally {
      setBusy(false);
    }
  }

  async function handleEncryptFile() {
    const key = requireKey();
    if (!key) return;
    if (!selectedFile) {
      setNotice({ kind: 'warn', text: 'Selecciona primero un archivo.' });
      return;
    }
    setBusy(true);
    setProgress(0);
    setNotice(null);
    try {
      const data = new Uint8Array(await selectedFile.arrayBuffer());
      const cipher = await cifrixEncrypt(
        buildPackage([{ path: selectedFile.name, data }]),
        2,
        key,
        setProgress,
      );
      downloadText(outputName(selectedFile.name), wrapLines(encodeAlphabet(cipher), 72));
      setNotice({ kind: 'ok', text: 'Archivo cifrado descargado.' });
    } catch {
      setNotice({ kind: 'warn', text: 'No se ha podido cifrar. Inténtalo de nuevo.' });
    } finally {
      setBusy(false);
    }
  }

  async function handleEncryptFolder() {
    const key = requireKey();
    if (!key) return;
    if (!folder || folder.files.length === 0) {
      setNotice({ kind: 'warn', text: 'Selecciona primero una carpeta.' });
      return;
    }
    setBusy(true);
    setProgress(0);
    setNotice(null);
    try {
      const sorted = [...folder.files].sort((x, y) =>
        (x.webkitRelativePath || x.name).localeCompare(y.webkitRelativePath || y.name),
      );
      const entries: { path: string; data: Uint8Array }[] = [];
      for (const file of sorted) {
        entries.push({
          path: file.webkitRelativePath || file.name,
          data: new Uint8Array(await file.arrayBuffer()),
        });
      }
      const cipher = await cifrixEncrypt(buildPackage(entries), 3, key, setProgress);
      downloadText(`${folder.name}.cifrix`, wrapLines(encodeAlphabet(cipher), 72));
      setNotice({ kind: 'ok', text: 'Carpeta cifrada descargada.' });
    } catch {
      setNotice({ kind: 'warn', text: 'No se ha podido cifrar. Inténtalo de nuevo.' });
    } finally {
      setBusy(false);
    }
  }

  function handleCopy() {
    if (!result) {
      setNotice({ kind: 'warn', text: 'Todavía no hay resultado para copiar.' });
      return;
    }
    const field = resultRef.current;
    if (field) {
      field.focus();
      field.select();
      document.execCommand('copy');
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2000);
  }

  const tabs: { id: Mode; label: string; icon: typeof Type }[] = [
    { id: 'texto', label: 'Texto', icon: Type },
    { id: 'archivo', label: 'Archivo', icon: File },
    { id: 'carpeta', label: 'Carpeta', icon: FolderOpen },
  ];

  const noticeLine = notice && (
    <p
      role="status"
      className={`mt-4 flex items-start gap-2 text-sm leading-relaxed ${
        notice.kind === 'warn' ? 'text-[#e5b95c]' : 'text-zinc-300'
      }`}
    >
      {notice.kind === 'ok' && <Check size={16} className="mt-0.5 shrink-0 text-[var(--accent)]" />}
      <span>{notice.text}</span>
    </p>
  );

  return (
    <div
      data-safe-area-inset-root
      className="dot-bg min-h-screen overflow-x-clip bg-[var(--bg)] text-[var(--text)]"
      style={{ boxSizing: 'border-box', paddingTop: 'var(--safe-area-inset-top)' }}
    >
      <div className="mx-auto w-full max-w-[880px] px-4 pb-8 pt-5 sm:px-6 sm:pt-8">
        <header className="mb-5 flex flex-wrap items-center gap-4">
          <Logo />
          <div className="flex flex-wrap items-center gap-x-3.5 gap-y-2">
            <span className="text-[28px] font-semibold leading-none tracking-tight">Cifrix</span>
            <span className="mono sq-xs border border-[#d9a441]/25 bg-[#d9a441]/10 px-2.5 py-1.5 text-[10px] font-medium leading-none tracking-[0.18em] text-[var(--accent)]">
              SOLO CIFRA
            </span>
          </div>
        </header>

        <main className="panel-in panel-surface sq-lg border border-[var(--border)] bg-[var(--panel)] p-4 sm:p-6">
          {/* Clave */}
          <div
            ref={keyCardRef}
            className={`sq border bg-[var(--card)] p-4 transition-colors duration-300 sm:p-5 ${
              highlightKey ? 'border-[#d9a441]/60' : 'border-[var(--border)]'
            }`}
          >
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <p className="flex items-center gap-2.5 font-medium">
                  <span
                    className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                      publicKey ? 'ready-dot bg-[var(--accent)]' : 'bg-zinc-600'
                    }`}
                  />
                  {publicKey ? 'Clave lista' : 'Sin clave'}
                </p>
                {publicKey && (
                  <p className="mono mt-1.5 pl-5 text-xs text-zinc-400">
                    Huella {publicKey.fingerprint}
                  </p>
                )}
                <p className="mt-1.5 pl-5 text-[13px] leading-snug text-zinc-500">
                  La privada se descarga; la pública queda activa en esta sesión.
                </p>
              </div>
              {publicKey ? (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setConfirmRegenerate(true)}
                  className="sq-sm inline-flex min-h-[46px] w-full items-center justify-center gap-2 border border-[var(--border-strong)] bg-white/[0.03] px-5 font-medium text-zinc-100 hover:border-[#d9a441]/50 hover:bg-white/[0.06] hover:text-white disabled:opacity-50 sm:w-auto"
                >
                  <KeyRound size={17} className="text-[var(--accent)]" />
                  Generar otra clave
                </button>
              ) : (
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleGenerateKey}
                  className="sq-sm inline-flex min-h-[46px] w-full items-center justify-center gap-2 bg-[var(--accent)] px-5 font-semibold text-[var(--accent-ink)] hover:bg-[#e5b95c] disabled:opacity-50 sm:w-auto"
                >
                  <KeyRound size={17} />
                  Generar mi clave privada
                </button>
              )}
            </div>

            {confirmRegenerate && (
              <div className="mode-in sq-sm mt-4 border border-[#d9a441]/30 bg-[#d9a441]/5 p-4">
                <p className="text-sm leading-relaxed text-zinc-200">
                  Lo cifrado con la clave anterior necesitará su clave privada anterior.
                </p>
                <div className="mt-3 flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={handleGenerateKey}
                    className="sq-sm inline-flex min-h-[42px] items-center gap-2 bg-[var(--accent)] px-4 text-sm font-semibold text-[var(--accent-ink)] hover:bg-[#e5b95c]"
                  >
                    <KeyRound size={16} />
                    Generar otra clave
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmRegenerate(false)}
                    className="sq-sm inline-flex min-h-[42px] items-center border border-[var(--border-strong)] bg-white/[0.03] px-4 text-sm font-medium text-zinc-200 hover:bg-white/[0.06] hover:text-white"
                  >
                    Cancelar
                  </button>
                </div>
              </div>
            )}

            {keyNotice && !confirmRegenerate && (
              <p role="status" className="mt-4 flex items-start gap-2 text-sm text-zinc-300">
                <Check size={16} className="mt-0.5 shrink-0 text-[var(--accent)]" />
                <span>{keyNotice}</span>
              </p>
            )}
          </div>

          {/* Modos */}
          <div className="mb-4 mt-6 flex flex-col gap-3.5 md:flex-row md:items-center md:justify-between">
            <h1 className="text-xl font-semibold tracking-tight">{MODE_TITLES[mode]}</h1>
            <div
              role="tablist"
              aria-label="Modo de cifrado"
              className="field-surface sq-sm grid grid-cols-3 gap-1.5 border border-[var(--border)] bg-[var(--field)] p-1.5 md:w-[380px]"
            >
              {tabs.map((tab) => {
                const Icon = tab.icon;
                const active = mode === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => changeMode(tab.id)}
                    className={`sq-xs inline-flex min-h-[42px] items-center justify-center gap-1.5 border px-2 text-[13px] font-medium sm:gap-2 sm:text-sm ${
                      active
                        ? 'border-[var(--border-strong)] bg-[#2b323b] text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.07),0_4px_14px_rgba(0,0,0,0.35)]'
                        : 'border-transparent text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-100'
                    }`}
                  >
                    <Icon size={16} className={active ? 'text-[var(--accent)]' : ''} />
                    {tab.label}
                  </button>
                );
              })}
            </div>
          </div>

          {mode === 'texto' && (
            <div key="texto" className="mode-in">
              <label
                htmlFor="cifrix-original"
                className="mb-2 block text-xs font-medium uppercase tracking-[0.14em] text-zinc-400"
              >
                Original
              </label>
              <textarea
                id="cifrix-original"
                value={original}
                onChange={(event) => setOriginal(event.target.value)}
                placeholder="Escribe o pega el texto…"
                className="field-surface sq min-h-[104px] w-full resize-y border border-[var(--border)] bg-[var(--field)] p-4 text-[15px] leading-relaxed text-zinc-100 placeholder:text-zinc-600 focus:border-[#d9a441]/50"
              />
              <button
                type="button"
                disabled={busy}
                onClick={handleEncryptText}
                className="sq-sm mt-3.5 inline-flex min-h-[50px] w-full items-center justify-center gap-2 bg-[var(--accent)] px-8 text-[15px] font-semibold text-[var(--accent-ink)] shadow-[0_8px_24px_rgba(217,164,65,0.18)] hover:bg-[#e5b95c] disabled:opacity-60"
              >
                {busy ? <Loader2 size={17} className="animate-spin" /> : <Lock size={17} />}
                {busy ? 'Cifrando…' : 'Cifrar'}
              </button>

              <label
                htmlFor="cifrix-resultado"
                className="mb-2 mt-6 block text-xs font-medium uppercase tracking-[0.14em] text-zinc-400"
              >
                Resultado
              </label>
              <div className="relative">
                <textarea
                  id="cifrix-resultado"
                  ref={resultRef}
                  value={result}
                  readOnly
                  placeholder="El resultado aparecerá aquí."
                  className="mono field-surface sq min-h-[116px] w-full resize-y border border-[var(--border)] bg-[var(--field)] p-4 pr-28 text-xs leading-relaxed text-zinc-300 placeholder:text-zinc-600 focus:border-[#d9a441]/50"
                />
                <button
                  type="button"
                  onClick={handleCopy}
                  className="sq-xs absolute right-3 top-3 inline-flex min-h-[36px] items-center gap-1.5 border border-[var(--border-strong)] bg-[#232930] px-3 text-[13px] font-medium text-zinc-200 shadow-[0_4px_14px_rgba(0,0,0,0.35)] hover:border-[#d9a441]/50 hover:bg-[#29313a] hover:text-white"
                >
                  {copied ? (
                    <Check size={15} className="text-[var(--accent)]" />
                  ) : (
                    <Copy size={15} />
                  )}
                  {copied ? 'Copiado' : 'Copiar'}
                </button>
              </div>
              {noticeLine}
            </div>
          )}

          {mode === 'archivo' && (
            <div key="archivo" className="mode-in">
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                aria-label="Seleccionar archivo"
                onChange={(event) => {
                  const file = event.target.files?.[0] ?? null;
                  if (file) {
                    setSelectedFile(file);
                    setNotice(null);
                  }
                  event.target.value = '';
                }}
              />
              {selectedFile ? (
                <div className="sq flex items-center gap-3.5 border border-[var(--border)] bg-[var(--card)] p-4 sm:p-5">
                  <span className="sq-sm flex h-11 w-11 shrink-0 items-center justify-center border border-[#d9a441]/30 bg-[#d9a441]/[0.07] text-[var(--accent)]">
                    <File size={20} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="font-medium leading-snug [overflow-wrap:anywhere]">
                      {selectedFile.name}
                    </p>
                    <p className="mono mt-1 text-xs text-zinc-500">{formatSize(selectedFile.size)}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="sq-xs shrink-0 px-2 py-2 text-sm font-medium text-[var(--accent)] hover:text-[#e5b95c]"
                  >
                    Cambiar
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="field-surface sq flex w-full flex-col items-center gap-3 border border-dashed border-[var(--border-strong)] bg-[var(--field)] px-4 py-8 hover:border-[#d9a441]/50 hover:bg-[#12161b]"
                >
                  <span className="sq-sm flex h-12 w-12 items-center justify-center border border-[#d9a441]/30 bg-[#d9a441]/[0.07] text-[var(--accent)]">
                    <FileUp size={22} />
                  </span>
                  <span className="font-medium">Seleccionar archivo</span>
                  <span className="mono text-xs text-zinc-500">Se descargará como .cifrix</span>
                </button>
              )}
              <button
                type="button"
                disabled={busy}
                onClick={handleEncryptFile}
                className="sq-sm mt-3.5 inline-flex min-h-[50px] w-full items-center justify-center gap-2 bg-[var(--accent)] px-8 text-[15px] font-semibold text-[var(--accent-ink)] shadow-[0_8px_24px_rgba(217,164,65,0.18)] hover:bg-[#e5b95c] disabled:opacity-60"
              >
                {busy ? <Loader2 size={17} className="animate-spin" /> : <Lock size={17} />}
                {busy ? `Cifrando… ${progress}%` : 'Cifrar y descargar'}
              </button>
              {noticeLine}
            </div>
          )}

          {mode === 'carpeta' && (
            <div key="carpeta" className="mode-in">
              <input
                ref={folderInputRef}
                type="file"
                multiple
                className="hidden"
                aria-label="Seleccionar carpeta"
                onChange={(event) => {
                  const files = Array.from(event.target.files ?? []);
                  if (files.length > 0) {
                    const firstPath = files[0].webkitRelativePath || '';
                    const name = firstPath.split('/')[0] || 'carpeta';
                    setFolder({
                      name,
                      files,
                      total: files.reduce((sum, file) => sum + file.size, 0),
                    });
                    setNotice(null);
                  }
                  event.target.value = '';
                }}
              />
              {folder ? (
                <div className="sq flex items-center gap-3.5 border border-[var(--border)] bg-[var(--card)] p-4 sm:p-5">
                  <span className="sq-sm flex h-11 w-11 shrink-0 items-center justify-center border border-[#d9a441]/30 bg-[#d9a441]/[0.07] text-[var(--accent)]">
                    <FolderOpen size={20} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="font-medium leading-snug [overflow-wrap:anywhere]">{folder.name}</p>
                    <p className="mono mt-1 text-xs text-zinc-500">
                      {folder.files.length}{' '}
                      {folder.files.length === 1 ? 'archivo' : 'archivos'} · {formatSize(folder.total)}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => folderInputRef.current?.click()}
                    className="sq-xs shrink-0 px-2 py-2 text-sm font-medium text-[var(--accent)] hover:text-[#e5b95c]"
                  >
                    Cambiar
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => folderInputRef.current?.click()}
                  className="field-surface sq flex w-full flex-col items-center gap-3 border border-dashed border-[var(--border-strong)] bg-[var(--field)] px-4 py-8 hover:border-[#d9a441]/50 hover:bg-[#12161b]"
                >
                  <span className="sq-sm flex h-12 w-12 items-center justify-center border border-[#d9a441]/30 bg-[#d9a441]/[0.07] text-[var(--accent)]">
                    <FolderUp size={22} />
                  </span>
                  <span className="font-medium">Seleccionar carpeta</span>
                  <span className="mono text-xs text-zinc-500">
                    Un único paquete .cifrix con sus rutas
                  </span>
                </button>
              )}
              <button
                type="button"
                disabled={busy}
                onClick={handleEncryptFolder}
                className="sq-sm mt-3.5 inline-flex min-h-[50px] w-full items-center justify-center gap-2 bg-[var(--accent)] px-8 text-[15px] font-semibold text-[var(--accent-ink)] shadow-[0_8px_24px_rgba(217,164,65,0.18)] hover:bg-[#e5b95c] disabled:opacity-60"
              >
                {busy ? <Loader2 size={17} className="animate-spin" /> : <Lock size={17} />}
                {busy ? `Cifrando… ${progress}%` : 'Cifrar y descargar'}
              </button>
              {noticeLine}
            </div>
          )}
        </main>

        <footer className="mono mt-5 text-center text-[11px] tracking-[0.08em] text-zinc-600">
          Cifrix Core · solo cifra
        </footer>
      </div>
    </div>
  );
}
