import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  File,
  FileText,
  Folder,
  Lock,
  X,
} from 'lucide-react';

/* ------------------------------------------------------------------ */
/*  Cifrix. Transformación propia e IRREVERSIBLE, sin contraseña.      */
/*  No hay vuelta atrás: ni Cifrix ni nadie puede recuperar el         */
/*  original desde el resultado.                                       */
/*                                                                     */
/*  Cómo se consigue: todo lo que entra (texto, archivo o carpeta)     */
/*  se absorbe en un estado interno de solo ocho palabras (256 bits),  */
/*  mezclado con azar que se genera en el momento y se descarta: no    */
/*  se guarda en la salida. El resultado se exprime de ese estado,     */
/*  así que no contiene el original ni forma de reconstruirlo, ni      */
/*  siquiera de comprobar si un texto concreto era el de partida.      */
/*  Cifrar dos veces lo mismo nunca da el mismo resultado ni el       */
/*  mismo tamaño: antes de transformar se añade un relleno de         */
/*  longitud y contenido aleatorios, y la salida crece con él, así    */
/*  que su tamaño no delata el tamaño exacto del original.            */
/*                                                                     */
/*  Sin cabecera ni prefijo: la salida empieza directamente por la     */
/*  transformación. El texto se escribe con sílabas propias de         */
/*  Cifrix, como «bakolime narisito», que no se parecen a ningún       */
/*  formato conocido. Todo ocurre en este navegador; nada se envía     */
/*  a ningún servidor.                                                 */
/* ------------------------------------------------------------------ */

/* Semilla interna de Cifrix, repartida en ocho palabras. */
const SECRET_WORDS = new Uint32Array([
  0x3f7a91c4, 0xb528d60e, 0x91e4a37b, 0x47c2f805,
  0xd9036b1a, 0x28f4c697, 0xa61d53e9, 0x705b8f24,
]);

/* Giros de cada vuelta de la mezcla. */
const ROTATIONS = [7, 12, 17, 22, 5, 11, 19, 27, 9, 14, 21, 26];

function rotl32(x: number, r: number): number {
  return ((x << r) | (x >>> (32 - r))) >>> 0;
}

/* Mezcla final de una palabra: avalancha de bits propia de Cifrix. */
function mix32(x: number): number {
  x >>>= 0;
  x ^= x >>> 15;
  x = Math.imul(x, 0x2c1b3c6d);
  x ^= x >>> 12;
  x = Math.imul(x, 0x297a2d39);
  x ^= x >>> 15;
  return x >>> 0;
}

function randomBytes(length: number): Uint8Array {
  if (!globalThis.crypto?.getRandomValues) {
    throw new Error('Este navegador no permite cifrar aquí.');
  }
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

/* Entero aleatorio entre 0 y limit - 1, sin sesgo: se descartan los
   valores que caerían en el resto incompleto. Se usan 53 bits para
   que el límite pueda pasar de 2^32 con archivos muy grandes. */
function randomIntBelow(limit: number): number {
  if (!globalThis.crypto?.getRandomValues) {
    throw new Error('Este navegador no permite cifrar aquí.');
  }
  if (limit <= 1) return 0;
  const range = 2 ** 53;
  const max = Math.floor(range / limit) * limit;
  const buf = new Uint32Array(2);
  let value = 0;
  do {
    crypto.getRandomValues(buf);
    value = (buf[0] >>> 5) * 67108864 + (buf[1] >>> 6);
  } while (value >= max);
  return value % limit;
}

/* Relleno aleatorio para dar menos pistas con el tamaño. La cantidad
   se sortea en cada cifrado: una parte fija de entre 16 y 128 bytes,
   que manda en lo pequeño, más entre el 8 % y el 38 % del tamaño, que
   manda en lo grande. La salida crece con el relleno, así que de su
   tamaño solo se puede acotar el original dentro de un margen ancho,
   nunca saberlo exacto. Por debajo del mínimo todos los originales
   parten de la misma base, para que tampoco se distingan entre sí.
   Si el total coincidiera con el del cifrado anterior en esta sesión,
   se vuelve a sortear: dos veces seguidas nunca dan el mismo tamaño. */
function randomPadding(
  original: number,
  minimum: number,
  avoidTotal: number | null,
): { padding: number; total: number } {
  const base = Math.max(original, minimum);
  const min = 16 + Math.ceil(base * 0.08);
  const max = 128 + Math.ceil(base * 0.38);
  let padding = min + randomIntBelow(max - min + 1);
  if (base + padding === avoidTotal) {
    padding = min + randomIntBelow(max - min + 1);
    if (base + padding === avoidTotal) {
      padding += padding < max ? 1 : -1;
    }
  }
  return { padding, total: base + padding };
}

/* Doce vueltas de suma, giro y multiplicación entre las ocho
   palabras del estado. La mezcla no tiene inversa práctica y el
   estado avanza sin vuelta atrás. */
function permute(state: Uint32Array): void {
  for (let round = 0; round < 12; round++) {
    for (let i = 0; i < 8; i++) {
      const j = (i + 1) & 7;
      const k = (i + 3) & 7;
      let v = (state[i] + state[j]) >>> 0;
      v = rotl32(v ^ state[k], ROTATIONS[(round + i) % ROTATIONS.length]);
      v = Math.imul(v ^ (v >>> 13), round % 2 ? 0x85ebca6b : 0xc2b2ae35);
      state[i] = (v ^ (v >>> 16)) >>> 0;
    }
  }
}

/* Transformación de un solo sentido. Absorbe la entrada palabra a
   palabra en el estado de 256 bits; ese cuello de botella es lo que
   la hace irreversible: por grande que sea la entrada, de ella solo
   queda el estado, y encima mezclado con azar descartado. */
class Irreversible {
  private state = new Uint32Array(8);
  private lane = 0;
  private words = 0;
  private absorbed = 0;
  private pending: number[] = [];
  private squeezeCounter = 0;

  constructor(domain: string) {
    for (let i = 0; i < 8; i++) {
      this.state[i] = mix32(SECRET_WORDS[i] ^ Math.imul(i + 1, 0x9e3779b1));
    }
    this.absorbString(domain);
    /* Azar interno que no se guarda en ninguna parte: sin él, ni
       probando candidatos se puede saber qué se cifró. */
    this.absorb(randomBytes(32));
  }

  private absorbWord(word: number): void {
    const i = this.lane;
    this.state[i] = mix32(
      this.state[i] ^ word ^ Math.imul(this.words + 1, 0x9e3779b1),
    );
    this.words += 1;
    this.lane = (this.lane + 1) & 7;
    if (this.lane === 0) permute(this.state);
  }

  absorb(bytes: Uint8Array): void {
    this.absorbed += bytes.length;
    let offset = 0;
    if (this.pending.length > 0) {
      while (this.pending.length < 4 && offset < bytes.length) {
        this.pending.push(bytes[offset++]);
      }
      if (this.pending.length === 4) {
        const [a, b, c, d] = this.pending;
        this.pending = [];
        this.absorbWord((a | (b << 8) | (c << 16) | (d << 24)) >>> 0);
      }
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    while (offset + 4 <= bytes.length) {
      this.absorbWord(view.getUint32(offset, true));
      offset += 4;
    }
    while (offset < bytes.length) {
      this.pending.push(bytes[offset++]);
    }
  }

  /* Longitud con prefijo, para que las fronteras entre piezas
     (nombre, ruta, contenido) no se puedan confundir. */
  absorbLength(length: number): void {
    const bytes = new Uint8Array(8);
    const view = new DataView(bytes.buffer);
    view.setUint32(0, length >>> 0, true);
    view.setUint32(4, Math.floor(length / 0x100000000), true);
    this.absorb(bytes);
  }

  absorbString(text: string): void {
    const bytes = new TextEncoder().encode(text);
    this.absorbLength(bytes.length);
    this.absorb(bytes);
  }

  /* El relleno: bytes aleatorios absorbidos como una pieza más, con
     su longitud delante, antes de cerrar la transformación. Su
     contenido no se guarda en ninguna parte; solo hace crecer la
     salida en esa misma cantidad. Va por trozos para no pedir de
     golpe un bloque enorme cuando el original es grande. */
  absorbPadding(length: number): void {
    this.absorbLength(length);
    let remaining = length;
    while (remaining > 0) {
      const chunk = randomBytes(Math.min(32768, remaining));
      this.absorb(chunk);
      remaining -= chunk.length;
    }
  }

  async absorbFile(
    file: File,
    onProgress?: (loaded: number) => void,
  ): Promise<void> {
    this.absorbLength(file.size);
    if (typeof file.stream === 'function') {
      const reader = file.stream().getReader();
      let loaded = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          this.absorb(value);
          loaded += value.length;
          onProgress?.(loaded);
        }
      }
    } else {
      this.absorb(new Uint8Array(await file.arrayBuffer()));
      onProgress?.(file.size);
    }
  }

  /* Cierra la absorción con el resto pendiente y el total, y deja
     el estado listo para exprimir la salida. */
  private seal(): void {
    const total = this.absorbed;
    const tail = [0, 0, 0, 0];
    this.pending.forEach((byte, i) => {
      tail[i] = byte;
    });
    tail[this.pending.length] = 0x80;
    this.pending = [];
    this.absorbWord((tail[0] | (tail[1] << 8) | (tail[2] << 16) | (tail[3] << 24)) >>> 0);
    this.absorbLength(total);
    permute(this.state);
    permute(this.state);
  }

  private squeezeInto(out: Uint8Array): void {
    let offset = 0;
    while (offset < out.length) {
      permute(this.state);
      const view = new DataView(out.buffer, out.byteOffset + offset);
      const block = Math.min(32, out.length - offset);
      for (let i = 0; i * 4 < block; i++) {
        const word = mix32(
          this.state[i] ^ Math.imul(this.squeezeCounter + 1, 0x27d4eb2f),
        );
        if (offset + i * 4 + 4 <= out.length) {
          view.setUint32(i * 4, word, true);
        } else {
          for (let b = 0; offset + i * 4 + b < out.length; b++) {
            out[offset + i * 4 + b] = (word >>> (b * 8)) & 0xff;
          }
        }
      }
      this.squeezeCounter += 1;
      offset += block;
    }
  }

  finishBytes(length: number): Uint8Array {
    this.seal();
    const out = new Uint8Array(length);
    this.squeezeInto(out);
    return out;
  }

  finishBlob(length: number): Blob {
    this.seal();
    const parts: Uint8Array[] = [];
    let remaining = length;
    while (remaining > 0) {
      const chunk = new Uint8Array(Math.min(262144, remaining));
      this.squeezeInto(chunk);
      parts.push(chunk);
      remaining -= chunk.length;
    }
    return new Blob(parts as BlobPart[], { type: 'application/octet-stream' });
  }
}

/* Escritura propia del texto cifrado: 64 sílabas de Cifrix
   (16 consonantes × 4 vocales), seis bits por sílaba, agrupadas
   en palabras de cuatro sílabas. Nada que se parezca a un
   formato conocido ni que se pueda pegar en otra web. */
const SYLLABLE_CONSONANTS = 'bcdfgjklmnpqrstv';
const SYLLABLE_VOWELS = 'aeio';

function encodeSyllables(bytes: Uint8Array): string {
  const syllables: string[] = [];
  let acc = 0;
  let bits = 0;
  for (const byte of bytes) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      const index = (acc >>> bits) & 63;
      syllables.push(SYLLABLE_CONSONANTS[index >> 2] + SYLLABLE_VOWELS[index & 3]);
      acc &= bits === 0 ? 0 : (1 << bits) - 1;
    }
  }
  if (bits > 0) {
    const index = (acc << (6 - bits)) & 63;
    syllables.push(SYLLABLE_CONSONANTS[index >> 2] + SYLLABLE_VOWELS[index & 3]);
  }
  const words: string[] = [];
  for (let i = 0; i < syllables.length; i += 4) {
    words.push(syllables.slice(i, i + 4).join(''));
  }
  const lines: string[] = [];
  for (let i = 0; i < words.length; i += 8) {
    lines.push(words.slice(i, i + 8).join(' '));
  }
  return lines.join('\n');
}

/* ------------------------------------------------------------------ */
/*  Logo de Cifrix: una C abierta cuyos extremos se desintegran en     */
/*  bloques cada vez menores hacia la derecha, como algo que se cifra  */
/*  y ya no vuelve. Va centrada, con aire alrededor y sin tocarlo,     */
/*  dentro de un MARCO squircle: superelipse de verdad (lados rectos   */
/*  y esquinas continuas, tipo iOS/macOS), con el borde grueso y en    */
/*  dorado para que el marco se vea claramente contra el fondo         */
/*  oscuro, como marco de icono de app. Plano, sin texto: se entiende  */
/*  en pequeño. El mismo dibujo sirve de logo y de favicon.            */
/* ------------------------------------------------------------------ */

/* Superelipse |x|^n + |y|^n = 1 muestreada punto a punto: eso es un
   squircle de verdad, no un rectángulo con border-radius. Con n = 4,5
   los lados quedan rectos y las esquinas son una curva continua y
   uniforme. El trazo va centrado sobre este camino. */
function squirclePath(center: number, radius: number, exponent = 4.5): string {
  const steps = 96;
  const points: string[] = [];
  for (let i = 0; i < steps; i++) {
    const angle = (i / steps) * Math.PI * 2;
    const cos = Math.cos(angle);
    const sin = Math.sin(angle);
    const x =
      center + radius * Math.sign(cos) * Math.pow(Math.abs(cos), 2 / exponent);
    const y =
      center + radius * Math.sign(sin) * Math.pow(Math.abs(sin), 2 / exponent);
    points.push(`${i === 0 ? 'M' : 'L'}${x.toFixed(2)} ${y.toFixed(2)}`);
  }
  return `${points.join('')}Z`;
}

/* El marco: radio 28,5 con trazo de 5 de grosor, así que el borde
   exterior llega a 1 y 63 del lienzo de 64 y el interior deja sitio
   de sobra a la C. */
const SQUIRCLE_FRAME_PATH = squirclePath(32, 28.5);
const SQUIRCLE_FRAME_WIDTH = 5;

/* La C: arco grueso abierto a la derecha, desplazado a la izquierda
   para dejar sitio a los bloques que se desprenden de sus extremos. */
const C_PATH = 'M34.6 22.3A12 12 0 1 0 34.6 41.7';

/* Bloques desprendidos: uno mayor junto a cada extremo de la C y
   otro menor alejándose y separándose, hasta desaparecer. */
const C_FRAGMENTS = [
  { x: 39.5, y: 18.8, size: 5.6, r: 1.4 },
  { x: 47.8, y: 17.2, size: 3.4, r: 0.9 },
  { x: 39.5, y: 39.6, size: 5.6, r: 1.4 },
  { x: 47.8, y: 43.4, size: 3.4, r: 0.9 },
];

/* Colores del logo, en un solo sitio: los usan tal cual el logo de la
   cabecera y el favicon, así que son idénticos por construcción.
   LOGO_BG es el fondo de la página (--bg), LOGO_FILL el interior del
   marco (--surface-2) y LOGO_ACCENT el dorado (--accent). El fondo va
   pintado dentro del propio dibujo, no transparente: en la cabecera se
   funde con la página y en la pestaña del navegador se ve igual, sin
   depender del color de la barra del navegador. */
const LOGO_BG = '#0f1113';
const LOGO_FILL = '#1e2226';
const LOGO_ACCENT = '#d9a441';

function Logo({ size = 48 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      role="img"
      aria-label="Cifrix"
      className="shrink-0"
    >
      {/* Fondo del logo, el mismo que lleva el favicon. */}
      <rect x="0" y="0" width="64" height="64" fill={LOGO_BG} />
      {/* Marco squircle: interior oscuro algo más claro que el fondo de
          la página y borde dorado grueso, bien marcado contra el fondo. */}
      <path
        d={SQUIRCLE_FRAME_PATH}
        fill={LOGO_FILL}
        stroke={LOGO_ACCENT}
        strokeWidth={SQUIRCLE_FRAME_WIDTH}
      />
      {/* La C y sus bloques, reducidos un poco para que queden centrados
          dentro del marco, con aire por todos lados y sin tocarlo. */}
      <g transform="translate(32 32) scale(0.92) translate(-32 -32)">
        <path
          d={C_PATH}
          fill="none"
          stroke={LOGO_ACCENT}
          strokeWidth="7"
        />
        {C_FRAGMENTS.map((fragment) => (
          <rect
            key={`${fragment.x}-${fragment.y}`}
            x={fragment.x}
            y={fragment.y}
            width={fragment.size}
            height={fragment.size}
            rx={fragment.r}
            fill={LOGO_ACCENT}
          />
        ))}
      </g>
    </svg>
  );
}

/* El favicon es exactamente el logo de la cabecera, sin versión
   simplificada: se construye con el mismo camino del marco, la misma C,
   los mismos bloques, los mismos colores y el mismo fondo, en el mismo
   lienzo de 64×64. El marco queda entero dentro, con su margen de 1,
   sin que se corte nada. */
const FAVICON_SVG =
  `<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">` +
  `<rect x="0" y="0" width="64" height="64" fill="${LOGO_BG}"/>` +
  `<path d="${SQUIRCLE_FRAME_PATH}" fill="${LOGO_FILL}" stroke="${LOGO_ACCENT}" stroke-width="${SQUIRCLE_FRAME_WIDTH}"/>` +
  `<g transform="translate(32 32) scale(0.92) translate(-32 -32)">` +
  `<path d="${C_PATH}" fill="none" stroke="${LOGO_ACCENT}" stroke-width="7"/>` +
  C_FRAGMENTS.map(
    (fragment) =>
      `<rect x="${fragment.x}" y="${fragment.y}" width="${fragment.size}" height="${fragment.size}" rx="${fragment.r}" fill="${LOGO_ACCENT}"/>`,
  ).join('') +
  `</g></svg>`;

/* ------------------------------------------------------------------ */

type Mode = 'texto' | 'archivo' | 'carpeta';

type PickedFile = { file: File; path: string };

type Result = { name: string; blob: Blob; note: string };

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let value = bytes / 1024;
  let unit = units[0];
  for (let i = 1; i < units.length && value >= 1024; i++) {
    value /= 1024;
    unit = units[i];
  }
  return `${value.toLocaleString('es-ES', { maximumFractionDigits: value < 10 ? 1 : 0 })} ${unit}`;
}

function download(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 4000);
}

async function collectDroppedFolder(items: DataTransferItemList): Promise<PickedFile[]> {
  const picked: PickedFile[] = [];

  async function walk(entry: any, prefix: string): Promise<void> {
    if (!entry) return;
    if (entry.isFile) {
      const file = await new Promise<File>((resolve, reject) => entry.file(resolve, reject));
      picked.push({ file, path: prefix ? `${prefix}/${file.name}` : file.name });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      const dirPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      for (;;) {
        const batch: any[] = await new Promise((resolve, reject) =>
          reader.readEntries(resolve, reject),
        );
        if (batch.length === 0) break;
        for (const child of batch) await walk(child, dirPrefix);
      }
    }
  }

  const entries = Array.from(items)
    .map((item) => (item as any).webkitGetAsEntry?.())
    .filter(Boolean);
  for (const entry of entries) await walk(entry, '');
  return picked;
}

const MODES: { id: Mode; label: string; detail: string; icon: typeof FileText }[] = [
  { id: 'texto', label: 'Texto', detail: 'Un mensaje o una nota', icon: FileText },
  { id: 'archivo', label: 'Archivo', detail: 'Un solo archivo', icon: File },
  { id: 'carpeta', label: 'Carpeta', detail: 'Todo su contenido junto', icon: Folder },
];

export default function App() {
  const [mode, setMode] = useState<Mode>('texto');

  const [textInput, setTextInput] = useState('');
  const [textOutput, setTextOutput] = useState('');
  const [copied, setCopied] = useState(false);

  const [singleFile, setSingleFile] = useState<File | null>(null);
  const [folderFiles, setFolderFiles] = useState<PickedFile[]>([]);

  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  /* Tamaño de la última salida de cada modo, para que el relleno no
     repita el mismo total dos veces seguidas en esta sesión. */
  const lastOutputSizeRef = useRef<Record<Mode, number | null>>({
    texto: null,
    archivo: null,
    carpeta: null,
  });

  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);
  const outputRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    document.title = 'Cifrix';
    /* Fuera cualquier favicon anterior que traiga la página: si quedara
       otro enlace de icono, el navegador podría seguir enseñando ese en
       vez del logo. Queda un único enlace, con el logo tal cual. */
    document
      .querySelectorAll('link[rel~="icon"], link[rel="apple-touch-icon"]')
      .forEach((old) => old.remove());
    const link = document.createElement('link');
    link.rel = 'icon';
    link.type = 'image/svg+xml';
    link.setAttribute('sizes', 'any');
    link.href = `data:image/svg+xml,${encodeURIComponent(FAVICON_SVG)}`;
    document.head.appendChild(link);
  }, []);

  const folderName = folderFiles[0]?.path.split('/')[0] ?? 'carpeta';
  const folderTotal = folderFiles.reduce((n, f) => n + f.file.size, 0);

  function resetFeedback() {
    setError(null);
    setResult(null);
    setCopied(false);
  }

  function changeMode(next: Mode) {
    setMode(next);
    resetFeedback();
  }

  async function runText() {
    if (!textInput.trim()) {
      setError('Escribe o pega el texto que quieres cifrar.');
      return;
    }
    setBusy(true);
    setError(null);
    setCopied(false);
    try {
      await new Promise((resolve) => window.setTimeout(resolve, 10));
      const inputBytes = new TextEncoder().encode(textInput);
      const transform = new Irreversible('texto');
      transform.absorbLength(inputBytes.length);
      transform.absorb(inputBytes);
      const padded = randomPadding(inputBytes.length, 36, lastOutputSizeRef.current.texto);
      transform.absorbPadding(padded.padding);
      const out = transform.finishBytes(padded.total);
      lastOutputSizeRef.current.texto = padded.total;
      setTextOutput(encodeSyllables(out));
    } catch (e) {
      setTextOutput('');
      setError(e instanceof Error ? e.message : 'Algo ha fallado. Inténtalo de nuevo.');
    } finally {
      setBusy(false);
    }
  }

  async function runFile() {
    if (!singleFile) {
      setError('Elige el archivo que quieres cifrar.');
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setProgress(`Leyendo ${singleFile.name}…`);
      await new Promise((resolve) => window.setTimeout(resolve, 10));
      const transform = new Irreversible('archivo');
      transform.absorbString(singleFile.name);
      let lastPercent = -1;
      await transform.absorbFile(singleFile, (loaded) => {
        if (singleFile.size > 0) {
          const percent = Math.floor((loaded / singleFile.size) * 100);
          if (percent !== lastPercent) {
            lastPercent = percent;
            setProgress(`Cifrando… ${percent} %`);
          }
        }
      });
      setProgress('Cifrando…');
      await new Promise((resolve) => window.setTimeout(resolve, 10));
      const padded = randomPadding(singleFile.size, 48, lastOutputSizeRef.current.archivo);
      transform.absorbPadding(padded.padding);
      const blob = transform.finishBlob(padded.total);
      lastOutputSizeRef.current.archivo = padded.total;
      setResult({
        name: `${singleFile.name}.cifrix`,
        blob,
        note: 'Hecho. El original no se puede recuperar de este archivo, ni con Cifrix.',
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Algo ha fallado. Inténtalo de nuevo.');
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  async function runFolder() {
    if (folderFiles.length === 0) {
      setError('Elige la carpeta que quieres cifrar.');
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      await new Promise((resolve) => window.setTimeout(resolve, 10));
      const transform = new Irreversible('carpeta');
      transform.absorbString(folderName);
      transform.absorbLength(folderFiles.length);
      for (let i = 0; i < folderFiles.length; i++) {
        setProgress(`Cifrando archivo ${i + 1} de ${folderFiles.length}…`);
        transform.absorbString(folderFiles[i].path);
        await transform.absorbFile(folderFiles[i].file);
      }
      setProgress('Cifrando la carpeta entera…');
      await new Promise((resolve) => window.setTimeout(resolve, 10));
      const padded = randomPadding(folderTotal, 48, lastOutputSizeRef.current.carpeta);
      transform.absorbPadding(padded.padding);
      const blob = transform.finishBlob(padded.total);
      lastOutputSizeRef.current.carpeta = padded.total;
      setResult({
        name: `${folderName}.cifrix`,
        blob,
        note: `${folderFiles.length} ${folderFiles.length === 1 ? 'archivo cifrado' : 'archivos cifrados'} en un solo archivo. El original no se puede recuperar de él, ni con Cifrix.`,
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Algo ha fallado. Inténtalo de nuevo.');
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  function run() {
    if (mode === 'texto') void runText();
    else if (mode === 'archivo') void runFile();
    else void runFolder();
  }

  function copyOutput() {
    const area = outputRef.current;
    if (!area || !textOutput) return;
    area.focus();
    area.select();
    const ok = document.execCommand('copy');
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } else {
      setError('No se ha podido copiar automáticamente; el texto está seleccionado, cópialo con Ctrl+C.');
    }
  }

  async function onDrop(event: React.DragEvent) {
    event.preventDefault();
    setDragging(false);
    resetFeedback();
    if (mode === 'carpeta') {
      const picked = await collectDroppedFolder(event.dataTransfer.items);
      if (picked.length > 0) {
        setFolderFiles(picked);
        return;
      }
    }
    const file = event.dataTransfer.files?.[0];
    if (!file) return;
    if (mode === 'archivo') setSingleFile(file);
  }

  const actionLabel =
    mode === 'texto' ? 'Cifrar texto' : mode === 'archivo' ? 'Cifrar archivo' : 'Cifrar carpeta';

  const dropzoneClass = `sq-xl flex min-h-[190px] cursor-pointer flex-col items-center justify-center gap-2 border border-dashed px-5 py-8 text-center transition-colors duration-200 ${
    dragging
      ? 'border-[var(--accent)] bg-[rgba(217,164,65,0.07)]'
      : 'border-[var(--line)] bg-[var(--surface-2)] hover:border-[var(--faint)]'
  }`;

  return (
    <div
      data-safe-area-inset-root="true"
      className="min-h-[100dvh] overflow-x-clip bg-[var(--bg)] text-[var(--text)]"
      style={{ boxSizing: 'border-box', paddingTop: 'var(--safe-area-inset-top)' }}
    >
      <div className="mx-auto w-full max-w-6xl px-4 pb-10 pt-5 sm:px-6 sm:pt-8">
        <header className="rise flex flex-wrap items-center gap-x-3 gap-y-2">
          <Logo size={48} />
          <h1 className="text-[clamp(1.35rem,4vw,1.7rem)] font-semibold leading-none tracking-tight">
            Cifrix
          </h1>
          <span className="mono sq-sm border border-[var(--accent)] px-2.5 py-1 text-[11px] font-medium tracking-[0.18em] text-[var(--accent)]">
            IRREVERSIBLE
          </span>
        </header>

        <main className="mt-5 grid items-start gap-5 lg:grid-cols-[280px_minmax(0,1fr)]">
          {/* Panel de control */}
          <section className="sq-panel rise border border-[var(--line-soft)] bg-[var(--surface)] p-4 sm:p-5">
            <div
              className="grid grid-cols-3 gap-1.5 lg:grid-cols-1"
              role="tablist"
              aria-label="Qué quieres cifrar"
            >
              {MODES.map(({ id, label, detail, icon: Icon }) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={mode === id}
                  onClick={() => changeMode(id)}
                  className={`sq-lg flex flex-col items-center gap-1.5 px-3 py-3 text-center transition-colors duration-200 lg:flex-row lg:gap-3 lg:px-4 lg:text-left ${
                    mode === id
                      ? 'bg-[var(--surface-2)] shadow-[inset_0_0_0_1px_var(--line)]'
                      : 'hover:bg-[var(--surface-2)]'
                  }`}
                >
                  <Icon
                    size={19}
                    className={mode === id ? 'shrink-0 text-[var(--accent)]' : 'shrink-0 text-[var(--faint)]'}
                  />
                  <span className="min-w-0">
                    <span className="block text-[15px] font-medium leading-tight">{label}</span>
                    <span className="mt-0.5 hidden truncate text-[13px] text-[var(--muted)] lg:block">
                      {detail}
                    </span>
                  </span>
                </button>
              ))}
            </div>

            <p className="sq-lg mt-4 flex items-start gap-2.5 bg-[rgba(217,164,65,0.08)] px-4 py-3.5 text-[13px] leading-relaxed text-[var(--muted)]">
              <AlertTriangle size={15} className="mt-0.5 shrink-0 text-[var(--accent)]" />
              <span>
                <strong className="font-semibold text-[var(--text)]">Sin vuelta atrás.</strong>{' '}
                Ni Cifrix ni nadie puede recuperar el original desde el resultado. Guarda una
                copia si lo necesitas. Todo se procesa en tu equipo, nada se envía a ningún
                servidor.
              </span>
            </p>
          </section>

          {/* Panel de trabajo */}
          <section
            key={mode}
            className="sq-panel rise-late min-w-0 border border-[var(--line-soft)] bg-[var(--surface)] p-5 sm:p-6"
          >
            {mode === 'texto' && (
              <div>
                <div className="flex items-baseline justify-between gap-3">
                  <label htmlFor="text-input" className="text-sm font-medium">
                    Texto original
                  </label>
                  <span className="mono text-xs text-[var(--faint)]">
                    {textInput.length.toLocaleString('es-ES')} caracteres
                  </span>
                </div>
                <textarea
                  id="text-input"
                  value={textInput}
                  onChange={(e) => setTextInput(e.target.value)}
                  onKeyDown={(e) => {
                    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') run();
                  }}
                  rows={7}
                  placeholder="Escribe o pega aquí el texto…"
                  className="sq-xl mt-2.5 w-full resize-y border border-[var(--line)] bg-[var(--surface-2)] px-4 py-3.5 text-[15px] leading-relaxed placeholder:text-[var(--faint)] transition-colors focus:border-[var(--accent)] [overflow-wrap:anywhere]"
                />
                {textInput && (
                  <button
                    type="button"
                    onClick={() => {
                      setTextInput('');
                      setTextOutput('');
                      setError(null);
                    }}
                    className="sq-sm mt-1 px-2 py-1 text-[13px] text-[var(--muted)] transition-colors hover:bg-[var(--surface-2)] hover:text-[var(--text)]"
                  >
                    Borrar el texto
                  </button>
                )}

                <div className="mt-5 flex items-baseline justify-between gap-3">
                  <label htmlFor="text-output" className="text-sm font-medium">
                    Resultado
                  </label>
                  {textOutput && (
                    <button
                      type="button"
                      onClick={copyOutput}
                      className="sq-sm flex items-center gap-1.5 px-2.5 py-1.5 text-[13px] font-medium text-[var(--accent)] transition-colors hover:bg-[var(--surface-2)]"
                    >
                      {copied ? <Check size={15} /> : <Copy size={15} />}
                      {copied ? 'Copiado' : 'Copiar'}
                    </button>
                  )}
                </div>
                <textarea
                  id="text-output"
                  ref={outputRef}
                  value={textOutput}
                  readOnly
                  rows={7}
                  placeholder="Aquí aparecerá el texto cifrado, listo para copiar y enviar."
                  className="mono sq-xl mt-2.5 w-full resize-y border border-[var(--line-soft)] bg-[var(--bg)] px-4 py-3.5 text-[13px] leading-relaxed placeholder:text-[var(--faint)] [overflow-wrap:anywhere]"
                />
              </div>
            )}

            {mode === 'archivo' && (
              <div>
                <p className="text-sm font-medium">Archivo a cifrar</p>
                <div
                  role="button"
                  tabIndex={0}
                  onClick={() => fileInputRef.current?.click()}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') fileInputRef.current?.click();
                  }}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={onDrop}
                  className={`${dropzoneClass} mt-2.5`}
                >
                  {singleFile ? (
                    <>
                      <File size={30} className="text-[var(--accent)]" />
                      <p className="max-w-full text-[15px] font-medium [overflow-wrap:anywhere]">
                        {singleFile.name}
                      </p>
                      <p className="mono text-xs text-[var(--muted)]">{formatSize(singleFile.size)}</p>
                      <p className="text-[13px] text-[var(--faint)]">Pulsa para elegir otro</p>
                    </>
                  ) : (
                    <>
                      <File size={30} className="text-[var(--faint)]" />
                      <p className="text-[15px] font-medium">Arrastra el archivo aquí</p>
                      <p className="text-[13px] text-[var(--muted)]">o pulsa para buscarlo en tu equipo</p>
                    </>
                  )}
                </div>
                <input
                  ref={fileInputRef}
                  type="file"
                  className="hidden"
                  onChange={(e) => {
                    setSingleFile(e.target.files?.[0] ?? null);
                    resetFeedback();
                    e.target.value = '';
                  }}
                />
                {singleFile && (
                  <button
                    type="button"
                    onClick={() => {
                      setSingleFile(null);
                      resetFeedback();
                    }}
                    className="sq-sm mt-1 flex items-center gap-1 px-2 py-1 text-[13px] text-[var(--muted)] transition-colors hover:bg-[var(--surface-2)] hover:text-[var(--text)]"
                  >
                    <X size={14} /> Quitar archivo
                  </button>
                )}
              </div>
            )}

            {mode === 'carpeta' && (
              <div>
                <p className="text-sm font-medium">Carpeta a cifrar</p>
                <div
                  role="button"
                  tabIndex={0}
                  onClick={() => folderInputRef.current?.click()}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') folderInputRef.current?.click();
                  }}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={onDrop}
                  className={`${dropzoneClass} mt-2.5`}
                >
                  <Folder size={30} className={folderFiles.length ? 'text-[var(--accent)]' : 'text-[var(--faint)]'} />
                  {folderFiles.length ? (
                    <>
                      <p className="max-w-full text-[15px] font-medium [overflow-wrap:anywhere]">{folderName}</p>
                      <p className="mono text-xs text-[var(--muted)]">
                        {folderFiles.length} {folderFiles.length === 1 ? 'archivo' : 'archivos'} · {formatSize(folderTotal)}
                      </p>
                      <p className="text-[13px] text-[var(--faint)]">Pulsa para elegir otra carpeta</p>
                    </>
                  ) : (
                    <>
                      <p className="text-[15px] font-medium">Arrastra la carpeta aquí</p>
                      <p className="text-[13px] text-[var(--muted)]">
                        o pulsa para elegirla; se cifra entera, con sus subcarpetas
                      </p>
                    </>
                  )}
                </div>
                <input
                  ref={(el) => {
                    folderInputRef.current = el;
                    el?.setAttribute('webkitdirectory', '');
                  }}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => {
                    const files = Array.from(e.target.files ?? []).map((file) => ({
                      file,
                      path: file.webkitRelativePath || file.name,
                    }));
                    setFolderFiles(files);
                    resetFeedback();
                    e.target.value = '';
                  }}
                />
                {folderFiles.length > 0 && (
                  <>
                    <ul className="thin-scroll mt-3 max-h-52 space-y-1 overflow-y-auto pr-1">
                      {folderFiles.map((entry) => (
                        <li
                          key={entry.path}
                          className="sq-md flex items-baseline justify-between gap-3 bg-[var(--surface-2)] px-3.5 py-2"
                        >
                          <span className="mono min-w-0 text-xs [overflow-wrap:anywhere]">{entry.path}</span>
                          <span className="mono shrink-0 text-xs text-[var(--faint)]">
                            {formatSize(entry.file.size)}
                          </span>
                        </li>
                      ))}
                    </ul>
                    <button
                      type="button"
                      onClick={() => {
                        setFolderFiles([]);
                        resetFeedback();
                      }}
                      className="sq-sm mt-1 flex items-center gap-1 px-2 py-1 text-[13px] text-[var(--muted)] transition-colors hover:bg-[var(--surface-2)] hover:text-[var(--text)]"
                    >
                      <X size={14} /> Quitar carpeta
                    </button>
                  </>
                )}
              </div>
            )}

            {error && (
              <p
                role="alert"
                className="sq-lg rise mt-5 flex items-start gap-2.5 bg-[var(--danger-bg)] px-4 py-3.5 text-sm leading-relaxed text-[var(--danger)]"
              >
                <AlertTriangle size={17} className="mt-0.5 shrink-0" />
                <span>{error}</span>
              </p>
            )}

            <button
              type="button"
              onClick={run}
              disabled={busy}
              className="sq-lg mt-5 flex w-full items-center justify-center gap-2 bg-[var(--accent)] px-5 py-3.5 text-[15px] font-semibold text-[var(--accent-text)] transition-colors duration-200 hover:bg-[var(--accent-hover)] disabled:cursor-wait disabled:opacity-70 sm:w-auto sm:min-w-56"
            >
              {busy ? (
                <span className="sq-xs h-4 w-4 animate-pulse bg-current" aria-hidden="true" />
              ) : (
                <Lock size={17} />
              )}
              {busy ? (progress ?? 'Trabajando…') : actionLabel}
            </button>
            {mode === 'texto' && !busy && (
              <span className="mono ml-3 hidden text-xs text-[var(--faint)] sm:inline">Ctrl + Enter</span>
            )}

            {result && (
              <div className="sq-xl rise mt-6 border border-[var(--line-soft)] bg-[var(--bg)] p-4 sm:p-5">
                <p className="flex items-start gap-2 text-sm text-[var(--ok)]">
                  <Check size={17} className="mt-0.5 shrink-0" />
                  <span>{result.note}</span>
                </p>
                <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-3">
                    <File size={22} className="shrink-0 text-[var(--accent)]" />
                    <div className="min-w-0">
                      <p className="text-[15px] font-medium [overflow-wrap:anywhere]">{result.name}</p>
                      <p className="mono text-xs text-[var(--muted)]">{formatSize(result.blob.size)}</p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => download(result.blob, result.name)}
                    className="sq-md flex items-center gap-2 bg-[var(--surface-3)] px-4 py-2.5 text-sm font-medium shadow-[inset_0_0_0_1px_var(--line)] transition-colors hover:bg-[var(--line)]"
                  >
                    <Download size={16} />
                    Descargar
                  </button>
                </div>
              </div>
            )}
          </section>
        </main>

        <footer className="mt-5 flex flex-wrap justify-between gap-2 px-1 text-[13px] text-[var(--faint)]">
          <p className="mono ml-auto text-xs">Transformación irreversible de Cifrix · en tu equipo</p>
        </footer>
      </div>
    </div>
  );
}
