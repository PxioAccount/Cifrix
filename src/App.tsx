import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  File,
  FileText,
  Folder,
  KeyRound,
  Lock,
  X,
} from 'lucide-react';

/* ------------------------------------------------------------------ */
/*  Cifrix. Solo cifra.                                                */
/*                                                                     */
/*  Cifrado asimétrico híbrido de verdad, con WebCrypto:               */
/*                                                                     */
/*  - La primera vez se genera en el navegador un par de claves        */
/*    ECDH P-384. La clave PÚBLICA queda guardada en Cifrix para       */
/*    poder cifrar después. La clave PRIVADA no está en la web ni      */
/*    en el código: se descarga en un archivo para guardarla fuera     */
/*    y Cifrix no la guarda en ninguna parte.                          */
/*  - Al cifrar no se pide contraseña ni clave: se cifra directo       */
/*    con la clave pública guardada. Cada cifrado genera un par        */
/*    efímero nuevo, acuerda un secreto con la clave pública y de      */
/*    ese secreto deriva las claves con HKDF-SHA-512, con sal          */
/*    aleatoria de 32 bytes y nonce aleatorio de 24 bytes, nuevos      */
/*    en cada cifrado.                                                 */
/*  - Sin la clave privada es casi imposible descifrarlo, aunque se    */
/*    conozca todo el código y la clave pública: haría falta romper    */
/*    ECDH P-384 o AES-256, y eso no es viable. Con la clave           */
/*    privada sí es descifrable fuera de Cifrix, pero el propio        */
/*    Cifrix no descifra nada: no hay botón, modo ni opción de         */
/*    descifrar en texto, archivo ni carpeta, y el código de           */
/*    descifrado no está en la web.                                    */
/*  - Antes de cifrar, el contenido pasa 6 rondas de mezcla no lineal  */
/*    (sumas, multiplicaciones, rotaciones y XOR encadenados palabra   */
/*    a palabra, alternando el sentido). Después va una capa           */
/*    AES-256-GCM, otras 6 rondas de mezcla sobre ese resultado y      */
/*    una segunda capa AES-256-GCM con otra clave y otro IV.           */
/*                                                                     */
/*  Lo propio de Cifrix es el formato: sin cabecera ni prefijo de      */
/*  texto (la salida empieza directamente por la clave pública         */
/*  efímera + sal + nonce + cifrado, binario) y el texto se escribe    */
/*  con sílabas propias de Cifrix, como «bakolime narisito», nada de   */
/*  Base64 visible.                                                    */
/*                                                                     */
/*  Dentro del cifrado va un relleno aleatorio (longitud y contenido   */
/*  sorteados en cada cifrado) delante del contenido, para que el      */
/*  tamaño de la salida no delate el tamaño exacto del original.       */
/*  El contenido se cifra en el equipo y no se envía a ningún          */
/*  servidor; lo único que se guarda es la clave pública.              */
/* ------------------------------------------------------------------ */

const SALT_LENGTH = 32;
const NONCE_LENGTH = 24;

/* Rondas de mezcla por capa. */
const MIX_PASSES_PER_LAYER = 6;

/* Dónde queda guardada la clave pública (y solo la pública). */
const PUBLIC_KEY_COLLECTION = 'cifrix_clave_publica';
const PRIVATE_KEY_FILENAME = 'cifrix-clave-privada.pem';

function requireCrypto(): SubtleCrypto {
  if (!globalThis.crypto?.getRandomValues || !globalThis.crypto?.subtle) {
    throw new Error(
      'crypto.subtle no está disponible en este navegador o contexto (hace falta un contexto seguro, HTTPS o localhost).',
    );
  }
  return crypto.subtle;
}

/* El error tal cual lo da el navegador o el guardado, para enseñarlo
   en pantalla en vez de quedarse sin decir nada. */
function formatExactError(e: unknown): string {
  if (e instanceof Error) return e.name && e.name !== 'Error' ? `${e.name}: ${e.message}` : e.message;
  return String(e);
}

function randomBytes(length: number): Uint8Array {
  requireCrypto();
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

/* Entero aleatorio entre 0 y limit - 1, sin sesgo: se descartan los
   valores que caerían en el resto incompleto. Se usan 53 bits para
   que el límite pueda pasar de 2^32 con archivos muy grandes. */
function randomIntBelow(limit: number): number {
  requireCrypto();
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
   manda en lo grande. El relleno va dentro del cifrado y la salida
   crece con él, así que de su tamaño solo se puede acotar el
   original dentro de un margen ancho, nunca saberlo exacto. Por
   debajo del mínimo todos los originales parten de la misma base,
   para que tampoco se distingan entre sí. Si el total coincidiera
   con el del cifrado anterior en esta sesión, se vuelve a sortear:
   dos veces seguidas nunca dan el mismo tamaño. */
function randomPadding(
  original: number,
  minimum: number,
  avoidTotal: number | null,
): { padding: number; total: number } {
  const base = Math.max(original, minimum);
  const min = 16 + Math.ceil(base * 0.08);
  const max = 128 + Math.ceil(base * 0.38);
  /* El total se redondea a múltiplo de 4: la mezcla trabaja palabra a
     palabra de 32 bits sobre todo el contenido. */
  const roll = () => {
    const total = base + min + randomIntBelow(max - min + 1);
    return total + ((4 - (total % 4)) % 4);
  };
  let total = roll();
  if (total === avoidTotal) {
    total = roll();
    if (total === avoidTotal) total += 4;
  }
  return { padding: total - base, total };
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, part) => n + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/* ------------------------------------------------------------------ */
/*  Las claves. El par se genera en el navegador. La pública se        */
/*  guarda en Cifrix (formato SPKI); la privada solo existe en         */
/*  memoria el momento de generarla, para descargarla en un archivo    */
/*  PEM estándar (PKCS#8) y guardarla fuera. Cifrix nunca la guarda    */
/*  ni la vuelve a pedir.                                              */
/* ------------------------------------------------------------------ */

async function generateKeyPair(): Promise<CryptoKeyPair> {
  return requireCrypto().generateKey(
    { name: 'ECDH', namedCurve: 'P-384' },
    true,
    ['deriveBits'],
  ) as Promise<CryptoKeyPair>;
}

async function importPublicKey(spki: Uint8Array): Promise<CryptoKey> {
  return requireCrypto().importKey(
    'spki',
    spki as BufferSource,
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    [],
  );
}

/* Huella de la clave pública, para reconocerla de un vistazo. */
async function publicKeyFingerprint(spki: Uint8Array): Promise<string> {
  const digest = new Uint8Array(
    await requireCrypto().digest('SHA-256', spki as BufferSource),
  );
  const hex = Array.from(digest.slice(0, 16), (b) =>
    b.toString(16).padStart(2, '0').toUpperCase(),
  ).join('');
  return hex.replace(/(.{4})(?=.)/g, '$1 ');
}

/* La clave privada como PEM estándar, para que fuera de Cifrix se
   pueda usar con herramientas normales. Esto es solo el archivo de
   la clave privada; el contenido cifrado nunca lleva Base64. */
function privateKeyPem(pkcs8: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < pkcs8.length; i += 0x8000) {
    binary += String.fromCharCode(...pkcs8.subarray(i, i + 0x8000));
  }
  const body = btoa(binary).replace(/(.{64})(?=.)/g, '$1\n');
  return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`;
}

/* Deriva 128 bytes de material de clave desde el secreto acordado
   con la clave pública, con HKDF-SHA-512 y la sal y el nonce
   aleatorios de este cifrado: cada cifrado deriva claves distintas.
   Reparto: [clave AES capa 1, 32][clave AES capa 2, 32]
   [semilla de las claves de mezcla, 64].
   Sin la clave privada no hay secreto acordado que derivar, y sin
   ese secreto no hay claves: conocer el código no da ninguna. */
async function deriveMaterial(
  sharedSecret: ArrayBuffer,
  ephemeralPublic: Uint8Array,
  salt: Uint8Array,
  nonce: Uint8Array,
): Promise<Uint8Array> {
  const subtle = requireCrypto();
  const material = await subtle.importKey('raw', sharedSecret, 'HKDF', false, [
    'deriveBits',
  ]);
  const bits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-512',
      salt: concatBytes([salt, nonce]) as BufferSource,
      info: ephemeralPublic as BufferSource,
    },
    material,
    1024,
  );
  return new Uint8Array(bits);
}

async function aesKey(raw: Uint8Array): Promise<CryptoKey> {
  return requireCrypto().importKey(
    'raw',
    raw as BufferSource,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
}

/* Claves de mezcla: 32 palabras de 32 bits expandidas desde la semilla
   derivada, para que cada ronda use claves distintas. */
function expandMixKeys(seed: Uint8Array): Uint32Array {
  const keys = new Uint32Array(32);
  const view = new DataView(seed.buffer, seed.byteOffset, seed.byteLength);
  for (let i = 0; i < 16; i++) keys[i] = view.getUint32(i * 4, true);
  for (let i = 16; i < 32; i++) {
    let x = (keys[i - 16] ^ keys[i - 7] ^ Math.imul(i, 0x9e3779b1)) >>> 0;
    x = Math.imul(x ^ (x >>> 13), 0x5bd1e995) >>> 0;
    keys[i] = (x ^ (x >>> 15)) >>> 0;
  }
  return keys;
}

function rotateLeft(x: number, bits: number): number {
  return ((x << bits) | (x >>> (32 - bits))) >>> 0;
}

/* Una ronda de mezcla no lineal sobre todas las palabras: cada palabra
   se encadena con la salida de la anterior y pasa por multiplicaciones
   por constantes impares, rotaciones de ángulo variable según la clave,
   sumas y XOR con desplazamiento. Alternando el sentido de las rondas,
   un cambio en cualquier punto se propaga a todo lo que va detrás en
   una ronda y a todo lo que va delante en la siguiente: difusión
   completa. Cada paso es invertible conociendo las claves, así que la
   mezcla no destruye nada, solo lo revuelve. */
async function mixPass(
  words: Uint32Array,
  keys: Uint32Array,
  pass: number,
  forward: boolean,
): Promise<void> {
  let previous =
    (keys[(pass * 5 + 3) & 31] ^ Math.imul(pass + 1, 0x9e3779b1)) >>> 0;
  for (let step = 0; step < words.length; step++) {
    const index = forward ? step : words.length - 1 - step;
    const keyA = keys[(step + pass * 7) & 31];
    const keyB = keys[(step + pass * 11 + 13) & 31];
    let x = (words[index] ^ previous) >>> 0;
    x = Math.imul(x ^ keyA, 0x9e3779b1) >>> 0;
    x ^= x >>> 15;
    x = rotateLeft(x, 5 + (keyB & 15));
    x = (x + keyB) >>> 0;
    x = Math.imul(x ^ (x >>> 13), 0x85ebca6b) >>> 0;
    x ^= x >>> 16;
    words[index] = x >>> 0;
    previous = words[index];
    /* Con archivos grandes, ceder el turno de vez en cuando para que
       la página no se quede congelada durante las rondas. */
    if ((step & 0xfffff) === 0xfffff) {
      await new Promise((resolve) => window.setTimeout(resolve, 0));
    }
  }
}

async function mixRounds(
  bytes: Uint8Array,
  keys: Uint32Array,
  firstPass: number,
): Promise<void> {
  const words = new Uint32Array(bytes.buffer, bytes.byteOffset, bytes.length / 4);
  for (let pass = 0; pass < MIX_PASSES_PER_LAYER; pass++) {
    await mixPass(words, keys, firstPass + pass, pass % 2 === 0);
  }
}

type Stage = (label: string) => void;

/* Cifra el contenido ya empaquetado, por capas:
   [longitud del relleno, 4 bytes][relleno aleatorio][contenido]
   → 6 rondas de mezcla → AES-256-GCM (clave 1, IV = nonce[0..12])
   → 6 rondas de mezcla → AES-256-GCM (clave 2, IV = nonce[12..24]).
   Las claves salen del secreto acordado entre un par efímero nuevo
   y la clave pública guardada.
   Salida: [clave pública efímera 97][sal 32][nonce 24][cifrado],
   sin cabecera de texto. La efímera va en claro porque no es
   secreta: sin la clave privada no sirve para sacar el secreto. */
async function encryptPayload(
  payload: Uint8Array,
  minimum: number,
  avoidTotal: number | null,
  recipientPublic: CryptoKey,
  onStage: Stage,
): Promise<{ bytes: Uint8Array; plainTotal: number }> {
  const subtle = requireCrypto();
  const padded = randomPadding(payload.length + 4, minimum, avoidTotal);
  const paddingLength = padded.total - payload.length - 4;
  const plain = new Uint8Array(padded.total);
  new DataView(plain.buffer).setUint32(0, paddingLength, true);
  plain.set(randomBytes(paddingLength), 4);
  plain.set(payload, 4 + paddingLength);

  const salt = randomBytes(SALT_LENGTH);
  const nonce = randomBytes(NONCE_LENGTH);
  onStage('Cifrando…');
  const ephemeral = (await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-384' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const ephemeralPublic = new Uint8Array(
    await subtle.exportKey('raw', ephemeral.publicKey),
  );
  const sharedSecret = await subtle.deriveBits(
    { name: 'ECDH', public: recipientPublic },
    ephemeral.privateKey,
    384,
  );
  const material = await deriveMaterial(sharedSecret, ephemeralPublic, salt, nonce);
  const mixKeys = expandMixKeys(material.slice(64, 128));

  await mixRounds(plain, mixKeys, 0);
  const innerKey = await aesKey(material.slice(0, 32));
  const inner = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce.slice(0, 12) as BufferSource, tagLength: 128 },
      innerKey,
      plain as BufferSource,
    ),
  );

  await mixRounds(inner, mixKeys, MIX_PASSES_PER_LAYER);
  const outerKey = await aesKey(material.slice(32, 64));
  const outer = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce.slice(12, 24) as BufferSource, tagLength: 128 },
      outerKey,
      inner as BufferSource,
    ),
  );
  return {
    bytes: concatBytes([ephemeralPublic, salt, nonce, outer]),
    plainTotal: padded.total,
  };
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
/*  Empaquetado del contenido, dentro del cifrado: el nombre del       */
/*  archivo y las rutas de la carpeta también van cifrados.            */
/*  Archivo: [long. nombre][nombre][contenido]                         */
/*  Carpeta: [long. nombre][nombre][nº archivos] y por archivo         */
/*           [long. ruta][ruta][tamaño 8 bytes][contenido]             */
/* ------------------------------------------------------------------ */

function lengthPrefixed(text: string): Uint8Array {
  const bytes = new TextEncoder().encode(text);
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, true);
  out.set(bytes, 4);
  return out;
}

/* ------------------------------------------------------------------ */
/*  Guardar la clave pública. Es lo único que Cifrix guarda: la        */
/*  pública no es secreta y hace falta para cifrar después sin pedir   */
/*  nada. La privada no pasa por aquí nunca.                           */
/* ------------------------------------------------------------------ */

type StoredRecord = {
  id: string;
  value: { spki?: unknown };
  created_at?: string;
  updated_at?: string;
};

/* Con tiempo límite: si el guardado no responde, se corta y se dice,
   en vez de dejar la página esperando para siempre. */
async function recordsApi(action: string, args: Record<string, unknown>): Promise<any> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 8000);
  let response: Response;
  try {
    response = await fetch("actions", {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action, args }),
      signal: controller.signal,
    });
  } catch (e) {
    if (e instanceof Error && e.name === 'AbortError') {
      throw new Error(`tiempo de espera agotado (8 s) al llamar a ${action}`);
    }
    throw e;
  } finally {
    window.clearTimeout(timer);
  }
  let payload: any = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (!response.ok || payload?.error) {
    throw new Error(
      typeof payload?.error === 'string'
        ? payload.error
        : `HTTP ${response.status} al llamar a ${action}`,
    );
  }
  return payload?.data;
}

function parseStoredSpki(value: unknown): Uint8Array | null {
  if (!Array.isArray(value) || value.length < 50 || value.length > 300) return null;
  if (!value.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)) return null;
  return new Uint8Array(value as number[]);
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

/* La clave pública con la que se cifra: la guardada, o la recién
   generada si todavía no se ha podido guardar (solo esta sesión). */
type PublicKeyState = {
  key: CryptoKey;
  recordId: string | null;
  saved: boolean;
  fingerprint: string;
};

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

  /* Las claves: la pública guardada y, solo justo después de
     generarlas, la privada en memoria para poder descargarla. La
     privada no se guarda en ninguna parte: al pulsar «Ya la guardé»
     o cerrar la página, desaparece de Cifrix. */
  const [publicKey, setPublicKey] = useState<PublicKeyState | null>(null);
  const [keyStatus, setKeyStatus] = useState<'cargando' | 'lista' | 'sin-claves' | 'error'>(
    'cargando',
  );
  const [loadWarning, setLoadWarning] = useState<string | null>(null);
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [existingRecordId, setExistingRecordId] = useState<string | null>(null);
  const [privatePem, setPrivatePem] = useState<string | null>(null);
  const [generating, setGenerating] = useState(false);
  const [savingKey, setSavingKey] = useState(false);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [saveWarning, setSaveWarning] = useState<string | null>(null);
  const [confirmReplace, setConfirmReplace] = useState(false);

  /* Lo que falta por guardar de la clave pública recién generada,
     tal cual, para reintentar sin cambiar el valor. */
  const pendingSaveRef = useRef<{
    value: Record<string, unknown>;
    idempotencyKey: string;
  } | null>(null);

  /* Candado inmediato contra el doble clic mientras se genera: el
     estado tarda un render en verse, la referencia no. */
  const generatingRef = useRef(false);

  /* Tamaño del último cifrado de cada modo, para que el relleno no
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

  /* Al abrir, buscar la clave pública guardada. Si no hay ninguna,
     es la primera vez: toca generar el par de claves. */
  useEffect(() => {
    let cancelled = false;
    if (loadAttempt > 0) {
      setKeyStatus('cargando');
      setLoadWarning(null);
    }
    (async () => {
      try {
        const data = await recordsApi("records.list", {
          collection: PUBLIC_KEY_COLLECTION,
        });
        const records: StoredRecord[] = Array.isArray(data?.records) ? data.records : [];
        records.sort((a, b) =>
          String(b.updated_at ?? b.created_at ?? '').localeCompare(
            String(a.updated_at ?? a.created_at ?? ''),
          ),
        );
        const latest = records[0];
        if (!latest) {
          if (!cancelled) setKeyStatus('sin-claves');
          return;
        }
        if (!cancelled) setExistingRecordId(latest.id);
        const spki = parseStoredSpki(latest.value?.spki);
        if (!spki) {
          throw new Error('La clave pública guardada no se ha podido leer.');
        }
        const key = await importPublicKey(spki);
        const fingerprint = await publicKeyFingerprint(spki);
        if (cancelled) return;
        setPublicKey({ key, recordId: latest.id, saved: true, fingerprint });
        setKeyStatus('lista');
      } catch (e) {
        if (cancelled) return;
        setKeyStatus('error');
        setLoadWarning(
          e instanceof Error && e.message.includes('no se ha podido leer')
            ? 'La clave pública guardada no se ha podido leer. Genera unas claves nuevas para seguir cifrando.'
            : `No se ha podido comprobar si ya había una clave pública guardada. No falta ningún archivo de Cifrix: es el guardado el que no responde. Puedes generar unas claves nuevas y cifrar en esta sesión; si al guardar sigue fallando, la clave pública no quedará guardada para la próxima vez. Error exacto: ${formatExactError(e)}`,
        );
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [loadAttempt]);

  const folderName =
    folderFiles[0]?.path.includes('/')
      ? folderFiles[0].path.split('/')[0]
      : 'carpeta';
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

  const tick = () => new Promise((resolve) => window.setTimeout(resolve, 10));

  /* Guarda la clave pública: sustituye la anterior si la había y, si
     no, crea el registro. Devuelve el id del registro guardado. */
  async function savePublicKey(
    value: Record<string, unknown>,
    idempotencyKey: string,
    targetId: string | null,
  ): Promise<string> {
    if (targetId) {
      const record = await recordsApi("records.replace", {
        collection: PUBLIC_KEY_COLLECTION,
        id: targetId,
        value,
      });
      return typeof record?.id === 'string' ? record.id : targetId;
    }
    const record = await recordsApi("records.create", {
      collection: PUBLIC_KEY_COLLECTION,
      value,
      idempotency_key: idempotencyKey,
    });
    return record.id as string;
  }

  function downloadPrivateKey(pem: string) {
    download(new Blob([pem], { type: 'application/x-pem-file' }), PRIVATE_KEY_FILENAME);
  }

  /* Genera el par de claves en el navegador, guarda solo la pública
     y descarga la privada en un archivo. La privada queda en memoria
     hasta que se confirma que está guardada fuera, por si la
     descarga hay que repetirla; no se guarda en ninguna parte. */
  async function generateKeys() {
    if (generatingRef.current) return;
    generatingRef.current = true;
    setGenerating(true);
    setKeyError(null);
    setSaveWarning(null);
    try {
      await tick();
      const pair = await generateKeyPair();
      const subtle = requireCrypto();
      const spki = new Uint8Array(await subtle.exportKey('spki', pair.publicKey));
      const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey));
      const pem = privateKeyPem(pkcs8);
      const fingerprint = await publicKeyFingerprint(spki);
      const value = {
        spki: Array.from(spki),
        algoritmo: 'ECDH P-384',
        creada: new Date().toISOString(),
      };
      const idempotencyKey = `cifrix-${fingerprint.replace(/ /g, '').toLowerCase()}`;
      const pending = { value, idempotencyKey };
      pendingSaveRef.current = pending;
      const targetId = publicKey?.recordId ?? existingRecordId;

      /* Primero, sin esperar a guardar nada: la clave pública queda
         lista para cifrar y la privada se descarga en el acto. Antes
         se esperaba al guardado y, si este tardaba o no respondía,
         parecía que no se generaba nada y la descarga ni salía. */
      setPublicKey({ key: pair.publicKey, recordId: targetId, saved: false, fingerprint });
      setKeyStatus('lista');
      setLoadWarning(null);
      setConfirmReplace(false);
      resetFeedback();
      setTextOutput('');
      setPrivatePem(pem);
      downloadPrivateKey(pem);

      /* Guardar la pública va después, en segundo plano. Si falla, la
         clave sigue lista en esta sesión y se enseña el error exacto
         con opción de reintentar el mismo guardado. */
      setSavingKey(true);
      void (async () => {
        try {
          const recordId = await savePublicKey(value, idempotencyKey, targetId);
          if (pendingSaveRef.current !== pending) return;
          pendingSaveRef.current = null;
          setExistingRecordId(recordId);
          setPublicKey((current) =>
            current && current.fingerprint === fingerprint
              ? { ...current, recordId, saved: true }
              : current,
          );
          setSaveWarning(null);
        } catch (e) {
          if (pendingSaveRef.current !== pending) return;
          setSaveWarning(
            `La clave pública está lista y cifra en esta sesión, pero no se ha podido guardar. Error exacto: ${formatExactError(e)}. Al recargar no estará${targetId ? ' y volverá la anterior' : ''}: reinténtalo antes de cerrar.`,
          );
        } finally {
          if (pendingSaveRef.current === pending || pendingSaveRef.current === null) {
            setSavingKey(false);
          }
        }
      })();
    } catch (e) {
      setKeyError(`No se han podido generar las claves. Error exacto: ${formatExactError(e)}`);
    } finally {
      generatingRef.current = false;
      setGenerating(false);
    }
  }

  async function retrySavePublicKey() {
    const pending = pendingSaveRef.current;
    if (!pending || savingKey) return;
    setSavingKey(true);
    try {
      const recordId = await savePublicKey(
        pending.value,
        pending.idempotencyKey,
        publicKey?.recordId ?? existingRecordId,
      );
      pendingSaveRef.current = null;
      setExistingRecordId(recordId);
      setPublicKey((current) =>
        current ? { ...current, recordId, saved: true } : current,
      );
      setSaveWarning(null);
    } catch (e) {
      setSaveWarning(
        `Sigue sin poder guardarse la clave pública. Error exacto: ${formatExactError(e)}. Las claves funcionan en esta sesión; reinténtalo antes de cerrar.`,
      );
    } finally {
      setSavingKey(false);
    }
  }

  async function runText() {
    if (!publicKey) {
      setError('Primero crea tus claves.');
      return;
    }
    if (!textInput.trim()) {
      setError('Escribe o pega el texto que quieres cifrar.');
      return;
    }
    setBusy(true);
    setError(null);
    setCopied(false);
    try {
      await tick();
      const payload = new TextEncoder().encode(textInput);
      const { bytes, plainTotal } = await encryptPayload(
        payload,
        36,
        lastOutputSizeRef.current.texto,
        publicKey.key,
        setProgress,
      );
      lastOutputSizeRef.current.texto = plainTotal;
      setTextOutput(encodeSyllables(bytes));
    } catch (e) {
      setTextOutput('');
      setError(e instanceof Error ? e.message : 'Algo ha fallado. Inténtalo de nuevo.');
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  async function runFile() {
    if (!publicKey) {
      setError('Primero crea tus claves.');
      return;
    }
    if (!singleFile) {
      setError('Elige el archivo que quieres cifrar.');
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setProgress(`Leyendo ${singleFile.name}…`);
      await tick();
      const payload = new Uint8Array(
        await new Blob([lengthPrefixed(singleFile.name) as BlobPart, singleFile]).arrayBuffer(),
      );
      const { bytes, plainTotal } = await encryptPayload(
        payload,
        48,
        lastOutputSizeRef.current.archivo,
        publicKey.key,
        setProgress,
      );
      lastOutputSizeRef.current.archivo = plainTotal;
      setResult({
        name: `${singleFile.name}.cifrix`,
        blob: new Blob([bytes as BlobPart], { type: 'application/octet-stream' }),
        note: 'Hecho. Cifrix no lo descifra: sin tu clave privada será casi imposible abrirlo.',
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Algo ha fallado. Inténtalo de nuevo.');
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  async function runFolder() {
    if (!publicKey) {
      setError('Primero crea tus claves.');
      return;
    }
    if (folderFiles.length === 0) {
      setError('Elige la carpeta que quieres cifrar.');
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setProgress('Leyendo la carpeta…');
      await tick();
      const parts: BlobPart[] = [lengthPrefixed(folderName) as BlobPart];
      const count = new Uint8Array(4);
      new DataView(count.buffer).setUint32(0, folderFiles.length, true);
      parts.push(count as BlobPart);
      for (const entry of folderFiles) {
        const size = new Uint8Array(8);
        new DataView(size.buffer).setBigUint64(0, BigInt(entry.file.size), true);
        parts.push(lengthPrefixed(entry.path) as BlobPart, size as BlobPart, entry.file);
      }
      const payload = new Uint8Array(await new Blob(parts).arrayBuffer());
      const { bytes, plainTotal } = await encryptPayload(
        payload,
        48,
        lastOutputSizeRef.current.carpeta,
        publicKey.key,
        setProgress,
      );
      lastOutputSizeRef.current.carpeta = plainTotal;
      setResult({
        name: `${folderName}.cifrix`,
        blob: new Blob([bytes as BlobPart], { type: 'application/octet-stream' }),
        note: `${folderFiles.length} ${folderFiles.length === 1 ? 'archivo cifrado' : 'archivos cifrados'} en un solo archivo. Cifrix no lo descifra: sin tu clave privada será casi imposible abrirlo.`,
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Algo ha fallado. Inténtalo de nuevo.');
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  function run() {
    if (busy) return;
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

  const dragHandlers = {
    onDragOver: (e: React.DragEvent) => {
      e.preventDefault();
      setDragging(true);
    },
    onDragLeave: () => setDragging(false),
    onDrop,
  };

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
            SOLO CIFRA
          </span>
        </header>

        {privatePem && (
          <section className="sq-panel rise mt-5 border border-[var(--accent)] bg-[rgba(217,164,65,0.07)] p-5 sm:p-6">
            <p className="flex items-start gap-2.5 text-[15px] font-semibold">
              <KeyRound size={19} className="mt-0.5 shrink-0 text-[var(--accent)]" />
              Guarda tu clave privada
            </p>
            <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[var(--muted)]">
              Se ha descargado como{' '}
              <span className="mono text-[13px] text-[var(--text)]">{PRIVATE_KEY_FILENAME}</span>.
              No queda guardada en Cifrix: guárdala fuera, en un sitio seguro. Sin ella, lo que
              cifres será casi imposible de descifrar, también para ti; con ella se podrá
              descifrar fuera de Cifrix.
            </p>
            <div className="mt-4 flex flex-wrap gap-2.5">
              <button
                type="button"
                onClick={() => downloadPrivateKey(privatePem)}
                className="sq-lg flex items-center gap-2 bg-[var(--accent)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-text)] transition-colors duration-200 hover:bg-[var(--accent-hover)]"
              >
                <Download size={16} />
                Descargar la clave privada otra vez
              </button>
              <button
                type="button"
                onClick={() => setPrivatePem(null)}
                className="sq-lg flex items-center gap-2 bg-[var(--surface-3)] px-4 py-2.5 text-sm font-medium shadow-[inset_0_0_0_1px_var(--line)] transition-colors hover:bg-[var(--line)]"
              >
                <Check size={16} />
                Ya la guardé
              </button>
            </div>
          </section>
        )}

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
              <Lock size={15} className="mt-0.5 shrink-0 text-[var(--accent)]" />
              <span>
                <strong className="font-semibold text-[var(--text)]">Solo cifra.</strong>{' '}
                Sin contraseña ni clave que poner: se cifra directo con la clave pública
                guardada. Sin la clave privada, descifrarlo es casi imposible aunque se conozca
                todo el código, porque esa clave no está en Cifrix. El contenido se cifra en tu
                equipo y no se envía a ningún servidor.
              </span>
            </p>

            {publicKey && (
              <div className="sq-lg mt-4 border border-[var(--line-soft)] bg-[var(--surface-2)] px-4 py-3.5">
                <p className="flex items-center gap-2 text-[13px] font-medium">
                  <Check size={15} className="shrink-0 text-[var(--ok)]" />
                  Clave pública lista
                </p>
                <p className="mt-1 text-[13px] leading-relaxed text-[var(--muted)]">
                  {publicKey.saved
                    ? 'Guardada: al recargar seguirá lista para cifrar.'
                    : savingKey
                      ? 'Guardando la clave pública…'
                      : 'Todavía sin guardar: de momento solo está en esta sesión.'}
                </p>
                <p className="mono mt-1.5 text-[11px] leading-relaxed text-[var(--faint)] [overflow-wrap:anywhere]">
                  {publicKey.fingerprint}
                </p>
                {saveWarning && (
                  <>
                    <p className="mt-2.5 flex items-start gap-2 text-[13px] leading-relaxed text-[var(--danger)]">
                      <AlertTriangle size={15} className="mt-0.5 shrink-0" />
                      <span>{saveWarning}</span>
                    </p>
                    <button
                      type="button"
                      onClick={() => void retrySavePublicKey()}
                      disabled={savingKey}
                      className="sq-md mt-2.5 bg-[var(--surface-3)] px-3.5 py-2 text-[13px] font-medium shadow-[inset_0_0_0_1px_var(--line)] transition-colors hover:bg-[var(--line)] disabled:cursor-wait disabled:opacity-70"
                    >
                      {savingKey ? 'Guardando…' : 'Reintentar guardar la clave pública'}
                    </button>
                  </>
                )}
                {keyError && (
                  <p className="mt-2.5 flex items-start gap-2 text-[13px] leading-relaxed text-[var(--danger)]">
                    <AlertTriangle size={15} className="mt-0.5 shrink-0" />
                    <span>{keyError}</span>
                  </p>
                )}
                {!confirmReplace ? (
                  <button
                    type="button"
                    onClick={() => setConfirmReplace(true)}
                    className="sq-sm mt-2 px-2 py-1 text-[13px] text-[var(--muted)] transition-colors hover:bg-[var(--surface-3)] hover:text-[var(--text)]"
                  >
                    Generar claves nuevas
                  </button>
                ) : (
                  <div className="rise mt-3">
                    <p className="text-[13px] leading-relaxed text-[var(--muted)]">
                      Se descargará una clave privada nueva y la clave pública guardada pasará a
                      ser la nueva: lo que se cifre desde entonces solo se abrirá con la privada
                      nueva. Lo ya cifrado seguirá abriéndose con la privada anterior, si la
                      conservas.
                    </p>
                    <div className="mt-2.5 flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => void generateKeys()}
                        disabled={generating || savingKey}
                        className="sq-md bg-[var(--accent)] px-3.5 py-2 text-[13px] font-semibold text-[var(--accent-text)] transition-colors hover:bg-[var(--accent-hover)] disabled:cursor-wait disabled:opacity-70"
                      >
                        {generating ? 'Generando…' : 'Sí, generar claves nuevas'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmReplace(false)}
                        className="sq-md bg-[var(--surface-3)] px-3.5 py-2 text-[13px] font-medium shadow-[inset_0_0_0_1px_var(--line)] transition-colors hover:bg-[var(--line)]"
                      >
                        Cancelar
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Panel de trabajo */}
          <section
            key={mode}
            className="sq-panel rise-late min-w-0 border border-[var(--line-soft)] bg-[var(--surface)] p-5 sm:p-6"
          >
            {!publicKey ? (
              <div className="py-2">
                {keyStatus === 'cargando' ? (
                  <p className="flex items-center gap-2.5 text-sm text-[var(--muted)]">
                    <span className="sq-xs h-4 w-4 animate-pulse bg-[var(--accent)]" aria-hidden="true" />
                    Buscando la clave pública guardada…
                  </p>
                ) : (
                  <>
                    <p className="flex items-center gap-2.5 text-[17px] font-semibold">
                      <KeyRound size={20} className="shrink-0 text-[var(--accent)]" />
                      Primera vez: crea tus claves
                    </p>
                    <p className="mt-3 max-w-2xl text-sm leading-relaxed text-[var(--muted)]">
                      Se genera un par de claves en tu navegador. Cifrix guardará solo la clave
                      pública, para cifrar después sin pedirte nada. La clave privada se
                      descargará en un archivo y no quedará guardada aquí: guárdala fuera de
                      Cifrix.
                    </p>
                    <p className="mt-2.5 max-w-2xl text-sm leading-relaxed text-[var(--muted)]">
                      Sin esa clave privada, descifrar será casi imposible aunque se conozca todo
                      el código y la clave pública. Con ella sí se podrá descifrar fuera de
                      Cifrix; el propio Cifrix no descifra nada.
                    </p>
                    {loadWarning && (
                      <>
                        <p className="sq-lg mt-4 flex max-w-2xl items-start gap-2.5 bg-[var(--danger-bg)] px-4 py-3.5 text-sm leading-relaxed text-[var(--danger)]">
                          <AlertTriangle size={17} className="mt-0.5 shrink-0" />
                          <span>{loadWarning}</span>
                        </p>
                        <button
                          type="button"
                          onClick={() => setLoadAttempt((n) => n + 1)}
                          className="sq-md mt-3 bg-[var(--surface-3)] px-3.5 py-2 text-[13px] font-medium shadow-[inset_0_0_0_1px_var(--line)] transition-colors hover:bg-[var(--line)]"
                        >
                          Volver a comprobar la clave guardada
                        </button>
                      </>
                    )}
                    {keyError && (
                      <p
                        role="alert"
                        className="sq-lg rise mt-4 flex max-w-2xl items-start gap-2.5 bg-[var(--danger-bg)] px-4 py-3.5 text-sm leading-relaxed text-[var(--danger)]"
                      >
                        <AlertTriangle size={17} className="mt-0.5 shrink-0" />
                        <span>{keyError}</span>
                      </p>
                    )}
                    <button
                      type="button"
                      onClick={() => void generateKeys()}
                      disabled={generating}
                      className="sq-lg mt-5 flex w-full items-center justify-center gap-2 bg-[var(--accent)] px-5 py-3.5 text-[15px] font-semibold text-[var(--accent-text)] transition-colors duration-200 hover:bg-[var(--accent-hover)] disabled:cursor-wait disabled:opacity-70 sm:w-auto"
                    >
                      {generating ? (
                        <span className="sq-xs h-4 w-4 animate-pulse bg-current" aria-hidden="true" />
                      ) : (
                        <KeyRound size={17} />
                      )}
                      {generating
                        ? 'Generando claves…'
                        : 'Generar claves y descargar la privada'}
                    </button>
                  </>
                )}
              </div>
            ) : (
              <>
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
                        Texto cifrado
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
                      {...dragHandlers}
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
                          <p className="text-[13px] text-[var(--muted)]">
                            o pulsa para buscarlo en tu equipo
                          </p>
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
                      {...dragHandlers}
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
              </>
            )}
          </section>
        </main>

        <footer className="mt-5 flex flex-wrap justify-between gap-2 px-1 text-[13px] text-[var(--faint)]">
          <p className="mono ml-auto text-xs">ECDH P-384 · AES-256-GCM · solo cifra</p>
        </footer>
      </div>
    </div>
  );
}
