import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  Eraser,
  File as FileIcon,
  Folder,
  KeyRound,
  Loader2,
  Lock,
  Type,
  Upload,
} from 'lucide-react';

/* ------------------------------------------------------------------ */
/*  Cifrix — solo cifra.                                               */
/*  La propia web genera tu par de claves en el navegador: la privada  */
/*  se descarga en un archivo para guardarla fuera y no se guarda     */
/*  aquí; solo la pública queda guardada para seguir cifrando con     */
/*  ella al recargar. Este único archivo es la aplicación completa.    */
/*                                                                     */
/*  Cifrado propio de Cifrix (Cifrix Core), sin sistemas ya creados.   */
/*  Formato del resultado (sin encabezado ni prefijo de texto):        */
/*    secreto protegido (384) · semilla de bloque (16) · cifrado ·     */
/*    etiqueta de integridad propia (32)                               */
/*  Interior cifrado: tipo (1) · largo del nombre (2) · nombre ·       */
/*    largo de los datos (4) · datos · relleno aleatorio               */
/*  Fuera de Cifrix, con la clave privada correspondiente, el bloque   */
/*  protegido se abre a: marca (1) · relleno aleatorio · separador     */
/*  cero (1) · secreto de sesión (32, al final). Con ese secreto se    */
/*  regenera el flujo de Cifrix Core y se comprueba la etiqueta.       */
/*  Cifrix en sí no descifra nada: solo cifra.                         */
/*  El texto se escribe con el alfabeto propio de abajo; los archivos  */
/*  y carpetas salen como .cifrix binario con esa misma estructura.    */
/* ------------------------------------------------------------------ */

// Clave pública inicial: módulo en hexadecimal y exponente público.
// Al generar tu clave, la pública nueva pasa a ser la activa. Ninguna
// clave privada está en la web ni en este código: la tuya se descarga
// en un archivo y la guardas fuera.
const PUBLIC_MODULUS_HEX =
  'e58e4c6e34366d5aae1cb31cf209e2a9' +
  'd638130f553b1306b75b1a5d713cd194' +
  '94ffbcc9cbaa7acbec8625f07e13c6e3' +
  '63a515c2aa52d30ea68bac5569f5cfd7' +
  '5cdd44e56e26327957bc13eda66e8218' +
  'eddc5dd75ac095563a9be8bd2cbff78f' +
  '3d489324bae06b8d948832865c96d61c' +
  '85f44306d5e7dc995b2d80e2797435c8' +
  'c597cece691fe80f987fe1139f1c026c' +
  '406fbf63f077991fce1117547dfa6a5d' +
  '00ba89907323af06bd92806599b1489f' +
  '751aa0d48b1ba49fc486c79ddf36ef34' +
  '06facb2729196349d3a9a2c9e6f636da' +
  'b65ddbe653dd0e6df2bcff939cbade95' +
  '61a4c9598eb2ae7346d9c7b0b1e18d89' +
  '864fdd8c06bf0bbddfa0ec5fa4fa65f2' +
  '33178494f879934148a1669f9e427f24' +
  '897bbc6b095fc7cb5ca63cb751fa6f4b' +
  '550d7fe229a5c205bdd2b43bc9166a90' +
  '6af7e0bba87fdedf7aeabec3f735a9ce' +
  'f44850cc9fb2625dfa09e4771fa63710' +
  'e77d7aa00846f134eef4f24af94775dd' +
  'f7bc6699b0d60ebd16eff4121b559143' +
  '5d6a965c5cedd168165dcf0637e6da33';
const PUBLIC_EXPONENT = 65537n;

// Alfabeto propio de Cifrix: 64 símbolos propios, sin relleno.
const ALPHABET =
  'QWERTYUIOPASDFGHJKLZXCVBNMmnbvcxzlkjhgfdsapoiuytrewq0987654321§¶';

const KIND_TEXT = 1;
const KIND_FILE = 2;
const KIND_FOLDER = 3;

type Mode = 'texto' | 'archivo' | 'carpeta';

interface FolderItem {
  file: File;
  path: string;
}

interface DownloadResult {
  name: string;
  size: number;
  blob: Blob;
}

/* ---------------------------- Cifrix Core ---------------------------- */

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 65536) {
    crypto.getRandomValues(out.subarray(i, Math.min(i + 65536, length)));
  }
  return out;
}

function randomBelow(max: number): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0] % max;
}

function concatBytes(parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

// Interior: tipo · nombre · datos · relleno aleatorio hasta un tamaño
// redondeado con margen variable, para dar menos pistas con el tamaño.
function buildPlaintext(
  kind: number,
  name: string,
  data: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const nameBytes = new TextEncoder().encode(name);
  const headerLength = 1 + 2 + nameBytes.length + 4;
  const base = headerLength + data.length;
  const bucket = kind === KIND_TEXT ? 64 : 4096;
  const minPad = kind === KIND_TEXT ? 48 : 1024;
  const target =
    Math.ceil((base + minPad) / bucket) * bucket + randomBelow(4) * bucket;

  const plain = new Uint8Array(target);
  const view = new DataView(plain.buffer);
  plain[0] = kind;
  view.setUint16(1, nameBytes.length);
  plain.set(nameBytes, 3);
  view.setUint32(3 + nameBytes.length, data.length);
  plain.set(data, headerLength);
  plain.set(randomBytes(target - base), base);
  return plain;
}

/* --- protección del secreto de sesión con la clave pública fija --- */

// Exponenciación modular propia, con BigInt: elevar y reducir paso a
// paso, sin construir nunca el número completo sin reducir.
function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let factor = base % modulus;
  let remaining = exponent;
  while (remaining > 0n) {
    if (remaining & 1n) result = (result * factor) % modulus;
    remaining >>= 1n;
    if (remaining > 0n) factor = (factor * factor) % modulus;
  }
  return result;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

function bigIntToBytes(
  value: bigint,
  length: number,
): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(length);
  let remaining = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return out;
}

// El secreto de sesión, nuevo y aleatorio en cada cifrado, viaja al
// final de un bloque del tamaño del módulo: marca, relleno aleatorio
// sin ceros, un separador cero y el secreto. La marca inicial es
// menor que el primer byte del módulo, así el bloque siempre queda
// por debajo del módulo. Ese bloque se eleva al exponente público.
function protectSecret(
  secret: Uint8Array,
  modulusHex: string,
): Uint8Array<ArrayBuffer> {
  const modulus = BigInt(`0x${modulusHex}`);
  const length = modulusHex.length / 2;
  const block = randomBytes(length);
  for (let i = 1; i < length - secret.length - 1; i++) {
    if (block[i] === 0) block[i] = 1;
  }
  block[0] = 0x5c;
  block[length - secret.length - 1] = 0;
  block.set(secret, length - secret.length);
  return bigIntToBytes(
    modPow(bytesToBigInt(block), PUBLIC_EXPONENT, modulus),
    length,
  );
}

/* --- cifrado propio de los datos: muchas rondas no lineales --- */

const CORE_ROUNDS = 32;
const CORE_CONSTANTS = [
  0x6c8e9cf5, 0x3a7bd5e1, 0x94f2a6c8, 0x1d5b83f7,
  0xa94e2c6d, 0x57d1f0b3, 0xc3869a25, 0x2f6e4d91,
];
const CORE_MULTIPLIERS = [
  0x27d4eb2d, 0x165667b1, 0xd3a2646c, 0xfd7046c5,
  0xb55a4f09, 0x9fb21c65, 0x8f1bbcd5, 0x7a143595,
];

// Tabla de sustitución propia, generada con una mezcla no lineal.
const CORE_TABLE = (() => {
  const table = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    let x = ((i << 3) | (i >> 5)) & 0xff;
    x ^= 0xa6;
    x = Math.imul(x, 0x9d) & 0xff;
    x ^= x >> 4;
    x = Math.imul(x ^ 0x3c, 0xc7) & 0xff;
    x ^= (x << 2) & 0xff;
    table[i] = x & 0xff;
  }
  return table;
})();

function rotateLeft(value: number, bits: number): number {
  return ((value << bits) | (value >>> (32 - bits))) >>> 0;
}

// Mezcla propia de una palabra: pliegues y multiplicaciones impares.
function mixWord(value: number): number {
  let x = value >>> 0;
  x ^= x >>> 13;
  x = Math.imul(x, 0x27d4eb2d);
  x ^= x >>> 15;
  x = Math.imul(x, 0x165667b1);
  x ^= x >>> 12;
  return x >>> 0;
}

function substituteWord(value: number): number {
  return (
    CORE_TABLE[value & 0xff] |
    (CORE_TABLE[(value >>> 8) & 0xff] << 8) |
    (CORE_TABLE[(value >>> 16) & 0xff] << 16) |
    (CORE_TABLE[(value >>> 24) & 0xff] << 24)
  ) >>> 0;
}

function wordsFromBytes(
  bytes: Uint8Array,
  offset: number,
  count: number,
): Uint32Array {
  const words = new Uint32Array(count);
  for (let i = 0; i < count; i++) {
    let word = 0;
    for (let j = 0; j < 4; j++) {
      const index = offset + i * 4 + j;
      word |= (index < bytes.length ? bytes[index] : 0) << (j * 8);
    }
    words[i] = word >>> 0;
  }
  return words;
}

function bytesFromWords(words: Uint32Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(words.length * 4);
  words.forEach((word, i) => {
    out[i * 4] = word & 0xff;
    out[i * 4 + 1] = (word >>> 8) & 0xff;
    out[i * 4 + 2] = (word >>> 16) & 0xff;
    out[i * 4 + 3] = (word >>> 24) & 0xff;
  });
  return out;
}

// Expansión propia del secreto en palabras de ronda. El valor de
// dominio separa el flujo que cifra de la etiqueta de integridad.
function expandSecret(
  secretWords: Uint32Array,
  domain: number,
  rounds: number,
): Uint32Array {
  const state = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    state[i] = mixWord(secretWords[i] ^ CORE_CONSTANTS[i] ^ domain);
  }
  const expanded = new Uint32Array(rounds * 8);
  for (let i = 0; i < expanded.length; i++) {
    const slot = i & 7;
    let x = (state[slot] + CORE_CONSTANTS[(i >> 3) & 7] + i * 0x45d9) >>> 0;
    x ^= rotateLeft(state[(slot + 3) & 7], 5 + slot * 3);
    x = mixWord(x ^ domain);
    state[slot] = x;
    expanded[i] = x;
  }
  return expanded;
}

// Rondas propias sobre un estado de ocho palabras: cada palabra se
// mezcla con su palabra de ronda y con otra del estado, pasa por la
// sustitución no lineal cada pocas rondas y al final de cada ronda
// todas las palabras se cruzan entre sí, para difusión completa.
function diffuse(
  state: Uint32Array,
  roundWords: Uint32Array,
  startRound: number,
  rounds: number,
): void {
  for (let round = 0; round < rounds; round++) {
    const base = (startRound + round) * 8;
    for (let i = 0; i < 8; i++) {
      let x = (state[i] + roundWords[base + i]) >>> 0;
      x ^= rotateLeft(state[(i + 3) & 7], 5 + i * 3);
      x = Math.imul(x ^ (x >>> 12), CORE_MULTIPLIERS[i]);
      x ^= x >>> 15;
      if ((round & 3) === 3) x = substituteWord(x);
      state[i] = rotateLeft(x, ((i * 5 + round * 3) % 29) + 1);
    }
    let cross = state[0];
    for (let i = 1; i < 8; i++) cross ^= rotateLeft(state[i], i * 3 + 1);
    cross = mixWord((cross + CORE_CONSTANTS[round & 7]) >>> 0);
    for (let i = 0; i < 8; i++) {
      state[i] = Math.imul(
        state[i] ^ rotateLeft(cross, i * 4 + 1),
        CORE_MULTIPLIERS[(i + 3) & 7],
      ) >>> 0;
    }
  }
}

// Un bloque de flujo propio de 32 bytes para un contador dado.
function flowBlock(
  secretWords: Uint32Array,
  roundWords: Uint32Array,
  seedWords: Uint32Array,
  counter: number,
): Uint8Array<ArrayBuffer> {
  const state = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    state[i] = (secretWords[i] ^ seedWords[i & 3] ^ CORE_CONSTANTS[i]) >>> 0;
  }
  state[0] ^= counter >>> 0;
  state[1] ^= Math.floor(counter / 4294967296) >>> 0;
  state[4] = (state[4] + rotateLeft(counter >>> 0, 13)) >>> 0;
  state[5] ^= mixWord((counter ^ 0x51ed27) >>> 0);
  diffuse(state, roundWords, 0, CORE_ROUNDS);
  for (let i = 0; i < 8; i++) {
    state[i] = (state[i] ^ secretWords[(i + 5) & 7]) >>> 0;
  }
  return bytesFromWords(state);
}

/* --- etiqueta de integridad propia --- */

interface CoreTag {
  state: Uint32Array;
  roundWords: Uint32Array;
  blocks: number;
}

function startTag(secretWords: Uint32Array): CoreTag {
  const roundWords = expandSecret(secretWords, 0x74a91c3e, 96);
  const state = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    state[i] = mixWord(secretWords[(i + 2) & 7] ^ CORE_CONSTANTS[7 - i]);
  }
  diffuse(state, roundWords, 0, 8);
  return { state, roundWords, blocks: 0 };
}

function absorbTag(tag: CoreTag, bytes: Uint8Array): void {
  for (let offset = 0; offset < bytes.length; offset += 32) {
    const words = wordsFromBytes(bytes, offset, 8);
    for (let i = 0; i < 8; i++) {
      tag.state[i] = (tag.state[i] ^ words[i]) >>> 0;
      tag.state[(i + 1) & 7] =
        (tag.state[(i + 1) & 7] + rotateLeft(words[i], i * 2 + 3)) >>> 0;
    }
    diffuse(tag.state, tag.roundWords, 8 + ((tag.blocks * 6) % 64), 6);
    tag.blocks += 1;
  }
}

function finishTag(
  tag: CoreTag,
  totalLength: number,
): Uint8Array<ArrayBuffer> {
  tag.state[0] ^= totalLength >>> 0;
  tag.state[1] ^= Math.floor(totalLength / 4294967296) >>> 0;
  tag.state[2] = (tag.state[2] + 0xa5c39e71) >>> 0;
  diffuse(tag.state, tag.roundWords, 72, 16);
  return bytesFromWords(tag.state);
}

async function encryptBytes(
  kind: number,
  name: string,
  data: Uint8Array,
  modulusHex: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const plain = buildPlaintext(kind, name, data);

  // Secreto de sesión y semilla de bloque nuevos en cada cifrado.
  const secret = randomBytes(32);
  const blockSeed = randomBytes(16);
  const secretWords = wordsFromBytes(secret, 0, 8);
  const seedWords = wordsFromBytes(blockSeed, 0, 4);
  const roundWords = expandSecret(secretWords, 0x2c6f81d4, CORE_ROUNDS);

  const header = concatBytes([protectSecret(secret, modulusHex), blockSeed]);
  const tag = startTag(secretWords);
  absorbTag(tag, header);

  const cipher = new Uint8Array(plain.length);
  let counter = 0;
  for (let offset = 0; offset < plain.length; offset += 32) {
    const flow = flowBlock(secretWords, roundWords, seedWords, counter);
    counter += 1;
    const chunk = Math.min(32, plain.length - offset);
    for (let i = 0; i < chunk; i++) {
      cipher[offset + i] = plain[offset + i] ^ flow[i];
    }
    absorbTag(tag, cipher.subarray(offset, offset + chunk));
  }

  // Empieza por el secreto protegido: ningún texto ni marca delante.
  return concatBytes([
    header,
    cipher,
    finishTag(tag, header.length + cipher.length),
  ]);
}

function encodeWithAlphabet(bytes: Uint8Array): string {
  const out: string[] = [];
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const hasB = i + 1 < bytes.length;
    const hasC = i + 2 < bytes.length;
    const b = hasB ? bytes[i + 1] : 0;
    const c = hasC ? bytes[i + 2] : 0;
    out.push(ALPHABET[a >> 2]);
    out.push(ALPHABET[((a & 3) << 4) | (b >> 4)]);
    if (hasB) out.push(ALPHABET[((b & 15) << 2) | (c >> 6)]);
    if (hasC) out.push(ALPHABET[c & 63]);
  }
  return out.join('');
}

/* ------------- generación de tu par de claves Cifrix Core ------------- */
/*  Dos primos grandes nuevos, buscados en el navegador con criba y    */
/*  rondas propias de comprobación. De ellos salen el módulo público   */
/*  (384 bytes, como el inicial) y el exponente privado, que solo va   */
/*  en el archivo descargado. Sin ese exponente, abrir el bloque       */
/*  protegido es inviable aunque se conozca el código y la pública.    */

interface GeneratedKeyPair {
  modulusHex: string;
  privateExponentHex: string;
  prime1Hex: string;
  prime2Hex: string;
  fingerprint: string;
}

function waitTurn(): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, 0));
}

function bigIntToHex(value: bigint, byteLength: number): string {
  return value.toString(16).padStart(byteLength * 2, '0');
}

function isUsableModulusHex(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{768}$/i.test(value) &&
    parseInt(value.slice(0, 2), 16) > 0x5c
  );
}

// Huella corta de la clave pública, para reconocerla de un vistazo.
function fingerprintOfModulus(modulusHex: string): string {
  let state = 0x51ed270b;
  for (let i = 0; i < modulusHex.length; i += 8) {
    state = mixWord(
      (state ^ parseInt(modulusHex.slice(i, i + 8), 16)) >>> 0,
    );
  }
  const second = mixWord((state ^ 0xa5c39e71) >>> 0);
  const hex =
    state.toString(16).padStart(8, '0') +
    second.toString(16).padStart(8, '0');
  return hex.toUpperCase().replace(/(.{4})(?=.)/g, '$1 ');
}

function smallPrimes(limit: number): number[] {
  const sieve = new Uint8Array(limit + 1).fill(1);
  sieve[0] = 0;
  sieve[1] = 0;
  for (let i = 2; i * i <= limit; i++) {
    if (!sieve[i]) continue;
    for (let j = i * i; j <= limit; j += i) sieve[j] = 0;
  }
  const primes: number[] = [];
  for (let i = 2; i <= limit; i++) if (sieve[i]) primes.push(i);
  return primes;
}

const SIEVE_PRIMES = smallPrimes(2000);
const PRIMALITY_BASES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

// Comprobación de primalidad por rondas: un compuesto que pasa la
// criba casi siempre cae en la primera ronda; un primo las pasa todas.
async function passesPrimalityRounds(candidate: bigint): Promise<boolean> {
  const minusOne = candidate - 1n;
  let oddPart = minusOne;
  let halvings = 0;
  while ((oddPart & 1n) === 0n) {
    oddPart >>= 1n;
    halvings += 1;
  }
  for (let round = 0; round < PRIMALITY_BASES.length; round++) {
    let value = modPow(BigInt(PRIMALITY_BASES[round]), oddPart, candidate);
    if (value !== 1n && value !== minusOne) {
      let reachesMinusOne = false;
      for (let i = 1; i < halvings; i++) {
        value = (value * value) % candidate;
        if (value === minusOne) {
          reachesMinusOne = true;
          break;
        }
      }
      if (!reachesMinusOne) return false;
    }
    if (round % 3 === 2) await waitTurn();
  }
  return true;
}

// Un primo de 1536 bits: arranque aleatorio con los bits altos en un
// margen fijo (así el módulo siempre supera la marca del bloque
// protegido) y avance de dos en dos siguiendo los restos de la criba.
async function generatePrime(): Promise<bigint> {
  for (;;) {
    const bytes = randomBytes(192);
    bytes[0] = 0xc0 | (bytes[0] & 0x1f);
    bytes[191] |= 1;
    let candidate = bytesToBigInt(bytes);
    const residues = SIEVE_PRIMES.map(
      (prime) => Number(candidate % BigInt(prime)),
    );
    let tested = 0;
    for (let step = 0; step < 200000; step++) {
      if (residues.every((residue) => residue !== 0)) {
        tested += 1;
        if (tested % 6 === 0) await waitTurn();
        if (
          candidate % PUBLIC_EXPONENT !== 1n &&
          (await passesPrimalityRounds(candidate))
        ) {
          return candidate;
        }
      }
      candidate += 2n;
      for (let i = 0; i < SIEVE_PRIMES.length; i++) {
        residues[i] = (residues[i] + 2) % SIEVE_PRIMES[i];
      }
    }
  }
}

// Inverso modular por Euclides extendido, con BigInt.
function modInverse(value: bigint, modulus: bigint): bigint {
  let [oldR, r] = [value % modulus, modulus];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const quotient = oldR / r;
    [oldR, r] = [r, oldR - quotient * r];
    [oldS, s] = [s, oldS - quotient * s];
  }
  if (oldR !== 1n) throw new Error('sin inverso');
  return ((oldS % modulus) + modulus) % modulus;
}

async function generateKeyPair(): Promise<GeneratedKeyPair> {
  const prime1 = await generatePrime();
  let prime2 = await generatePrime();
  while (
    prime2 === prime1 ||
    (prime1 > prime2 ? prime1 - prime2 : prime2 - prime1) < 1n << 1400n
  ) {
    prime2 = await generatePrime();
  }

  const modulus = prime1 * prime2;
  const phi = (prime1 - 1n) * (prime2 - 1n);
  const privateExponent = modInverse(PUBLIC_EXPONENT, phi);
  if ((PUBLIC_EXPONENT * privateExponent) % phi !== 1n) {
    throw new Error('par no válido');
  }

  // Prueba de ida y vuelta antes de entregar nada.
  const probe = bytesToBigInt(randomBytes(32)) + 2n;
  const opened = modPow(
    modPow(probe, PUBLIC_EXPONENT, modulus),
    privateExponent,
    modulus,
  );
  if (opened !== probe) throw new Error('par no válido');

  const modulusHex = bigIntToHex(modulus, 384);
  if (!isUsableModulusHex(modulusHex)) throw new Error('par no válido');
  return {
    modulusHex,
    privateExponentHex: bigIntToHex(privateExponent, 384),
    prime1Hex: bigIntToHex(prime1, 192),
    prime2Hex: bigIntToHex(prime2, 192),
    fingerprint: fingerprintOfModulus(modulusHex),
  };
}

function wrapHex(hex: string): string {
  return hex.replace(/(.{64})(?=.)/g, '$1\n');
}

// El archivo de la clave privada: todo lo necesario para descifrar
// fuera de Cifrix, y nada de esto se queda en la web.
function privateKeyFileText(pair: GeneratedKeyPair): string {
  return [
    'CIFRIX — CLAVE PRIVADA',
    '',
    'Guarda este archivo fuera de Cifrix y no lo compartas.',
    'Sin él no se puede descifrar lo cifrado con esta clave.',
    'Cifrix no guarda copia: si lo pierdes, no hay forma de recuperarlo.',
    '',
    `huella de la clave pública: ${pair.fingerprint}`,
    `exponente público: ${PUBLIC_EXPONENT.toString()}`,
    '',
    'módulo (clave pública):',
    wrapHex(pair.modulusHex),
    '',
    'exponente privado:',
    wrapHex(pair.privateExponentHex),
    '',
    'primo 1:',
    wrapHex(pair.prime1Hex),
    '',
    'primo 2:',
    wrapHex(pair.prime2Hex),
    '',
  ].join('\n');
}

/* -------- guardado de la clave pública (nunca la privada) -------- */

const PUBLIC_KEY_COLLECTION = 'clave_publica_cifrix';

interface SavedPublicKey {
  id: string;
  modulusHex: string;
}

async function loadSavedPublicKey(): Promise<SavedPublicKey | null> {
  const response = await fetch("actions", {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      action: 'records.list',
      args: { collection: PUBLIC_KEY_COLLECTION, limit: 100 },
    }),
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok || !payload || payload.error) {
    throw new Error('no se ha podido leer la clave guardada');
  }
  const records = Array.isArray(payload.data?.records)
    ? payload.data.records
    : [];
  const usable = records
    .filter((record: any) => isUsableModulusHex(record?.value?.modulusHex))
    .sort((a: any, b: any) =>
      String(b.updated_at ?? '').localeCompare(String(a.updated_at ?? '')),
    );
  if (usable.length === 0) return null;
  return { id: usable[0].id, modulusHex: usable[0].value.modulusHex };
}

async function savePublicKey(
  modulusHex: string,
  knownId: string | null,
): Promise<string> {
  const value = {
    modulusHex,
    exponent: Number(PUBLIC_EXPONENT),
    fingerprint: fingerprintOfModulus(modulusHex),
  };
  let id = knownId;
  if (!id) {
    const existing = await loadSavedPublicKey().catch(() => null);
    id = existing?.id ?? null;
  }
  const response = await fetch("actions", {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(
      id
        ? {
            action: 'records.replace',
            args: { collection: PUBLIC_KEY_COLLECTION, id, value },
          }
        : {
            action: 'records.create',
            args: { collection: PUBLIC_KEY_COLLECTION, value },
          },
    ),
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok || !payload || payload.error) {
    throw new Error('no se ha podido guardar la clave pública');
  }
  return payload.data?.id ?? id ?? '';
}

// Carpeta: número de archivos · por cada uno, ruta y contenido.
async function buildArchive(items: FolderItem[]): Promise<Uint8Array> {
  const sorted = [...items].sort((a, b) => a.path.localeCompare(b.path));
  const encoder = new TextEncoder();
  const paths = sorted.map((item) => encoder.encode(item.path));
  let total = 4;
  sorted.forEach((item, i) => {
    total += 2 + paths[i].length + 4 + item.file.size;
  });

  const archive = new Uint8Array(total);
  const view = new DataView(archive.buffer);
  view.setUint32(0, sorted.length);
  let offset = 4;
  for (let i = 0; i < sorted.length; i++) {
    view.setUint16(offset, paths[i].length);
    offset += 2;
    archive.set(paths[i], offset);
    offset += paths[i].length;
    view.setUint32(offset, sorted[i].file.size);
    offset += 4;
    archive.set(new Uint8Array(await sorted[i].file.arrayBuffer()), offset);
    offset += sorted[i].file.size;
  }
  return archive;
}

/* ------------------------------ utilidades ------------------------------ */

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let value = bytes;
  let unit = 'B';
  for (const next of units) {
    if (value < 1024) break;
    value /= 1024;
    unit = next;
  }
  return `${value.toLocaleString('es-ES', {
    maximumFractionDigits: value >= 100 ? 0 : 1,
  })} ${unit}`;
}

function downloadBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 4000);
}

async function collectDropped(
  entry: any,
  prefix: string,
  out: FolderItem[],
): Promise<void> {
  if (entry.isFile) {
    const file = await new Promise<File>((resolve, reject) =>
      entry.file(resolve, reject),
    );
    out.push({ file, path: prefix + file.name });
    return;
  }
  if (entry.isDirectory) {
    const reader = entry.createReader();
    for (;;) {
      const batch = await new Promise<any[]>((resolve, reject) =>
        reader.readEntries(resolve, reject),
      );
      if (batch.length === 0) break;
      for (const child of batch) {
        await collectDropped(child, `${prefix}${entry.name}/`, out);
      }
    }
  }
}

/* -------------------------------- logo -------------------------------- */

// El mismo dibujo en la página y en el favicon, marco incluido.
const LOGO_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">' +
  '<rect x="3" y="3" width="58" height="58" rx="18" fill="#101216" stroke="#596273" stroke-width="3"/>' +
  '<path d="M42.5 21.5 A14.5 14.5 0 1 0 42.5 42.5" fill="none" stroke="#eef1f5" stroke-width="5.5" stroke-linecap="round"/>' +
  '<circle cx="39" cy="32" r="3.6" fill="#8ab4ff"/>' +
  '</svg>';

function Logo() {
  return (
    <svg viewBox="0 0 64 64" className="cx-logo" aria-hidden="true">
      <rect
        x="3"
        y="3"
        width="58"
        height="58"
        rx="18"
        fill="#101216"
        stroke="#596273"
        strokeWidth="3"
      />
      <path
        d="M42.5 21.5 A14.5 14.5 0 1 0 42.5 42.5"
        fill="none"
        stroke="#eef1f5"
        strokeWidth="5.5"
        strokeLinecap="round"
      />
      <circle cx="39" cy="32" r="3.6" fill="#8ab4ff" />
    </svg>
  );
}

/* --------------------------------- app --------------------------------- */

const TABS: { mode: Mode; label: string; Icon: typeof Type }[] = [
  { mode: 'texto', label: 'Texto', Icon: Type },
  { mode: 'archivo', label: 'Archivo', Icon: FileIcon },
  { mode: 'carpeta', label: 'Carpeta', Icon: Folder },
];

export default function App() {
  const [mode, setMode] = useState<Mode>('texto');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [copied, setCopied] = useState(false);

  const [text, setText] = useState('');
  const [textResult, setTextResult] = useState('');

  const [file, setFile] = useState<File | null>(null);
  const [fileResult, setFileResult] = useState<DownloadResult | null>(null);

  const [folderItems, setFolderItems] = useState<FolderItem[]>([]);
  const [folderResult, setFolderResult] = useState<DownloadResult | null>(null);

  const [activeModulusHex, setActiveModulusHex] = useState(PUBLIC_MODULUS_HEX);
  const [hasGeneratedKey, setHasGeneratedKey] = useState(false);
  const [savedKeyId, setSavedKeyId] = useState<string | null>(null);
  const [generatingKey, setGeneratingKey] = useState(false);
  const [confirmRegenerate, setConfirmRegenerate] = useState(false);
  const [keyNotice, setKeyNotice] = useState<string | null>(null);
  const [keyError, setKeyError] = useState<string | null>(null);

  const resultRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.title = 'Cifrix — Solo cifra';
    const link = document.createElement('link');
    link.rel = 'icon';
    link.type = 'image/svg+xml';
    link.href = `data:image/svg+xml,${encodeURIComponent(LOGO_SVG)}`;
    document.head.appendChild(link);
    return () => link.remove();
  }, []);

  // Al abrir, la clave pública generada antes vuelve a ser la activa.
  useEffect(() => {
    let cancelled = false;
    loadSavedPublicKey()
      .then((saved) => {
        if (cancelled || !saved) return;
        setActiveModulusHex(saved.modulusHex.toLowerCase());
        setSavedKeyId(saved.id);
        setHasGeneratedKey(true);
      })
      .catch(() => {
        // Sin clave guardada accesible se sigue con la inicial.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const folderName =
    folderItems.length > 0 && folderItems[0].path.includes('/')
      ? folderItems[0].path.split('/')[0]
      : 'carpeta';
  const folderSize = folderItems.reduce((sum, item) => sum + item.file.size, 0);

  const hasContent =
    mode === 'texto'
      ? text.length > 0 || textResult.length > 0
      : mode === 'archivo'
        ? file !== null || fileResult !== null
        : folderItems.length > 0 || folderResult !== null;

  function switchMode(next: Mode) {
    setMode(next);
    setError(null);
    setDragging(false);
  }

  function clearCurrent() {
    setError(null);
    if (mode === 'texto') {
      setText('');
      setTextResult('');
      setCopied(false);
    } else if (mode === 'archivo') {
      setFile(null);
      setFileResult(null);
    } else {
      setFolderItems([]);
      setFolderResult(null);
    }
  }

  function chooseFile(next: File | null) {
    setFile(next);
    setFileResult(null);
    setError(null);
  }

  function chooseFolder(items: FolderItem[]) {
    setFolderItems(items);
    setFolderResult(null);
    setError(null);
  }

  async function handleFolderDrop(event: React.DragEvent) {
    const entries = Array.from(event.dataTransfer.items)
      .map((item) => (item as any).webkitGetAsEntry?.())
      .filter(Boolean);
    if (entries.length === 0) {
      chooseFolder(
        Array.from(event.dataTransfer.files).map((dropped) => ({
          file: dropped,
          path: dropped.name,
        })),
      );
      return;
    }
    const collected: FolderItem[] = [];
    for (const entry of entries) {
      await collectDropped(entry, '', collected);
    }
    chooseFolder(collected);
  }

  async function encryptCurrent() {
    if (busy) return;
    if (!window.isSecureContext || !crypto?.getRandomValues) {
      setError('Este navegador no permite cifrar aquí. Ábrelo con HTTPS.');
      return;
    }
    if (mode === 'texto' && text.length === 0) {
      setError('Escribe el texto que quieres cifrar.');
      return;
    }
    if (mode === 'archivo' && !file) {
      setError('Selecciona el archivo que quieres cifrar.');
      return;
    }
    if (mode === 'carpeta' && folderItems.length === 0) {
      setError('Selecciona la carpeta que quieres cifrar.');
      return;
    }

    setBusy(true);
    setError(null);
    setCopied(false);
    try {
      if (mode === 'texto') {
        const sealed = await encryptBytes(
          KIND_TEXT,
          '',
          new TextEncoder().encode(text),
          activeModulusHex,
        );
        setTextResult(encodeWithAlphabet(sealed));
      } else if (mode === 'archivo' && file) {
        const sealed = await encryptBytes(
          KIND_FILE,
          file.name,
          new Uint8Array(await file.arrayBuffer()),
          activeModulusHex,
        );
        const blob = new Blob([sealed], { type: 'application/octet-stream' });
        const result = { name: `${file.name}.cifrix`, size: blob.size, blob };
        setFileResult(result);
        downloadBlob(result.blob, result.name);
      } else if (mode === 'carpeta') {
        const archive = await buildArchive(folderItems);
        const sealed = await encryptBytes(
          KIND_FOLDER,
          folderName,
          archive,
          activeModulusHex,
        );
        const blob = new Blob([sealed], { type: 'application/octet-stream' });
        const result = { name: `${folderName}.cifrix`, size: blob.size, blob };
        setFolderResult(result);
        downloadBlob(result.blob, result.name);
      }
    } catch {
      setError('No se ha podido cifrar. Inténtalo de nuevo.');
    } finally {
      setBusy(false);
    }
  }

  function copyResult() {
    const area = resultRef.current;
    if (!area) return;
    area.focus();
    area.select();
    const done = document.execCommand('copy');
    setCopied(done);
    if (done) window.setTimeout(() => setCopied(false), 2000);
  }

  async function generatePrivateKey() {
    if (generatingKey || busy) return;
    if (!window.isSecureContext || !crypto?.getRandomValues) {
      setKeyError('Este navegador no permite generar la clave aquí. Ábrelo con HTTPS.');
      return;
    }
    setConfirmRegenerate(false);
    setGeneratingKey(true);
    setKeyError(null);
    setKeyNotice(null);
    setError(null);
    // Un respiro para que se vea el estado «generando» antes de buscar primos.
    await new Promise((resolve) => window.setTimeout(resolve, 60));
    try {
      const pair = await generateKeyPair();
      downloadBlob(
        new Blob([privateKeyFileText(pair)], {
          type: 'text/plain;charset=utf-8',
        }),
        'cifrix-clave-privada.txt',
      );
      setActiveModulusHex(pair.modulusHex);
      setHasGeneratedKey(true);
      setTextResult('');
      setFileResult(null);
      setFolderResult(null);
      setCopied(false);
      try {
        const id = await savePublicKey(pair.modulusHex, savedKeyId);
        if (id) setSavedKeyId(id);
        setKeyNotice(
          'Clave privada descargada. Guárdala fuera de Cifrix: aquí no queda copia.',
        );
      } catch {
        setKeyNotice(
          'Clave privada descargada. Guárdala fuera de Cifrix. La pública no se ha podido guardar para la próxima visita, pero queda activa ahora.',
        );
      }
    } catch {
      setKeyError('No se ha podido generar la clave. Inténtalo de nuevo.');
    } finally {
      setGeneratingKey(false);
    }
  }

  function handleGenerateClick() {
    if (generatingKey || busy) return;
    if (hasGeneratedKey && !confirmRegenerate) {
      setConfirmRegenerate(true);
      setKeyNotice(null);
      setKeyError(null);
      return;
    }
    void generatePrivateKey();
  }

  const activeFingerprint = hasGeneratedKey
    ? fingerprintOfModulus(activeModulusHex)
    : '';
  const downloadResult = mode === 'archivo' ? fileResult : folderResult;

  return (
    <div
      data-safe-area-inset-root="true"
      className="cx-root"
      style={{
        boxSizing: 'border-box',
        paddingTop: 'var(--safe-area-inset-top)',
      }}
    >
      <style>{CSS}</style>

      <div className="cx-wrap">
        <header className="cx-header">
          <div className="cx-brand">
            <Logo />
            <span className="cx-name">Cifrix</span>
          </div>
          <span className="cx-chip">SOLO CIFRA</span>
        </header>

        <h1 className="cx-sr">
          {mode === 'texto'
            ? 'Cifrar texto'
            : mode === 'archivo'
              ? 'Cifrar archivo'
              : 'Cifrar carpeta'}
        </h1>

        <nav className="cx-tabs" aria-label="Qué cifrar">
          {TABS.map(({ mode: tabMode, label, Icon }) => (
            <button
              key={tabMode}
              type="button"
              className={`cx-tab${mode === tabMode ? ' cx-tab-active' : ''}`}
              aria-pressed={mode === tabMode}
              onClick={() => switchMode(tabMode)}
            >
              <Icon size={17} strokeWidth={2} aria-hidden="true" />
              {label}
            </button>
          ))}
        </nav>

        <section className="cx-keybar" aria-label="Tu clave">
          <div className="cx-key-status">
            <span className="cx-tile cx-tile-accent">
              <KeyRound size={20} aria-hidden="true" />
            </span>
            <span className="cx-selected-text">
              <span className="cx-selected-name">
                {generatingKey
                  ? 'Generando tu clave…'
                  : hasGeneratedKey
                    ? 'Clave lista'
                    : 'Tu clave privada'}
              </span>
              <span className="cx-selected-meta">
                {generatingKey
                  ? 'Puede tardar unos segundos.'
                  : hasGeneratedKey
                    ? `Huella ${activeFingerprint}`
                    : 'La genera esta web y se descarga para guardarla fuera.'}
              </span>
            </span>
          </div>
          <button
            type="button"
            className="cx-generate"
            onClick={handleGenerateClick}
            disabled={generatingKey || busy}
          >
            {generatingKey ? (
              <Loader2 size={17} className="cx-spin" aria-hidden="true" />
            ) : (
              <KeyRound size={17} aria-hidden="true" />
            )}
            {generatingKey
              ? 'Generando…'
              : hasGeneratedKey
                ? 'Generar otra clave'
                : 'Generar mi clave privada'}
          </button>

          {confirmRegenerate && !generatingKey && (
            <div className="cx-key-warning cx-anim" role="alert">
              <p>
                <AlertCircle size={16} aria-hidden="true" />
                <span>
                  Si generas otra, la nueva pasará a ser la activa. Lo
                  cifrado con la anterior seguirá necesitando la clave
                  privada anterior.
                </span>
              </p>
              <div className="cx-key-warning-actions">
                <button
                  type="button"
                  className="cx-generate cx-generate-small"
                  onClick={() => void generatePrivateKey()}
                  disabled={busy}
                >
                  <KeyRound size={16} aria-hidden="true" />
                  Generar otra
                </button>
                <button
                  type="button"
                  className="cx-change"
                  onClick={() => setConfirmRegenerate(false)}
                >
                  Cancelar
                </button>
              </div>
            </div>
          )}

          {keyNotice && (
            <p className="cx-key-notice cx-anim" role="status">
              <Check size={16} aria-hidden="true" />
              <span>{keyNotice}</span>
            </p>
          )}
          {keyError && (
            <p className="cx-error cx-key-error" role="alert">
              <AlertCircle size={16} aria-hidden="true" />
              {keyError}
            </p>
          )}
        </section>

        <main className="cx-panel">
          <div key={mode} className="cx-anim">
            <div className="cx-label-row">
              <label className="cx-label" htmlFor="cx-original">
                Original
              </label>
              <span className="cx-meta">
                {mode === 'texto' &&
                  `${text.length.toLocaleString('es-ES')} ${
                    text.length === 1 ? 'carácter' : 'caracteres'
                  }`}
                {mode === 'archivo' && file && formatBytes(file.size)}
                {mode === 'carpeta' &&
                  folderItems.length > 0 &&
                  `${folderItems.length.toLocaleString('es-ES')} ${
                    folderItems.length === 1 ? 'archivo' : 'archivos'
                  } · ${formatBytes(folderSize)}`}
              </span>
            </div>

            {mode === 'texto' && (
              <textarea
                id="cx-original"
                className="cx-area cx-area-original"
                value={text}
                placeholder="Escribe o pega el texto…"
                onChange={(event) => {
                  setText(event.target.value);
                  if (textResult) setTextResult('');
                  setCopied(false);
                  setError(null);
                }}
              />
            )}

            {mode === 'archivo' && (
              <div
                className={`cx-drop${dragging ? ' cx-drop-active' : ''}`}
                onDragOver={(event) => {
                  event.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(event) => {
                  event.preventDefault();
                  setDragging(false);
                  chooseFile(event.dataTransfer.files[0] ?? null);
                }}
              >
                {file ? (
                  <div className="cx-selected">
                    <span className="cx-tile">
                      <FileIcon size={20} aria-hidden="true" />
                    </span>
                    <span className="cx-selected-text">
                      <span className="cx-selected-name">{file.name}</span>
                      <span className="cx-selected-meta">
                        {formatBytes(file.size)}
                      </span>
                    </span>
                    <button
                      type="button"
                      className="cx-change"
                      onClick={() => fileInputRef.current?.click()}
                    >
                      Cambiar
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    className="cx-drop-button"
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <Upload size={22} aria-hidden="true" />
                    <span className="cx-drop-title">Selecciona un archivo</span>
                    <span className="cx-drop-hint">o arrástralo aquí</span>
                  </button>
                )}
              </div>
            )}

            {mode === 'carpeta' && (
              <div
                className={`cx-drop${dragging ? ' cx-drop-active' : ''}`}
                onDragOver={(event) => {
                  event.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(event) => {
                  event.preventDefault();
                  setDragging(false);
                  void handleFolderDrop(event);
                }}
              >
                {folderItems.length > 0 ? (
                  <div className="cx-folder">
                    <div className="cx-selected">
                      <span className="cx-tile">
                        <Folder size={20} aria-hidden="true" />
                      </span>
                      <span className="cx-selected-text">
                        <span className="cx-selected-name">{folderName}</span>
                        <span className="cx-selected-meta">
                          {folderItems.length.toLocaleString('es-ES')}{' '}
                          {folderItems.length === 1 ? 'archivo' : 'archivos'} ·{' '}
                          {formatBytes(folderSize)}
                        </span>
                      </span>
                      <button
                        type="button"
                        className="cx-change"
                        onClick={() => folderInputRef.current?.click()}
                      >
                        Cambiar
                      </button>
                    </div>
                    <ul className="cx-file-list">
                      {folderItems.map((item) => (
                        <li key={item.path} className="cx-file-row">
                          {item.path}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : (
                  <button
                    type="button"
                    className="cx-drop-button"
                    onClick={() => folderInputRef.current?.click()}
                  >
                    <Upload size={22} aria-hidden="true" />
                    <span className="cx-drop-title">Selecciona una carpeta</span>
                    <span className="cx-drop-hint">o arrástrala aquí</span>
                  </button>
                )}
              </div>
            )}

            <input
              ref={fileInputRef}
              type="file"
              className="cx-hidden-input"
              aria-label="Selecciona un archivo"
              onChange={(event) => {
                chooseFile(event.target.files?.[0] ?? null);
                event.target.value = '';
              }}
            />
            <input
              ref={(node) => {
                folderInputRef.current = node;
                node?.setAttribute('webkitdirectory', '');
                node?.setAttribute('directory', '');
              }}
              type="file"
              multiple
              className="cx-hidden-input"
              aria-label="Selecciona una carpeta"
              onChange={(event) => {
                chooseFolder(
                  Array.from(event.target.files ?? []).map((chosen) => ({
                    file: chosen,
                    path: chosen.webkitRelativePath || chosen.name,
                  })),
                );
                event.target.value = '';
              }}
            />

            {error && (
              <p className="cx-error" role="alert">
                <AlertCircle size={16} aria-hidden="true" />
                {error}
              </p>
            )}

            <div className="cx-actions">
              <button
                type="button"
                className="cx-encrypt"
                onClick={() => void encryptCurrent()}
                disabled={busy || generatingKey}
              >
                {busy ? (
                  <Loader2 size={18} className="cx-spin" aria-hidden="true" />
                ) : (
                  <Lock size={18} aria-hidden="true" />
                )}
                {busy ? 'Cifrando…' : 'Cifrar'}
              </button>
              {hasContent && (
                <button
                  type="button"
                  className="cx-clear"
                  onClick={clearCurrent}
                  disabled={busy}
                >
                  <Eraser size={16} aria-hidden="true" />
                  Limpiar
                </button>
              )}
            </div>

            <div className="cx-label-row">
              <label className="cx-label" htmlFor="cx-result">
                Resultado
              </label>
              {mode === 'texto' && textResult && (
                <button type="button" className="cx-copy" onClick={copyResult}>
                  {copied ? (
                    <Check size={15} aria-hidden="true" />
                  ) : (
                    <Copy size={15} aria-hidden="true" />
                  )}
                  {copied ? 'Copiado' : 'Copiar'}
                </button>
              )}
              {mode === 'texto' && !textResult && <span className="cx-meta" />}
              {mode !== 'texto' && downloadResult && (
                <span className="cx-meta">{formatBytes(downloadResult.size)}</span>
              )}
            </div>

            {mode === 'texto' ? (
              <textarea
                id="cx-result"
                ref={resultRef}
                className="cx-area cx-area-result"
                value={textResult}
                readOnly
                placeholder="El texto cifrado aparecerá aquí."
                aria-label="Resultado"
              />
            ) : downloadResult ? (
              <div className="cx-result-card cx-anim">
                <span className="cx-tile cx-tile-accent">
                  <Lock size={20} aria-hidden="true" />
                </span>
                <span className="cx-selected-text">
                  <span className="cx-selected-name">{downloadResult.name}</span>
                  <span className="cx-selected-meta">
                    {formatBytes(downloadResult.size)}
                  </span>
                </span>
                <button
                  type="button"
                  className="cx-download"
                  onClick={() =>
                    downloadBlob(downloadResult.blob, downloadResult.name)
                  }
                >
                  <Download size={16} aria-hidden="true" />
                  Descargar
                </button>
              </div>
            ) : (
              <div className="cx-result-empty" id="cx-result">
                Todavía sin resultado.
              </div>
            )}
          </div>
        </main>

        <footer className="cx-footer">
          Cifrix Core · solo cifra
        </footer>
      </div>
    </div>
  );
}

/* ------------------------------- estilos ------------------------------- */

const CSS = `
.cx-root {
  min-height: 100dvh;
  background: radial-gradient(900px 520px at 50% -12%, #14181f 0%, #090a0c 62%);
  color: #eceef1;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  letter-spacing: -0.01em;
  color-scheme: dark;
}
.cx-root *, .cx-root *::before, .cx-root *::after { box-sizing: border-box; }
.cx-root ::selection { background: rgba(138, 180, 255, 0.32); }
.cx-root textarea, .cx-root .cx-file-list {
  scrollbar-width: thin;
  scrollbar-color: #2c313b transparent;
}
.cx-root textarea::-webkit-scrollbar, .cx-root .cx-file-list::-webkit-scrollbar {
  width: 8px; height: 8px;
}
.cx-root textarea::-webkit-scrollbar-track,
.cx-root .cx-file-list::-webkit-scrollbar-track { background: transparent; }
.cx-root textarea::-webkit-scrollbar-thumb,
.cx-root .cx-file-list::-webkit-scrollbar-thumb {
  background: #2c313b; border-radius: 8px; border: 2px solid #0b0d10;
}
.cx-root textarea::-webkit-scrollbar-thumb:hover,
.cx-root .cx-file-list::-webkit-scrollbar-thumb:hover { background: #3a414e; }

.cx-sr {
  position: absolute; width: 1px; height: 1px; overflow: hidden;
  clip: rect(0 0 0 0); white-space: nowrap;
}
.cx-wrap {
  max-width: 880px; margin: 0 auto; padding: 30px 20px 34px;
  display: flex; flex-direction: column;
}
.cx-header {
  display: flex; align-items: center; justify-content: space-between;
  gap: 16px; margin-bottom: 22px;
}
.cx-brand { display: flex; align-items: center; gap: 14px; min-width: 0; }
.cx-logo { width: 54px; height: 54px; flex: none; display: block; }
.cx-name { font-size: 26px; font-weight: 650; letter-spacing: -0.02em; }
.cx-chip {
  flex: none; padding: 7px 11px; border: 1px solid #2c333f; border-radius: 11px;
  corner-shape: squircle; color: #aeb8c6; background: #101216;
  font-size: 10.5px; font-weight: 650; letter-spacing: 0.16em;
}

.cx-tabs {
  display: grid; grid-template-columns: repeat(3, 1fr); gap: 4px;
  padding: 4px; background: #101216; border: 1px solid #23262e;
  border-radius: 22px; corner-shape: squircle;
}
.cx-tab {
  display: flex; align-items: center; justify-content: center; gap: 8px;
  padding: 11px 6px; border: 1px solid transparent; border-radius: 17px;
  corner-shape: squircle; background: transparent; color: #9aa1ad;
  font: inherit; font-size: 14.5px; font-weight: 550; cursor: pointer;
  transition: background 160ms ease, color 160ms ease, border-color 160ms ease;
}
.cx-tab:hover { color: #d6dbe3; }
.cx-tab-active { background: #1d2129; border-color: #2e343f; color: #f2f4f7; }
.cx-tab:focus-visible, .cx-encrypt:focus-visible, .cx-clear:focus-visible,
.cx-copy:focus-visible, .cx-change:focus-visible, .cx-download:focus-visible,
.cx-drop-button:focus-visible {
  outline: 2px solid rgba(138, 180, 255, 0.75); outline-offset: 2px;
}

.cx-keybar {
  margin-top: 14px; padding: 18px; display: flex; flex-wrap: wrap;
  align-items: center; gap: 14px 18px; background: #101216;
  border: 1px solid #23262e; border-radius: 26px; corner-shape: squircle;
}
.cx-key-status {
  flex: 1 1 240px; display: flex; align-items: center; gap: 14px;
  min-width: 0;
}
.cx-generate {
  flex: none; display: inline-flex; align-items: center;
  justify-content: center; gap: 9px; padding: 13px 20px; border: 0;
  border-radius: 16px; corner-shape: squircle; background: #eef1f5;
  color: #0b0c0f; font: inherit; font-size: 14.5px; font-weight: 650;
  cursor: pointer;
  transition: background 160ms ease, transform 120ms ease, opacity 160ms ease;
}
.cx-generate:hover:not(:disabled) { background: #ffffff; }
.cx-generate:active:not(:disabled) { transform: scale(0.99); }
.cx-generate:disabled { opacity: 0.65; cursor: default; }
.cx-generate:focus-visible {
  outline: 2px solid rgba(138, 180, 255, 0.75); outline-offset: 2px;
}
.cx-generate-small { padding: 10px 16px; font-size: 14px; }
.cx-key-warning, .cx-key-notice, .cx-key-error { flex: 1 1 100%; }
.cx-key-warning {
  padding: 14px; border: 1px solid rgba(240, 200, 140, 0.3);
  border-radius: 18px; corner-shape: squircle;
  background: rgba(240, 200, 120, 0.06);
}
.cx-key-warning p {
  display: flex; gap: 9px; margin: 0; color: #e8d5ae;
  font-size: 14px; line-height: 1.5;
}
.cx-key-warning p svg { flex: none; margin-top: 2px; }
.cx-key-warning-actions {
  display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px;
}
.cx-key-notice {
  display: flex; align-items: center; gap: 9px; margin: 0;
  padding: 12px 14px; border: 1px solid rgba(140, 220, 170, 0.26);
  border-radius: 16px; corner-shape: squircle;
  background: rgba(120, 220, 160, 0.06); color: #a9dfc0;
  font-size: 14px; line-height: 1.5;
}
.cx-key-notice svg { flex: none; }
.cx-key-error { margin-top: 0; }

.cx-panel {
  margin-top: 14px; padding: 26px; background: #101216;
  border: 1px solid #23262e; border-radius: 30px; corner-shape: squircle;
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.35);
}
.cx-anim { animation: cx-in 220ms ease both; }
@keyframes cx-in {
  from { opacity: 0; transform: translateY(5px); }
  to { opacity: 1; transform: translateY(0); }
}
.cx-label-row {
  display: flex; align-items: center; justify-content: space-between;
  gap: 12px; min-height: 30px; margin-bottom: 8px;
}
.cx-label { font-size: 13px; font-weight: 600; color: #c9ced8; }
.cx-meta { font-size: 12.5px; color: #7d8593; font-variant-numeric: tabular-nums; }

.cx-area {
  display: block; width: 100%; padding: 16px 17px; resize: vertical;
  background: #0b0d10; border: 1px solid #242932; border-radius: 20px;
  corner-shape: squircle; color: #eceef1; font: inherit; font-size: 15.5px;
  line-height: 1.55; outline: none;
  transition: border-color 160ms ease, box-shadow 160ms ease;
}
.cx-area::placeholder { color: #5f6673; }
.cx-area:focus {
  border-color: #46536b; box-shadow: 0 0 0 3px rgba(138, 180, 255, 0.14);
}
.cx-area-original { min-height: 168px; }
.cx-area-result {
  min-height: 150px; color: #d7dde8; font-size: 13px; line-height: 1.7;
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  word-break: break-all; overflow-wrap: anywhere;
}

.cx-drop {
  min-height: 168px; display: flex; background: #0b0d10;
  border: 1.5px dashed #2b313c; border-radius: 20px; corner-shape: squircle;
  transition: border-color 160ms ease, background 160ms ease;
}
.cx-drop:hover { border-color: #3a4353; }
.cx-drop-active { border-color: #8ab4ff; background: rgba(138, 180, 255, 0.06); }
.cx-drop-button {
  flex: 1; display: flex; flex-direction: column; align-items: center;
  justify-content: center; gap: 7px; padding: 28px 18px; border: 0;
  border-radius: 20px; corner-shape: squircle; background: transparent;
  color: #9aa1ad; font: inherit; cursor: pointer;
  transition: color 160ms ease;
}
.cx-drop-button:hover { color: #c9ced8; }
.cx-drop-title { font-size: 15px; font-weight: 600; color: #d6dbe3; }
.cx-drop-hint { font-size: 13px; color: #7d8593; }

.cx-selected {
  flex: 1; display: flex; align-items: center; gap: 14px;
  padding: 18px; min-width: 0;
}
.cx-tile {
  flex: none; width: 46px; height: 46px; display: flex; align-items: center;
  justify-content: center; background: #171b22; border: 1px solid #2a303b;
  border-radius: 15px; corner-shape: squircle; color: #c9ced8;
}
.cx-tile-accent { color: #8ab4ff; border-color: #33415c; background: rgba(138, 180, 255, 0.08); }
.cx-selected-text {
  flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 3px;
}
.cx-selected-name {
  font-size: 14.5px; font-weight: 600; color: #e6e9ee;
  overflow-wrap: anywhere;
}
.cx-selected-meta { font-size: 12.5px; color: #7d8593; }
.cx-change, .cx-copy {
  flex: none; display: inline-flex; align-items: center; gap: 6px;
  padding: 8px 12px; border: 1px solid #2a303b; border-radius: 12px;
  corner-shape: squircle; background: #14171d; color: #c9ced8;
  font: inherit; font-size: 13px; font-weight: 550; cursor: pointer;
  transition: border-color 160ms ease, color 160ms ease, background 160ms ease;
}
.cx-change:hover, .cx-copy:hover { border-color: #3d4656; color: #f2f4f7; }

.cx-folder { flex: 1; display: flex; flex-direction: column; min-width: 0; }
.cx-folder .cx-selected { flex: none; padding-bottom: 12px; }
.cx-file-list {
  margin: 0; padding: 4px 18px 14px; list-style: none;
  max-height: 132px; overflow-y: auto;
}
.cx-file-row {
  padding: 5px 0; border-top: 1px solid #1b1f26; color: #8b93a1;
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  font-size: 12.5px; line-height: 1.5; overflow-wrap: anywhere;
}
.cx-hidden-input { display: none; }

.cx-error {
  display: flex; align-items: center; gap: 9px; margin: 14px 0 0;
  padding: 12px 14px; border: 1px solid rgba(240, 140, 140, 0.28);
  border-radius: 16px; corner-shape: squircle;
  background: rgba(240, 120, 120, 0.07); color: #f0a3a3; font-size: 14px;
  animation: cx-in 200ms ease both;
}
.cx-error svg { flex: none; }

.cx-actions { display: flex; gap: 10px; margin: 18px 0 20px; }
.cx-encrypt {
  flex: 1; height: 52px; display: flex; align-items: center;
  justify-content: center; gap: 9px; border: 0; border-radius: 18px;
  corner-shape: squircle; background: #eef1f5; color: #0b0c0f;
  font: inherit; font-size: 15.5px; font-weight: 650; cursor: pointer;
  transition: background 160ms ease, transform 120ms ease, opacity 160ms ease;
}
.cx-encrypt:hover:not(:disabled) { background: #ffffff; }
.cx-encrypt:active:not(:disabled) { transform: scale(0.99); }
.cx-encrypt:disabled { opacity: 0.65; cursor: default; }
.cx-clear {
  display: inline-flex; align-items: center; gap: 7px; padding: 0 18px;
  border: 1px solid #262b34; border-radius: 18px; corner-shape: squircle;
  background: transparent; color: #9aa1ad; font: inherit; font-size: 14px;
  font-weight: 550; cursor: pointer;
  transition: border-color 160ms ease, color 160ms ease;
}
.cx-clear:hover:not(:disabled) { border-color: #3a414e; color: #e6e9ee; }
.cx-clear:disabled { opacity: 0.55; cursor: default; }
.cx-spin { animation: cx-rotate 900ms linear infinite; }
@keyframes cx-rotate { to { transform: rotate(360deg); } }

.cx-result-card {
  display: flex; align-items: center; gap: 14px; min-height: 96px;
  padding: 16px 18px; background: #0b0d10; border: 1px solid #242932;
  border-radius: 20px; corner-shape: squircle;
}
.cx-result-empty {
  display: flex; align-items: center; min-height: 96px; padding: 16px 18px;
  background: #0b0d10; border: 1px solid #242932; border-radius: 20px;
  corner-shape: squircle; color: #5f6673; font-size: 14px;
}
.cx-download {
  flex: none; display: inline-flex; align-items: center; gap: 8px;
  padding: 11px 16px; border: 1px solid #303947; border-radius: 14px;
  corner-shape: squircle; background: #1d232e; color: #eef1f5;
  font: inherit; font-size: 14px; font-weight: 600; cursor: pointer;
  transition: background 160ms ease, border-color 160ms ease;
}
.cx-download:hover { background: #242c39; border-color: #3d4a5f; }

.cx-footer {
  margin-top: 20px; text-align: center; color: #6f7683;
  font-size: 12.5px; letter-spacing: 0.04em;
}

@media (max-width: 640px) {
  .cx-wrap { padding: 18px 14px 28px; }
  .cx-header { margin-bottom: 18px; }
  .cx-logo { width: 48px; height: 48px; }
  .cx-name { font-size: 23px; }
  .cx-tab { padding: 10px 4px; font-size: 14px; gap: 6px; }
  .cx-panel { padding: 18px; border-radius: 26px; }
  .cx-keybar { padding: 16px; border-radius: 24px; }
  .cx-keybar > .cx-generate { width: 100%; }
  .cx-area-original { min-height: 150px; }
  .cx-drop { min-height: 150px; }
  .cx-clear { padding: 0 14px; }
  .cx-result-card { flex-wrap: wrap; }
  .cx-download { width: 100%; justify-content: center; }
}
@media (prefers-reduced-motion: reduce) {
  .cx-anim, .cx-error { animation: none; }
  .cx-root * { transition: none !important; }
}
`;
