import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  Eraser,
  File as FileIcon,
  Folder,
  Loader2,
  Lock,
  Type,
  Upload,
} from 'lucide-react';

/* ------------------------------------------------------------------ */
/*  Cifrix — solo cifra.                                               */
/*  Sin cuentas, sin guardado y sin servidor: todo ocurre en el        */
/*  navegador. Este único archivo es la aplicación completa.           */
/*                                                                     */
/*  Formato del resultado (sin encabezado ni prefijo de texto):        */
/*    sal HKDF (16) · IV (12) · clave pública efímera (97) · cifrado   */
/*  Interior cifrado: tipo (1) · largo del nombre (2) · nombre ·       */
/*    largo de los datos (4) · datos · relleno aleatorio               */
/*  El texto se escribe con el alfabeto propio de abajo; los archivos  */
/*  y carpetas salen como .cifrix binario con esa misma estructura.    */
/* ------------------------------------------------------------------ */

// Clave pública del destinatario (ECDH P-384). La privada no está aquí.
const PUBLIC_KEY_JWK: JsonWebKey = {
  kty: 'EC',
  crv: 'P-384',
  x: 'eFWnPmASF3W-SqklMeLtQRb876gwi4riIgDGat4JWGR35IMqT38v173420pLhoHW',
  y: '9tGGXUq2OWGyVJ45e8VOt5VbMwBdcoNVhnYjbrBDMms9fqb0RWTSJPY1KSJmBvuh',
  ext: true,
  key_ops: [],
};

// Alfabeto propio de Cifrix: 64 símbolos, sin relleno ni signos de Base64.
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

/* ------------------------------ cripto ------------------------------ */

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

async function encryptBytes(
  kind: number,
  name: string,
  data: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const recipient = await crypto.subtle.importKey(
    'jwk',
    PUBLIC_KEY_JWK,
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    [],
  );

  // Clave efímera nueva en cada cifrado.
  const ephemeral = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-384' },
    true,
    ['deriveBits'],
  );
  const shared = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: recipient },
    ephemeral.privateKey,
    384,
  );

  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const hkdfKey = await crypto.subtle.importKey('raw', shared, 'HKDF', false, [
    'deriveKey',
  ]);
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: new TextEncoder().encode('Cifrix'),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const cipher = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      buildPlaintext(kind, name, data),
    ),
  );
  const ephemeralPublic = new Uint8Array(
    await crypto.subtle.exportKey('raw', ephemeral.publicKey),
  );

  // Empieza por la sal aleatoria: ningún texto ni marca al principio.
  return concatBytes([salt, iv, ephemeralPublic, cipher]);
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
    if (!window.isSecureContext || !crypto?.subtle) {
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
        );
        setTextResult(encodeWithAlphabet(sealed));
      } else if (mode === 'archivo' && file) {
        const sealed = await encryptBytes(
          KIND_FILE,
          file.name,
          new Uint8Array(await file.arrayBuffer()),
        );
        const blob = new Blob([sealed], { type: 'application/octet-stream' });
        const result = { name: `${file.name}.cifrix`, size: blob.size, blob };
        setFileResult(result);
        downloadBlob(result.blob, result.name);
      } else if (mode === 'carpeta') {
        const archive = await buildArchive(folderItems);
        const sealed = await encryptBytes(KIND_FOLDER, folderName, archive);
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
                disabled={busy}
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
          ECDH P-384 · AES-256-GCM · solo cifra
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
