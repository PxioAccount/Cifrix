import { useEffect, useRef, useState } from "react";
import {
  Check,
  Copy,
  File as FileIcon,
  Folder as FolderIcon,
  Lock,
  Type as TypeIcon,
} from "lucide-react";

type Mode = "texto" | "archivo" | "carpeta";
type PublicKey = { n: bigint; e: bigint; huella: string };
type Entry = { path: string; data: Uint8Array };

const ALPHABET = "ZYXWVTSRQPNMKJHGFEDCBA9876543210";

const FIXED_PUBLIC_KEY: PublicKey = {
  n: BigInt(
    "0x" +
      "a6d24078d65369627048f818d425f9e0552a9ff8276f8fefacee1c6491c2e0ca" +
      "85af709c8719ca84ca8dfe1146276c5f09d5e77d3d447c2f49bc33d8dc6f88fd" +
      "8f0359623007c7c3168ae5ad0429e21f34efc45a4002df2747a09ad82fdddbd2" +
      "532eee66d7d79e2d00df78543b1527f5d38c1e8314814465ca8b6201d0fefceb" +
      "f1956ad0732d10595463b994c53a281d5b516d2b6a7d188157e643a5917ded2b" +
      "070e1bc876501f20b0a9f0656306c964cb1d70bcdb1e680cdc180e7bd348b8b4" +
      "3fa7fda3611326ecd85da0b49622ef1cab797ab1d1d0e87812d6f74087c3f628" +
      "e2facf02f0d13590ff2c525b3831d0046f190dc11cca67de6101a3bcc99f10bb",
  ),
  e: BigInt("0x10001"),
  huella: "E12D-AAF4-0C3A",
};

const CSS = `
.cfx{min-height:100vh;background:#0f1113;color:#ece7dd;font-family:"IBM Plex Sans",system-ui,sans-serif;padding:54px 20px 28px}
.cfx *{box-sizing:border-box}
.cfx-wrap{max-width:820px;margin:0 auto}
.cfx-head{display:flex;align-items:center;gap:14px;margin-bottom:24px}
.cfx-head h1{font-size:29px;line-height:1;margin:0;letter-spacing:-.025em;font-weight:650}
.cfx-tag{border:1px solid rgba(217,164,65,.34);background:rgba(217,164,65,.1);color:#e3b45c;border-radius:999px;padding:5px 9px;font-size:10px;letter-spacing:.15em;font-weight:650}
.cfx-panel{background:#15181c;border:1px solid #262b31;border-radius:42px;corner-shape:squircle;padding:24px;box-shadow:0 22px 55px rgba(0,0,0,.32)}
.cfx-key{display:flex;align-items:center;justify-content:space-between;gap:18px;background:#101317;border:1px solid #23282e;border-radius:32px;corner-shape:squircle;padding:18px}
.cfx-key-main{display:flex;gap:11px;align-items:flex-start;min-width:0}
.cfx-dot{width:9px;height:9px;border-radius:50%;background:#d9a441;box-shadow:0 0 0 4px rgba(217,164,65,.13);margin-top:6px;flex:none}
.cfx-key-title{font-weight:650;font-size:15px}
.cfx-key-sub{color:#8f959d;font-size:13px;margin-top:3px;line-height:1.45}
.cfx-btn{border:0;background:#d9a441;color:#1a1205;border-radius:20px;corner-shape:squircle;padding:12px 18px;font:inherit;font-weight:650;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:8px;transition:background .15s ease,transform .15s ease,opacity .15s ease;white-space:nowrap}
.cfx-btn:hover:not(:disabled){background:#e6b556;transform:translateY(-1px)}
.cfx-btn:disabled{opacity:.55;cursor:wait}
.cfx-row{display:flex;align-items:center;justify-content:space-between;gap:18px;margin:24px 0 16px}
.cfx-row h2{font-size:19px;margin:0;letter-spacing:-.015em}
.cfx-tabs{display:flex;gap:4px;background:#0d0f12;border:1px solid #23282e;border-radius:24px;corner-shape:squircle;padding:4px}
.cfx-tab{border:1px solid transparent;background:transparent;color:#9aa0a6;border-radius:18px;corner-shape:squircle;padding:9px 14px;font:inherit;font-size:14px;cursor:pointer;display:inline-flex;align-items:center;gap:7px;transition:background .15s ease,color .15s ease}
.cfx-tab:hover{color:#e8e2d5}
.cfx-tab.active{background:#262b32;border-color:#30363f;color:#fff}
.cfx-label{display:flex;justify-content:space-between;color:#969da6;font-size:11px;font-weight:650;letter-spacing:.14em;margin:18px 2px 8px}
.cfx-label span:last-child{letter-spacing:0;font-weight:500;text-transform:none}
.cfx-text{width:100%;min-height:128px;background:#0d0f12;border:1px solid #23282e;border-radius:32px;corner-shape:squircle;padding:17px;color:#f0eadf;font:inherit;line-height:1.55;outline:none;resize:vertical;transition:border-color .15s ease,box-shadow .15s ease}
.cfx-text::placeholder{color:#646b73}
.cfx-text:focus{border-color:rgba(217,164,65,.55);box-shadow:0 0 0 3px rgba(217,164,65,.13)}
.cfx-encrypt{width:100%;padding:15px 18px;font-size:16px;margin-top:16px}
.cfx-result-wrap{position:relative}
.cfx-result{font-family:"IBM Plex Mono",monospace;font-size:13px;min-height:118px;padding-right:112px;word-break:break-all}
.cfx-copy{position:absolute;top:12px;right:12px;border:1px solid #2b3139;background:#1d2127;color:#e8e2d5;border-radius:16px;corner-shape:squircle;padding:8px 11px;font:inherit;font-size:13px;cursor:pointer;display:inline-flex;align-items:center;gap:6px}
.cfx-copy:hover{background:#242932}
.cfx-drop{display:block;border:1px dashed #2b3139;background:#0d0f12;border-radius:32px;corner-shape:squircle;padding:36px 20px;text-align:center;color:#9aa0a6;cursor:pointer;transition:border-color .15s ease,background .15s ease}
.cfx-drop:hover{border-color:rgba(217,164,65,.5);background:#0e1013}
.cfx-drop strong{display:block;color:#ece7dd;font-size:15px;margin-bottom:5px;word-break:break-word}
.cfx-drop span{font-size:13px}
.cfx-status{min-height:22px;color:#d8ad58;font-size:13px;margin-top:14px}
.cfx-foot{text-align:center;color:#5f666e;font-family:"IBM Plex Mono",monospace;font-size:12px;margin-top:19px}
.cfx-hidden{display:none}
@media(max-width:640px){.cfx{padding:28px 14px 22px}.cfx-panel{padding:16px;border-radius:34px}.cfx-key{border-radius:26px}.cfx-row{flex-direction:column;align-items:stretch}.cfx-tabs{width:100%}.cfx-tab{flex:1;justify-content:center;padding-inline:7px}.cfx-text,.cfx-drop{border-radius:26px}.cfx-result{padding-right:16px;padding-top:52px}}
`;

function tick() {
  return new Promise<void>((resolve) => setTimeout(resolve, 0));
}

function randomBytes(length: number) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 65536) {
    crypto.getRandomValues(out.subarray(i, Math.min(i + 65536, length)));
  }
  return out;
}

function concatBytes(parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u32(value: number) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

function rotl(value: number, bits: number) {
  return ((value << bits) | (value >>> (32 - bits))) >>> 0;
}

function permute(state: Uint32Array, rounds: number) {
  for (let round = 0; round < rounds; round++) {
    for (let i = 0; i < 16; i++) {
      let x = state[i] ^ rotl(state[(i + 5) & 15], ((i * 3 + round) % 23) + 3);
      x = Math.imul(
        x ^ (state[(i + 11) & 15] >>> 7),
        0x9e3779b1 ^ Math.imul(round + 1, 0x85ebca6b),
      );
      x ^= x >>> 13;
      state[i] = rotl(x, ((i + round) % 17) + 1);
    }
  }
}

function hashOwn(input: Uint8Array, outputLength: number, domain: number) {
  const state = new Uint32Array([
    0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344,
    0xa4093822, 0x299f31d0, 0x082efa98, 0xec4e6c89,
    0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c,
    0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917,
  ]);
  const data = concatBytes([new Uint8Array([domain]), input]);

  for (let offset = 0; offset < data.length; offset += 64) {
    const block = data.subarray(offset, Math.min(offset + 64, data.length));
    for (let i = 0; i < block.length; i++) {
      state[i >> 2] ^= block[i] << ((i & 3) * 8);
    }
    permute(state, 12);
  }

  state[15] ^= data.length;
  permute(state, 24);

  const out = new Uint8Array(outputLength);
  let offset = 0;
  while (offset < outputLength) {
    for (let i = 0; i < 16 && offset < outputLength; i++) {
      for (let j = 0; j < 4 && offset < outputLength; j++) {
        out[offset++] = (state[i] >>> (j * 8)) & 255;
      }
    }
    permute(state, 12);
  }
  return out;
}

function xorStream(data: Uint8Array, secret: Uint8Array, nonce: Uint8Array) {
  const out = new Uint8Array(data.length);
  for (let offset = 0, counter = 0; offset < data.length; offset += 64, counter++) {
    const stream = hashOwn(concatBytes([secret, nonce, u32(counter)]), 64, 3);
    const end = Math.min(offset + 64, data.length);
    for (let i = offset; i < end; i++) out[i] = data[i] ^ stream[i - offset];
  }
  return out;
}

function bytesToBigInt(bytes: Uint8Array) {
  let value = BigInt(0);
  for (const byte of bytes) value = (value << BigInt(8)) | BigInt(byte);
  return value;
}

function bigIntToBytes(value: bigint, length: number) {
  const out = new Uint8Array(length);
  let current = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(current & BigInt(255));
    current >>= BigInt(8);
  }
  return out;
}

function modPow(base: bigint, exponent: bigint, modulus: bigint) {
  let result = BigInt(1);
  let b = base % modulus;
  let e = exponent;
  while (e > BigInt(0)) {
    if (e & BigInt(1)) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= BigInt(1);
  }
  return result;
}

function encodeOwn(bytes: Uint8Array) {
  let result = "";
  let accumulator = 0;
  let bits = 0;
  for (const byte of bytes) {
    accumulator = (accumulator << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      result += ALPHABET[(accumulator >> bits) & 31];
      accumulator &= (1 << bits) - 1;
    }
  }
  if (bits > 0) result += ALPHABET[(accumulator << (5 - bits)) & 31];
  return result;
}

function encryptPacket(data: Uint8Array, key: PublicKey) {
  const padding = randomBytes(24 + (randomBytes(1)[0] % 73));
  const frame = concatBytes([u32(data.length), data, padding]);
  const secret = randomBytes(32);
  const nonce = randomBytes(16);
  const cipher = xorStream(frame, secret, nonce);
  const tag = hashOwn(concatBytes([secret, nonce, cipher]), 16, 4);

  const block = new Uint8Array(255);
  block.set(randomBytes(219), 0);
  block[0] = (block[0] & 0x3f) | 0x40;
  block.set(hashOwn(secret, 4, 7), 219);
  block.set(secret, 223);

  const protectedSecret = bigIntToBytes(
    modPow(bytesToBigInt(block), key.e, key.n),
    256,
  );

  return concatBytes([protectedSecret, nonce, tag, cipher]);
}

function serializeEntries(entries: Entry[]) {
  const encoder = new TextEncoder();
  const parts: Uint8Array[] = [u32(entries.length)];
  for (const entry of entries) {
    const path = encoder.encode(entry.path);
    const pathLength = new Uint8Array(2);
    new DataView(pathLength.buffer).setUint16(0, path.length);
    parts.push(pathLength, path, u32(entry.data.length), entry.data);
  }
  return concatBytes(parts);
}

function download(name: string, data: Uint8Array, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([data as BlobPart], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function formatBytes(size: number) {
  if (size < 1024) return size + " B";
  if (size < 1024 * 1024) return (size / 1024).toFixed(1) + " KB";
  return (size / 1024 / 1024).toFixed(1) + " MB";
}

const LOGO_SVG =
  "<" + "sv" + 'g xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">' +
  '<rect x="2" y="2" width="44" height="44" rx="15" fill="#15181c" stroke="#d9a441" stroke-width="2.5"/>' +
  '<path d="M33.5 16.5A11 11 0 1 0 33.5 31.5" fill="none" stroke="#f3eee3" stroke-width="4.5" stroke-linecap="round"/>' +
  '<circle cx="24" cy="24" r="3.2" fill="#d9a441"/>' +
  "</" + "sv" + "g>";

const LOGO_URL = URL.createObjectURL(
  new Blob([LOGO_SVG], { type: "image/svg+xml" }),
);

function Logo() {
  return <img src={LOGO_URL} width="52" height="52" alt="Cifrix" />;
}

export default function App() {
  const [mode, setMode] = useState<Mode>("texto");
  const [busy, setBusy] = useState(false);
  const [text, setText] = useState("");
  const [result, setResult] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [folder, setFolder] = useState<File[]>([]);
  const [status, setStatus] = useState("");
  const [copied, setCopied] = useState(false);
  const folderInput = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    if (!link) {
      link = document.createElement("link");
      link.rel = "icon";
      document.head.appendChild(link);
    }
    link.type = "image/svg+xml";
    link.href = LOGO_URL;
  }, []);

  async function encrypt() {
    setBusy(true);
    await tick();

    try {
      if (mode === "texto") {
        if (!text) {
          setStatus("Escribe algo primero.");
          return;
        }
        const packet = encryptPacket(
          new TextEncoder().encode(text),
          FIXED_PUBLIC_KEY,
        );
        setResult(encodeOwn(packet));
        setCopied(false);
        setStatus("Texto cifrado.");
      } else if (mode === "archivo") {
        if (!file) {
          setStatus("Selecciona un archivo primero.");
          return;
        }
        const entries: Entry[] = [
          { path: file.name, data: new Uint8Array(await file.arrayBuffer()) },
        ];
        download(
          file.name + ".cifrix",
          encryptPacket(serializeEntries(entries), FIXED_PUBLIC_KEY),
        );
        setStatus("Archivo cifrado y descargado.");
      } else {
        if (folder.length === 0) {
          setStatus("Selecciona una carpeta primero.");
          return;
        }
        const entries: Entry[] = await Promise.all(
          folder.map(async (item) => ({
            path: item.webkitRelativePath || item.name,
            data: new Uint8Array(await item.arrayBuffer()),
          })),
        );
        const base = folder[0].webkitRelativePath.split("/")[0] || "carpeta";
        download(
          base + ".cifrix",
          encryptPacket(serializeEntries(entries), FIXED_PUBLIC_KEY),
        );
        setStatus("Carpeta cifrada y descargada.");
      }
    } catch {
      setStatus("No se pudo cifrar. Inténtalo otra vez.");
    } finally {
      setBusy(false);
    }
  }

  async function copyResult() {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      setStatus("No se pudo copiar automáticamente.");
    }
  }

  const folderSize = folder.reduce((sum, item) => sum + item.size, 0);

  return (
    <main className="cfx">
      <style>{CSS}</style>
      <div className="cfx-wrap">
        <header className="cfx-head">
          <Logo />
          <h1>Cifrix</h1>
          <span className="cfx-tag">SOLO CIFRA</span>
        </header>

        <section className="cfx-panel">
          <div className="cfx-key">
            <div className="cfx-key-main">
              <span className="cfx-dot" />
              <div>
                <div className="cfx-key-title">
                  Clave lista · {FIXED_PUBLIC_KEY.huella}
                </div>
                <div className="cfx-key-sub">
                  Clave pública fija de Cifrix. La privada no está en la web.
                </div>
              </div>
            </div>
          </div>

          <div className="cfx-row">
            <h2>Cifrar</h2>
            <div className="cfx-tabs">
              <button
                type="button"
                className={mode === "texto" ? "cfx-tab active" : "cfx-tab"}
                onClick={() => setMode("texto")}
              >
                <TypeIcon size={16} /> Texto
              </button>
              <button
                type="button"
                className={mode === "archivo" ? "cfx-tab active" : "cfx-tab"}
                onClick={() => setMode("archivo")}
              >
                <FileIcon size={16} /> Archivo
              </button>
              <button
                type="button"
                className={mode === "carpeta" ? "cfx-tab active" : "cfx-tab"}
                onClick={() => setMode("carpeta")}
              >
                <FolderIcon size={16} /> Carpeta
              </button>
            </div>
          </div>

          {mode === "texto" && (
            <>
              <div className="cfx-label">
                <span>ORIGINAL</span>
                <span>{text.length} caracteres</span>
              </div>
              <textarea
                className="cfx-text"
                value={text}
                onChange={(event) => setText(event.target.value)}
                placeholder="Escribe lo que quieres cifrar"
              />
            </>
          )}

          {mode === "archivo" && (
            <>
              <div className="cfx-label">
                <span>ARCHIVO</span>
                <span>{file ? formatBytes(file.size) : ""}</span>
              </div>
              <label className="cfx-drop" htmlFor="cifrix-file">
                <strong>{file ? file.name : "Seleccionar archivo"}</strong>
                <span>Saldrá cifrado como .cifrix</span>
              </label>
              <input
                id="cifrix-file"
                className="cfx-hidden"
                type="file"
                onChange={(event) => setFile(event.target.files?.[0] ?? null)}
              />
            </>
          )}

          {mode === "carpeta" && (
            <>
              <div className="cfx-label">
                <span>CARPETA</span>
                <span>{folder.length ? formatBytes(folderSize) : ""}</span>
              </div>
              <label className="cfx-drop" htmlFor="cifrix-folder">
                <strong>
                  {folder.length
                    ? folder.length + " archivos seleccionados"
                    : "Seleccionar carpeta completa"}
                </strong>
                <span>Saldrá un solo paquete cifrado .cifrix</span>
              </label>
              <input
                id="cifrix-folder"
                ref={(element) => {
                  folderInput.current = element;
                  if (element) {
                    element.setAttribute("webkitdirectory", "");
                    element.setAttribute("directory", "");
                  }
                }}
                className="cfx-hidden"
                type="file"
                multiple
                onChange={(event) =>
                  setFolder(Array.from(event.target.files ?? []))
                }
              />
            </>
          )}

          <button
            className="cfx-btn cfx-encrypt"
            type="button"
            onClick={encrypt}
            disabled={busy}
          >
            <Lock size={18} />
            {busy
              ? "Cifrando…"
              : mode === "texto"
                ? "Cifrar"
                : mode === "archivo"
                  ? "Cifrar archivo"
                  : "Cifrar carpeta"}
          </button>

          {mode === "texto" && (
            <>
              <div className="cfx-label">
                <span>RESULTADO</span>
                <span>{result ? result.length + " caracteres" : ""}</span>
              </div>
              <div className="cfx-result-wrap">
                <textarea
                  className="cfx-text cfx-result"
                  value={result}
                  readOnly
                  placeholder="Aquí saldrá el texto cifrado"
                />
                <button className="cfx-copy" type="button" onClick={copyResult}>
                  {copied ? <Check size={15} /> : <Copy size={15} />}
                  {copied ? "Copiado" : "Copiar"}
                </button>
              </div>
            </>
          )}

          <div className="cfx-status" aria-live="polite">
            {status}
          </div>
        </section>

        <footer className="cfx-foot">Cifrix Core · solo cifra</footer>
      </div>
    </main>
  );
}
