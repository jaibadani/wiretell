/** Loads the WebAssembly build of the Rust classifier and runs it on capture files. */

export type Flow = {
  client: string;
  server: string;
  proto: number;
  start_ms: number;
  duration_ms: number;
  bytes_up: number;
  bytes_down: number;
  /** Payload sizes in bytes, positive from client to server. */
  size: number[];
  gap_ms: number[];
  class: number;
  known: boolean;
  /** Thousandths. */
  confidence: number;
  packets: number;
  /** votes[i][app] is that app's share, in thousandths, after packet i + 1. */
  votes: number[][];
};

export type Report = {
  apps: string[];
  total: number;
  packets: number;
  skipped: number;
  truncated: boolean;
  flows: Flow[];
};

type Exports = {
  memory: WebAssembly.Memory;
  reserve(len: number): number;
  release(at: number, len: number): void;
  classify(capture: number, captureLen: number, model: number, modelLen: number): bigint;
};

let loading: Promise<[Exports, Uint8Array]> | undefined;

async function get(path: string) {
  const answer = await fetch(path);
  if (!answer.ok) throw new Error(`Could not load ${path}. Reload the page to try again.`);
  return answer.arrayBuffer();
}

/** Some hosts unpack .gz files on the way, so look at the first bytes instead of trusting the name. */
async function unpack(file: ArrayBuffer) {
  const start = new Uint8Array(file, 0, 2);
  if (start[0] !== 0x1f || start[1] !== 0x8b) return new Uint8Array(file);
  const plain = new Blob([file]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(plain).arrayBuffer());
}

function load() {
  loading ??= Promise.all([get("/wiretell.wasm"), get("/apps.wtm.gz")])
    .then(async ([wasm, model]): Promise<[Exports, Uint8Array]> => {
      const { instance } = await WebAssembly.instantiate(wasm);
      return [instance.exports as Exports, await unpack(model)];
    })
    .catch((e) => {
      loading = undefined;
      throw e;
    });
  return loading;
}

export async function classify(capture: Uint8Array): Promise<Report> {
  const [wasm, model] = await load();
  const put = (bytes: Uint8Array) => {
    const at = wasm.reserve(bytes.length);
    new Uint8Array(wasm.memory.buffer, at, bytes.length).set(bytes);
    return at;
  };
  const [c, m] = [put(capture), put(model)];
  const packed = BigInt.asUintN(64, wasm.classify(c, capture.length, m, model.length));
  const [at, len] = [Number(packed >> 32n), Number(packed & 0xffffffffn)];
  const text = new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, at, len));
  wasm.release(at, len);
  wasm.release(c, capture.length);
  wasm.release(m, model.length);
  const report = JSON.parse(text) as Report | { error: string };
  if ("error" in report) throw new Error(report.error);
  return report;
}

const NAMES: Record<string, string> = {
  "apple-itunes": "Apple iTunes",
  "facebook-media": "Facebook media",
  "facebook-messenger": "Messenger",
  "facebook-web": "Facebook",
  github: "GitHub",
  "google-drive": "Google Drive",
  "google-play": "Google Play",
  "google-www": "Google Search",
  "microsoft-onedrive": "OneDrive",
  "microsoft-update": "Microsoft Update",
  office365: "Office 365",
  "riot-games": "Riot Games",
  soundcloud: "SoundCloud",
  tiktok: "TikTok",
  whatsapp: "WhatsApp",
  "xbox-live": "Xbox Live",
  youtube: "YouTube",
  // Apps the model was never taught, present in the sample to test that it says so.
  "apple-icloud": "iCloud",
  "ea-games": "EA Games",
  "seznam-email": "Seznam Email",
  "unity-games": "Unity Games",
};

export const appName = (id: string) => NAMES[id] ?? id.charAt(0).toUpperCase() + id.slice(1);

export const bytes = (n: number) =>
  n < 1000 ? `${n} B` : n < 1e6 ? `${(n / 1e3).toFixed(1)} kB` : `${(n / 1e6).toFixed(1)} MB`;
