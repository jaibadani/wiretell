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
  /** False when the connection was already open when the capture began. */
  opening_seen: boolean;
  /** Site name the browser sent in the clear, and the app it belongs to. The model sees neither. */
  site: string | null;
  truth: string | null;
  /** Thousandths. */
  confidence: number;
  packets: number;
  /** votes[i][app] is that app's share, in thousandths, after packet i + 1. */
  votes: number[][];
};

export type Report = {
  apps: string[];
  total: number;
  /** Connections left out because they are not encrypted web traffic. */
  other_ports: number;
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
  // Connections without an answer go last, so the page opens on the ones that have one.
  report.flows.sort((x, y) => Number(y.opening_seen) - Number(x.opening_seen));
  return report;
}

const NAMES: Record<string, string> = {
  other: "Another app",
  "amazon-prime": "Prime Video",
  "apple-icloud": "iCloud",
  "booking-com": "Booking.com",
  chatgpt: "ChatGPT",
  doh: "Private DNS",
  duckduckgo: "DuckDuckGo",
  "ea-games": "EA Games",
  "facebook-graph": "Facebook background service",
  "google-ads": "Google ads and analytics",
  "google-authentication": "Google sign-in",
  "google-fonts": "Google Fonts",
  "google-hangouts": "Google Meet and Chat",
  "google-maps": "Google Maps",
  "google-services": "Google background service",
  "google-translate": "Google Translate",
  linkedin: "LinkedIn",
  twitter: "X (Twitter)",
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
  accuweather: "AccuWeather",
  "adobe-cloud": "Adobe Cloud",
  "apple-weather": "Apple Weather",
  "king-games": "King Games",
  owncloud: "ownCloud",
  "seznam-email": "Seznam Email",
  "unity-games": "Unity Games",
};

export const appName = (id: string) => NAMES[id] ?? id.charAt(0).toUpperCase() + id.slice(1);

const COMPANIES: [string, RegExp][] = [
  ["Google", /^(google-|youtube$|gmail$|doh$)/],
  ["Meta", /^(facebook-|instagram$|whatsapp$)/],
  ["Microsoft", /^(microsoft-|bing$|office365$|outlook$|skype$|teams$|xbox-live$|linkedin$|github$)/],
  ["Apple", /^apple-/],
];

export const companyOf = (app: string) => COMPANIES.find(([, apps]) => apps.test(app))?.[0];

/** Votes a company needs before it is worth naming, in thousandths. */
const COMPANY_SHARE = 600;

/**
 * Apps of one company share servers and look alike. When no single app is likely enough, their
 * votes together can still point to the company.
 */
export function companyGuess(f: Flow, apps: string[]) {
  if (f.known || !f.opening_seen) return;
  const votes = f.votes[f.packets - 1] ?? [];
  const sum = new Map<string, number>();
  votes.forEach((v, i) => {
    const company = companyOf(apps[i]!);
    if (company) sum.set(company, (sum.get(company) ?? 0) + v);
  });
  const [best] = [...sum].sort((a, b) => b[1] - a[1]);
  return best && best[1] >= COMPANY_SHARE ? best[0] : undefined;
}

/** How a guess compares with the app it really was. */
export function judge(f: Flow, apps: string[], real: string): "right" | "company" | "wrong" | "unsure" {
  const guess = apps[f.class]!;
  if (f.known && guess === real) return "right";
  if (!apps.includes(real)) return f.known ? "wrong" : "right";
  const company = f.known ? companyOf(guess) : companyGuess(f, apps);
  if (company && company === companyOf(real)) return "company";
  return f.known || company ? "wrong" : "unsure";
}

export const bytes = (n: number) =>
  n < 1000 ? `${n} B` : n < 1e6 ? `${(n / 1e3).toFixed(1)} kB` : `${(n / 1e6).toFixed(1)} MB`;
