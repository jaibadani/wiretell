"""Build a sample of CESNET-QUICEXT-25: real QUIC connections from June 2024 to May 2025.

QUIC carries most of what phones and browsers do with Google, Meta and Apple services today, and by
this time browsers already sent the large post-quantum handshakes that the 2022 data lacks. The
dataset has no app labels, but it has the server name of every connection, so apps are named from
that with the same tags CESNET-TLS-Year22 uses.
"""

from __future__ import annotations

import concurrent.futures as cf
import re
import shutil
import tempfile
import time
from pathlib import Path

import polars as pl
from remotezip import RemoteZip

URL = "https://zenodo.org/api/records/17249078/files/{month}.zip/content"
# Wednesdays, oldest first.
TRAIN_DAYS = ("20241016", "20241120", "20250122", "20250212", "20250312", "20250326", "20250409", "20250423")  # fmt: skip  # noqa: E501
VAL_DAYS = ("20250507",)
TEST_DAYS = ("20250514", "20250521")
OTHER = "other:"  # followed by the domain, for connections of no app on the list

# The first match wins, so narrow rules come before broad ones.
RULES = [
    (tag, re.compile(rf"(^|\.)({pattern})$"))
    for tag, pattern in [
        ("google-authentication", r"accounts\.youtube\.com|accounts\.google\.[a-z.]+|myaccount\.google\.com|oauth2\.googleapis\.com|ogs\.google\.[a-z.]+|oauthaccountmanager\.googleapis\.com"),
        ("youtube", r"youtube\.com|googlevideo\.com|ytimg\.com|youtu\.be|youtube-nocookie\.com|youtubei?\.googleapis\.com|yt3\.ggpht\.com|yt3\.googleusercontent\.com"),
        ("google-fonts", r"fonts\.(gstatic|googleapis)\.com"),
        ("google-maps", r"maps\.(google|googleapis|gstatic)\.com|mobilemaps\.googleapis\.com|mobilemaps-pa-gz\.googleapis\.com"),
        ("gmail", r"mail\.google\.com|gmail\.com|gmail\.googleapis\.com|mail-ads\.google\.com"),
        ("google-drive", r"(drive|docs|drivefrontend-pa\.clients6)\.google\.com|(drive|driveactivity-pa)\.googleapis\.com"),
        ("google-hangouts", r"(meet|hangouts|chat)\.google\.com|(meetings|hangouts)\.googleapis\.com"),
        ("google-translate", r"translate(-pa)?\.(google|googleapis)\.[a-z.]+"),
        ("google-play", r"play\.google\.com|play(-fe)?\.googleapis\.com|android\.clients\.google\.com|gvt[123]\.com|play-lh\.googleusercontent\.com"),
        ("google-ads", r"doubleclick\.net|googlesyndication\.com|googleadservices\.com|google-analytics\.com|googletagmanager\.com|googletagservices\.com|2mdn\.net|app-measurement\.com|app-analytics-services(-att)?\.com|adtrafficquality\.google|adservice\.google\.[a-z.]+"),
        ("google-www", r"www\.google\.[a-z.]+"),
        ("google-services", r"(www|ssl|encrypted-tbn\d)\.gstatic\.com|clients\d?\.google\.com|[a-z-]+\.clients6\.google\.com"),
        ("instagram", r"instagram\.com|cdninstagram\.com|ig\.me"),
        ("whatsapp", r"whatsapp\.(com|net)"),
        ("facebook-messenger", r"messenger\.com"),
        ("facebook-graph", r"(b-)?graph(-fallback)?\.facebook\.com"),
        ("facebook-media", r"fbcdn\.net"),
        ("facebook-web", r"(www|m|web|static|z-m-static|lookaside)\.facebook\.com"),
        ("snapchat", r"snapchat\.com|sc-cdn\.net|snapkit\.com|sc-static\.net"),
        ("tiktok", r"tiktokv?(cdn)?(-us|-eu)?\.(com|eu|us)|ttwstatic\.com|byteoversea\.com"),
        ("spotify", r"spotify\.com|scdn\.co|spotifycdn\.com"),
        ("discord", r"discord\.(com|gg|media)|discordapp\.(com|net)"),
        ("chatgpt", r"openai\.com|chatgpt\.com|oaiusercontent\.com|oaistatic\.com"),
        ("twitter", r"twitter\.com|x\.com|twimg\.com"),
        ("linkedin", r"linkedin\.com|licdn\.com"),
        ("pinterest", r"pinterest\.[a-z.]+|pinimg\.com"),
        ("reddit", r"reddit\.com|redd\.it|redditspace\.com|redditstatic\.com|redditmedia\.com"),
        ("apple-icloud", r"icloud\.com|icloud-content\.com"),
        ("apple-itunes", r"itunes\.apple\.com|mzstatic\.com|music\.apple\.com|apps\.apple\.com"),
        ("outlook", r"outlook\.(com|office\.com|office365\.com|live\.com)|hotmail\.com|attachments?\.office\.net"),
        ("microsoft-onedrive", r"sharepoint\.com|onedrive\.(com|live\.com)|1drv\.(com|ms)"),
        ("teams", r"teams\.(microsoft|live|cloud\.microsoft|office)\.com"),
        ("skype", r"skype\.com"),
        ("bing", r"bing\.(com|net)"),
        ("slack", r"slack\.com|slack-edge\.com|slackb\.com"),
        ("soundcloud", r"soundcloud\.com|sndcdn\.com"),
        ("twitch", r"twitch\.tv|ttvnw\.net|jtvnw\.net"),
        ("netflix", r"netflix\.com|nflx(video|img|ext|so)\.(com|net)"),
        ("amazon-prime", r"primevideo\.com|aiv-(cdn|delivery)\.net|pv-cdn\.net"),
        ("zoom", r"zoom\.(us|com)"),
        ("webex", r"webex\.com|wbx2\.com"),
        ("vimeo", r"vimeo(cdn)?\.com"),
        ("grammarly", r"grammarly\.(com|io)"),
        ("booking-com", r"booking\.com|bstatic\.com"),
        ("tinder", r"tinder\.com|gotinder\.com"),
        ("github", r"github\.com|githubusercontent\.com|githubassets\.com|github\.io"),
        ("steam", r"steam(powered|community|static|content|usercontent)\.com|steamserver\.net"),
        ("dropbox", r"dropbox(api|static|usercontent)?\.com"),
        ("duckduckgo", r"duckduckgo\.com"),
        ("doh", r"dns\.google(\.com)?|cloudflare-dns\.com|dns\.adguard\.com"),
    ]
]  # fmt: skip
# Shared or mixed names that say nothing about the app. Neither an app nor a clean "other".
UNCLEAR = re.compile(
    r"(^|\.)(google\.[a-z.]+|googleapis\.com|gstatic\.com|googleusercontent\.com|ggpht\.com"
    r"|facebook\.(com|net)|fbsbx\.com|fb\.gg|apple\.com|office(365)?\.(com|net)|microsoft\.com"
    r"|cloudflare-ech\.com|fastly-edge\.com)$"
)


def tag(name: str | None) -> str | None:
    """Turn a server name into an app tag, ``other:<domain>``, or nothing when it is unclear."""
    if not name or "." not in name:
        return None
    name = name.lower().rstrip(".")
    for app, rule in RULES:
        if rule.search(name):
            return app
    if UNCLEAR.search(name):
        return None
    return OTHER + ".".join(name.split(".")[-2:])


def reduce_day(file: Path, day: str, cap: int, cap_other: int) -> pl.DataFrame:
    """Sample at most ``cap`` flows per app and ``cap_other`` per domain outside the list."""
    names = pl.scan_parquet(file).select("QUIC_SNI", "DST_PORT", "PPI_LEN").with_row_index("row")
    names = names.filter(pl.col("DST_PORT") == 443, pl.col("PPI_LEN") > 1).collect()
    tags = {n: tag(n) for n in names["QUIC_SNI"].unique().to_list()}
    picked = (
        names.with_columns(app=pl.col("QUIC_SNI").replace_strict(tags, return_dtype=pl.String))
        .drop_nulls("app")
        .with_columns(
            app_total=pl.len().over("app").cast(pl.UInt32),
            _rank=pl.int_range(pl.len()).shuffle(seed=int(day)).over("app"),
        )
        .filter(pl.col("_rank") < pl.when(pl.col("app").str.starts_with(OTHER))
                .then(cap_other).otherwise(cap))
        .select("row", "app", "app_total")
    )  # fmt: skip
    ppi = pl.col("PPI").list
    return (
        pl.scan_parquet(file)
        .select("DST_IP", "QUIC_SNI", "PPI")
        .with_row_index("row")
        .join(picked.lazy(), on="row")
        .select(
            "app",
            "app_total",
            day=pl.lit(int(day), pl.UInt32),
            ipt=ppi.get(0).list.eval(pl.element().clip(0, 65535)).cast(pl.List(pl.UInt16)),
            dir=ppi.get(1).cast(pl.List(pl.Int8)),
            size=ppi.get(2).cast(pl.List(pl.UInt16)),
            leak_server=pl.col("DST_IP").hash(seed=0),
            leak_sni=pl.col("QUIC_SNI").hash(seed=0),
        )
        .collect()
    )


def fetch_day(day: str, out: Path, cap: int, cap_other: int, tries: int = 8) -> str:
    target = out / f"day-{day}.parquet"
    if target.exists():
        return f"{day}: cached"
    start = time.time()
    for attempt in range(tries):
        try:
            with tempfile.TemporaryDirectory(dir=out) as tmp:
                raw = Path(tmp) / "raw.parquet"
                with (
                    RemoteZip(URL.format(month=f"{day[:4]}-{day[4:6]}")) as z,
                    z.open(f"{day}.parquet") as src,
                    raw.open("wb") as f,
                ):
                    shutil.copyfileobj(src, f, 1 << 20)
                df = reduce_day(raw, day, cap, cap_other)
                part = Path(tmp) / "part.parquet"
                df.write_parquet(part, compression="zstd")
                part.rename(target)
            return f"{day}: {df.height:,} flows in {time.time() - start:.0f}s"
        except Exception as e:  # Zenodo limits how often it answers, so wait and ask again
            if attempt == tries - 1:
                raise
            print(f"{day}: retrying after {type(e).__name__}: {str(e)[:80]}", flush=True)
            time.sleep(20 * (attempt + 1))
    raise AssertionError("unreachable")


def build(out: Path, cap: int = 1500, cap_other: int = 40, workers: int = 3) -> None:
    out.mkdir(parents=True, exist_ok=True)
    days = (*TRAIN_DAYS, *VAL_DAYS, *TEST_DAYS)
    with cf.ThreadPoolExecutor(workers) as pool:
        for done in cf.as_completed(pool.submit(fetch_day, d, out, cap, cap_other) for d in days):
            print(done.result(), flush=True)
