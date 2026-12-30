//! Reads the site name that a browser sends in the clear when it opens a connection.
//!
//! The model never sees it. It is shown next to the model's guess so that a guess can be checked.
//! TLS sends the name as plain text. QUIC wraps it in encryption whose key anyone can derive from
//! the packet itself (RFC 9001, section 5.2), so no secret is needed for either.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::Aes128;
use aes_gcm::aes::cipher::BlockCipherEncrypt;
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

/// Longer greetings than this are not read. Today's are about 2,000 bytes.
const MAX_HELLO: usize = 16 << 10;
/// Stop looking after this many client packets.
const MAX_TRIES: u8 = 16;

/// Collects the first bytes a client sends until they contain a site name.
#[derive(Clone, Debug, Default)]
pub struct Hello {
    /// Pieces of the stream by position. They can arrive out of order.
    parts: BTreeMap<usize, Vec<u8>>,
    /// TCP sequence number of the first byte.
    start: Option<u32>,
    /// The connection id that all of the client's opening keys come from.
    id: Option<Vec<u8>>,
    tries: u8,
    name: Option<String>,
}

impl Hello {
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    fn finished(&mut self) -> bool {
        self.tries = self.tries.saturating_add(1);
        self.name.is_some() || self.tries > MAX_TRIES
    }

    /// Add the payload of a TCP packet from the client.
    pub fn tcp(&mut self, seq: u32, body: &[u8]) {
        if body.is_empty() || self.finished() {
            return;
        }
        let start = match self.start {
            Some(s) => s,
            // A TLS handshake record. Anything else is not the start of a connection.
            None if body.starts_with(&[0x16, 0x03]) => *self.start.insert(seq),
            None => return,
        };
        self.add(seq.wrapping_sub(start) as usize, body);
        self.take_name(|stream| parse_hello(&unwrap_records(stream)));
    }

    /// Add the payload of a UDP packet from the client.
    pub fn quic(&mut self, body: &[u8]) {
        if self.finished() {
            return;
        }
        let Some(pieces) = open_initial(body, &mut self.id) else { return };
        for (at, bytes) in pieces {
            self.add(at, &bytes);
        }
        self.take_name(parse_hello);
    }

    fn add(&mut self, at: usize, bytes: &[u8]) {
        if at.saturating_add(bytes.len()) <= MAX_HELLO {
            let old = self.parts.entry(at).or_default();
            if bytes.len() > old.len() {
                *old = bytes.to_vec();
            }
        }
    }

    fn take_name(&mut self, parse: impl Fn(&[u8]) -> Option<String>) {
        let mut stream = Vec::new();
        for (&at, bytes) in &self.parts {
            let Some(seen) = stream.len().checked_sub(at) else { break };
            stream.extend_from_slice(bytes.get(seen..).unwrap_or(&[]));
        }
        self.name = parse(&stream);
        if self.name.is_some() {
            self.parts.clear();
        }
    }
}

/// Reads a buffer from front to back, giving `None` when it runs out.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn number(&mut self, bytes: usize) -> Option<usize> {
        Some(self.take(bytes)?.iter().fold(0, |n, &b| n << 8 | usize::from(b)))
    }

    /// A block that starts with its own length.
    fn block(&mut self, length_bytes: usize) -> Option<Reader<'a>> {
        let n = self.number(length_bytes)?;
        self.take(n).map(Reader)
    }

    /// QUIC's variable-length integer.
    fn varint(&mut self) -> Option<usize> {
        let bytes = 1usize << (self.0.first()? >> 6);
        let raw = self.take(bytes)?.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
        usize::try_from(raw & (u64::MAX >> (66 - 8 * bytes))).ok()
    }
}

/// Join the contents of handshake records, as far as they go.
fn unwrap_records(stream: &[u8]) -> Vec<u8> {
    let mut r = Reader(stream);
    let mut out = Vec::new();
    while r.number(1) == Some(0x16) && r.take(2).is_some() {
        let Some(len) = r.number(2) else { break };
        let part = r.take(len.min(r.0.len())).unwrap_or(&[]);
        out.extend_from_slice(part);
        if part.len() < len {
            break;
        }
    }
    out
}

/// The site name in a ClientHello. Works on an incomplete one if the name has already arrived.
fn parse_hello(b: &[u8]) -> Option<String> {
    let mut r = Reader(b);
    if r.number(1)? != 1 {
        return None;
    }
    r.take(3 + 2 + 32)?; // length, version, random
    r.block(1)?; // session
    r.block(2)?; // ciphers
    r.block(1)?; // compression
    r.take(2)?; // total length of the extensions
    loop {
        let kind = r.number(2)?;
        let mut body = r.block(2)?;
        if kind == 0 {
            let mut names = body.block(2)?;
            names.take(1)?; // the only defined kind is a host name
            let name = std::str::from_utf8(names.block(2)?.0).ok()?;
            let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
            return (!name.is_empty() && name.len() < 254 && name.bytes().all(plain))
                .then(|| name.to_ascii_lowercase());
        }
    }
}

struct Keys {
    seal: Aes128Gcm,
    iv: [u8; 12],
    header: Aes128,
}

/// Keys for the client's opening packets. Labels and salts are fixed by RFC 9001 and RFC 9369.
fn client_keys(id: &[u8], v2: bool) -> Option<Keys> {
    const V1: [u8; 20] =
        *b"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a";
    const V2: [u8; 20] =
        *b"\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9";
    fn expand<const N: usize>(from: &Hkdf<Sha256>, label: &str) -> Option<[u8; N]> {
        let label = format!("tls13 {label}");
        let info = [&[0, N as u8, label.len() as u8], label.as_bytes(), &[0]].concat();
        let mut out = [0; N];
        from.expand(&info, &mut out).ok()?;
        Some(out)
    }
    let first = Hkdf::<Sha256>::new(Some(if v2 { &V2 } else { &V1 }), id);
    let client = Hkdf::<Sha256>::from_prk(&expand::<32>(&first, "client in")?).ok()?;
    let name = if v2 { "quicv2" } else { "quic" };
    Some(Keys {
        seal: Aes128Gcm::new(&expand::<16>(&client, &format!("{name} key"))?.into()),
        iv: expand(&client, &format!("{name} iv"))?,
        header: Aes128::new(&expand::<16>(&client, &format!("{name} hp"))?.into()),
    })
}

/// Decrypt a client's opening packet and return the pieces of the greeting inside it.
fn open_initial(packet: &[u8], first_id: &mut Option<Vec<u8>>) -> Option<Vec<(usize, Vec<u8>)>> {
    let mut r = Reader(packet);
    let flags = r.number(1)?;
    let v2 = match r.number(4)? {
        1 => false,
        0x6b33_43cf => true,
        _ => return None,
    };
    // Long header, and the packet type that means "initial" in this version.
    if flags & 0x80 == 0 || flags >> 4 & 3 != usize::from(v2) {
        return None;
    }
    let id = r.block(1)?.0;
    r.block(1)?;
    let token = r.varint()?;
    r.take(token)?;
    let len = r.varint()?;
    let at = packet.len() - r.0.len();
    let body = r.take(len)?;

    // The server may pick a new connection id, but the keys keep coming from the first one,
    // unless the server asked for a fresh start.
    let known = first_id.get_or_insert_with(|| id.to_vec()).clone();
    let plain = unseal(packet, at, body, &client_keys(&known, v2)?).or_else(|| {
        let plain = unseal(packet, at, body, &client_keys(id, v2)?)?;
        *first_id = Some(id.to_vec());
        Some(plain)
    })?;

    let mut r = Reader(&plain);
    let mut out = Vec::new();
    while let Some(kind) = r.varint() {
        match kind {
            0 | 1 => {} // padding, ping
            // An acknowledgement: largest, delay, count, first range, then the other ranges.
            2 | 3 => {
                r.varint()?;
                r.varint()?;
                let ranges = r.varint()?;
                r.varint()?;
                for _ in 0..ranges.checked_mul(2)?.checked_add(if kind == 3 { 3 } else { 0 })? {
                    r.varint()?;
                }
            }
            6 => {
                let (at, len) = (r.varint()?, r.varint()?);
                out.push((at, r.take(len)?.to_vec()));
            }
            _ => break,
        }
    }
    Some(out)
}

fn unseal(packet: &[u8], at: usize, body: &[u8], keys: &Keys) -> Option<Vec<u8>> {
    let mut mask: [u8; 16] = body.get(4..20)?.try_into().ok()?;
    let block: &mut aes_gcm::aes::Block = (&mut mask).into();
    keys.header.encrypt_block(block);
    let mut header = packet[..at].to_vec();
    header[0] ^= mask[0] & 0x0f;
    let digits = usize::from(header[0] & 3) + 1;
    header.extend(body[..digits].iter().zip(&mask[1..]).map(|(b, m)| b ^ m));
    let mut nonce = keys.iv;
    for (n, h) in nonce.iter_mut().rev().zip(header.iter().rev().take(digits)) {
        *n ^= h;
    }
    let sealed = Payload { msg: &body[digits..], aad: &header };
    keys.seal.decrypt(&Nonce::from(nonce), sealed).ok()
}

/// Which of the model's apps a site belongs to, for the names where that is clear.
///
/// Only used to judge a guess. The longest matching ending wins.
pub fn app_of(site: &str) -> Option<&'static str> {
    let belongs =
        |end: &str| site.strip_suffix(end).is_some_and(|r| r.is_empty() || r.ends_with('.'));
    SITES
        .iter()
        .flat_map(|&(app, ends)| ends.split(' ').map(move |end| (end, app)))
        .filter(|(end, _)| belongs(end))
        .max_by_key(|(end, _)| end.len())
        .map(|(_, app)| app)
}

/// Each app with the endings of its site names.
#[rustfmt::skip]
const SITES: &[(&str, &str)] = &[
    ("amazon-prime", "primevideo.com aiv-cdn.net aiv-delivery.net pv-cdn.net"),
    ("apple-icloud", "icloud.com icloud-content.com"),
    ("apple-itunes", "itunes.apple.com mzstatic.com music.apple.com apps.apple.com"),
    ("bing", "bing.com bing.net"),
    ("booking-com", "booking.com bstatic.com"),
    ("chatgpt", "openai.com chatgpt.com oaiusercontent.com oaistatic.com"),
    ("discord", "discord.com discord.gg discord.media discordapp.com discordapp.net"),
    ("doh", "cloudflare-dns.com dns.google dns.google.com dns.adguard.com doh.opendns.com"),
    ("dropbox", "dropbox.com dropboxapi.com dropboxstatic.com dropboxusercontent.com"),
    ("duckduckgo", "duckduckgo.com"),
    ("ea-games", "ea.com"),
    ("facebook-graph", "graph.facebook.com b-graph.facebook.com"),
    ("facebook-media", "fbcdn.net"),
    ("facebook-messenger", "messenger.com"),
    ("facebook-web", "facebook.com"),
    ("github", "github.com githubusercontent.com githubassets.com github.io"),
    ("gmail", "mail.google.com gmail.com gmail.googleapis.com mail-ads.google.com"),
    ("google-ads", "doubleclick.net googlesyndication.com googleadservices.com google-analytics.com googletagmanager.com googletagservices.com 2mdn.net app-measurement.com adtrafficquality.google"),
    ("google-authentication", "accounts.google.com accounts.google.co.in accounts.youtube.com myaccount.google.com oauth2.googleapis.com ogs.google.com oauthaccountmanager.googleapis.com"),
    ("google-drive", "drive.google.com docs.google.com drive.googleapis.com driveactivity-pa.googleapis.com"),
    ("google-fonts", "fonts.gstatic.com fonts.googleapis.com"),
    ("google-hangouts", "meet.google.com hangouts.google.com chat.google.com meetings.googleapis.com"),
    ("google-maps", "maps.google.com maps.googleapis.com maps.gstatic.com mobilemaps.googleapis.com"),
    ("google-play", "play.google.com play.googleapis.com play-fe.googleapis.com android.clients.google.com gvt1.com gvt2.com gvt3.com play-lh.googleusercontent.com"),
    ("google-services", "www.gstatic.com ssl.gstatic.com clients.google.com clients2.google.com clients4.google.com clients6.google.com"),
    ("google-translate", "translate.google.com translate.googleapis.com translate-pa.googleapis.com"),
    ("google-www", "www.google.com www.google.co.in www.google.co.uk www.google.de www.google.fr"),
    ("grammarly", "grammarly.com grammarly.io"),
    ("instagram", "instagram.com cdninstagram.com ig.me"),
    ("linkedin", "linkedin.com licdn.com"),
    ("microsoft-onedrive", "sharepoint.com onedrive.com onedrive.live.com 1drv.com 1drv.ms"),
    ("microsoft-update", "windowsupdate.com update.microsoft.com"),
    ("netflix", "netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net"),
    ("office365", "office.com office365.com"),
    ("outlook", "outlook.com outlook.office.com outlook.office365.com outlook.live.com hotmail.com"),
    ("pinterest", "pinterest.com pinimg.com"),
    ("reddit", "reddit.com redd.it redditstatic.com redditmedia.com"),
    ("riot-games", "riotgames.com leagueoflegends.com"),
    ("skype", "skype.com"),
    ("slack", "slack.com slack-edge.com slackb.com"),
    ("snapchat", "snapchat.com sc-cdn.net snapkit.com sc-static.net"),
    ("soundcloud", "soundcloud.com sndcdn.com"),
    ("spotify", "spotify.com scdn.co spotifycdn.com"),
    ("steam", "steampowered.com steamcommunity.com steamstatic.com steamcontent.com steamusercontent.com"),
    ("teams", "teams.microsoft.com teams.live.com teams.cloud.microsoft"),
    ("tiktok", "tiktok.com tiktokv.com tiktokcdn.com tiktokcdn-us.com ttwstatic.com"),
    ("tinder", "tinder.com gotinder.com"),
    ("twitch", "twitch.tv ttvnw.net jtvnw.net"),
    ("twitter", "twitter.com x.com twimg.com"),
    ("vimeo", "vimeo.com vimeocdn.com"),
    ("webex", "webex.com wbx2.com"),
    ("whatsapp", "whatsapp.com whatsapp.net"),
    ("xbox-live", "xboxlive.com"),
    ("youtube", "youtube.com googlevideo.com ytimg.com youtu.be youtube-nocookie.com youtubei.googleapis.com yt3.ggpht.com yt3.googleusercontent.com"),
    ("zoom", "zoom.us zoom.com"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.chars().filter_map(|c| c.to_digit(16)).map(|d| d as u8).collect();
        digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
    }

    /// A greeting as a browser would send it, with a large key before the name.
    fn greeting(name: &str) -> Vec<u8> {
        let n = name.len() as u16;
        let mut ext = vec![0, 51];
        ext.extend(1216u16.to_be_bytes());
        ext.extend([7; 1216]);
        ext.extend([0, 0]);
        ext.extend((n + 5).to_be_bytes());
        ext.extend((n + 3).to_be_bytes());
        ext.push(0);
        ext.extend(n.to_be_bytes());
        ext.extend(name.as_bytes());
        let mut body = vec![3, 3];
        body.extend([9; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut out = vec![1, 0];
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    fn record(hello: &[u8]) -> Vec<u8> {
        [&[0x16, 3, 1][..], &(hello.len() as u16).to_be_bytes(), hello].concat()
    }

    #[test]
    fn reads_a_name_split_over_packets_in_any_order() {
        let stream = record(&greeting("Example.com"));
        let (a, b) = stream.split_at(1200);
        let start = u32::MAX - 100; // sequence numbers wrap around
        let mut h = Hello::default();
        h.tcp(start, a);
        assert_eq!(h.name(), None);
        h.tcp(start.wrapping_add(1200), b);
        assert_eq!(h.name(), Some("example.com"));

        let third = 400;
        let mut h = Hello::default();
        h.tcp(5, &stream[..third]);
        h.tcp(5 + 1200, b);
        h.tcp(5 + third as u32, &stream[third..1200]);
        assert_eq!(h.name(), Some("example.com"));
    }

    #[test]
    fn a_connection_joined_midway_has_no_name() {
        let mut h = Hello::default();
        h.tcp(1, b"\x17\x03\x03\x00\x10................");
        assert_eq!(h.name(), None);
    }

    /// The client packet printed in RFC 9001, appendix A.2.
    #[test]
    fn opens_the_example_packet_of_the_quic_standard() {
        let mut h = Hello::default();
        h.quic(&hex(include_str!("../tests/rfc9001-client-initial.hex")));
        assert_eq!(h.name(), Some("example.com"));
    }

    #[test]
    fn damaged_packets_never_panic() {
        let packet = hex(include_str!("../tests/rfc9001-client-initial.hex"));
        let stream = record(&greeting("example.com"));
        for cut in 0..packet.len() {
            Hello::default().quic(&packet[..cut]);
        }
        for cut in 0..stream.len() {
            Hello::default().tcp(1, &stream[..cut]);
            let mut bad = stream.clone();
            bad[cut] ^= 0xff;
            Hello::default().tcp(1, &bad);
        }
    }

    #[test]
    fn sites_belong_to_apps() {
        assert_eq!(app_of("api.github.com"), Some("github"));
        assert_eq!(app_of("notgithub.com"), None);
        assert_eq!(app_of("mail.google.com"), Some("gmail"));
    }
}
