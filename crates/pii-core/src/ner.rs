//! Pluggable Named Entity Recognition (NER) framework and built-in zero-ML
//! contextual recognizer for unstructured PII (`PERSON`, `ADDRESS`, `LOCATION`,
//! `ORGANIZATION`, `SOCIAL_HANDLE`).
//!
//! This module keeps `pii-core` dependency-light and Wasm-compatible while
//! enabling a 4th stage in `pii-shield`'s cascading sieve:
//!
//! 1. **Stage 1–3 (Structured DFA + Checksums)**: Deterministic, highest authority.
//! 2. **Stage 4 (NER Recognizers)**: Pluggable [`EntityRecognizer`] implementations
//!    such as [`ContextualNerRecognizer`] (pure Rust, zero-ML), local ONNX models
//!    (`pii-ner`), or external HTTP NER sidecars.
//!
//! Structured DFA matches always win over overlapping NER spans so checksum-verified
//! entities (emails, phones, NIK, credit cards, etc.) are never fragmented.

use crate::scanner::{contains_key_fragment, EntityMatch, EntityType};
use regex_automata::meta::{Config, Regex};
use regex_automata::Input;
use serde::{Deserialize, Serialize};

/// A candidate entity span produced by an [`EntityRecognizer`] (heuristic,
/// local ONNX model, or external HTTP NER sidecar).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NerSpan {
    pub entity_type: EntityType,
    /// Inclusive UTF-8 byte offset in the input string.
    pub start: usize,
    /// Exclusive UTF-8 byte offset in the input string.
    pub end: usize,
    /// Recognizer confidence score in `0.0..=1.0`.
    pub confidence: f32,
    /// Identifier of the recognizer that produced this span (e.g. `"contextual-ner"`,
    /// `"onnx-ner"`, `"http-ner"`).
    pub source: String,
}

impl NerSpan {
    pub fn new(
        entity_type: EntityType,
        start: usize,
        end: usize,
        confidence: f32,
        source: impl Into<String>,
    ) -> Self {
        Self {
            entity_type,
            start,
            end,
            confidence: confidence.clamp(0.0, 1.0),
            source: source.into(),
        }
    }
}

/// Configuration controlling how NER spans are filtered and merged with
/// structured DFA matches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NerConfig {
    /// Minimum confidence threshold (`0.0..=1.0`) required to accept a [`NerSpan`].
    pub min_confidence: f32,
    /// Entity types accepted from NER recognizers. Empty means accept all NER types.
    pub enabled_entities: Vec<EntityType>,
}

impl Default for NerConfig {
    fn default() -> Self {
        Self {
            min_confidence: 0.5,
            enabled_entities: vec![
                EntityType::Person,
                EntityType::Address,
                EntityType::Location,
                EntityType::Organization,
                EntityType::SocialHandle,
            ],
        }
    }
}

impl NerConfig {
    /// Returns true if `entity_type` is permitted by this NER configuration.
    pub fn is_entity_enabled(&self, entity_type: &EntityType) -> bool {
        if self.enabled_entities.is_empty() {
            return true;
        }
        self.enabled_entities.contains(entity_type)
    }
}

/// Normalizes common NER label schemes (CoNLL, OntoNotes, IndoNER, GLiNER,
/// Presidio, spaCy) into [`EntityType`].
///
/// Strips `B-`, `I-`, `E-`, `S-`, `L-`, `U-` BIO/BIOES prefixes before matching.
pub fn normalize_ner_label(raw_label: &str) -> Option<EntityType> {
    let upper = raw_label.trim().to_ascii_uppercase();
    if upper.is_empty() || upper == "O" {
        return None;
    }
    let stripped = upper
        .strip_prefix("B-")
        .or_else(|| upper.strip_prefix("I-"))
        .or_else(|| upper.strip_prefix("E-"))
        .or_else(|| upper.strip_prefix("S-"))
        .or_else(|| upper.strip_prefix("L-"))
        .or_else(|| upper.strip_prefix("U-"))
        .unwrap_or(&upper)
        .replace([' ', '-'], "_");

    match stripped.as_str() {
        "PER" | "PERSON" | "NAME" | "FULL_NAME" | "CUSTOMER_NAME" | "FIRST_NAME" | "LAST_NAME"
        | "GIVENNAME" | "SURNAME" | "NAMA" => Some(EntityType::Person),
        "ADDR" | "ADDRESS" | "STREET_ADDRESS" | "HOME_ADDRESS" | "POSTAL_ADDRESS"
        | "SHIPPING_ADDRESS" | "STREET" | "BUILDINGNUM" | "ALAMAT" => Some(EntityType::Address),
        "LOC" | "LOCATION" | "GPE" | "CITY" | "PROVINCE" | "STATE" | "COUNTRY" | "REGION"
        | "FAC" | "LOKASI" => Some(EntityType::Location),
        "ORG" | "ORGANIZATION" | "ORGANISATION" | "COMPANY" | "MERCHANT" | "STORE"
        | "PERUSAHAAN" => Some(EntityType::Organization),
        "SOCIAL_HANDLE" | "SOCIAL" | "USERNAME" | "HANDLE" | "INSTAGRAM" | "TWITTER" | "TIKTOK"
        | "TELEGRAM" => Some(EntityType::SocialHandle),
        "EMAIL" | "EMAIL_ADDRESS" => Some(EntityType::Email),
        "PHONE" | "PHONE_NUMBER" | "TELEPHONENUM" => Some(EntityType::Custom("PHONE".to_string())),
        _ => None,
    }
}

/// Pluggable Named Entity Recognizer interface (Stage 4 of the cascading sieve).
///
/// Implementations must be thread-safe (`Send + Sync`) so a compiled
/// [`crate::PiiScanner`] can be shared across worker threads and HTTP handlers.
pub trait EntityRecognizer: Send + Sync {
    /// Human-readable recognizer name (used in logs and [`NerSpan::source`]).
    fn name(&self) -> &str;

    /// Detects entity spans in `text`, optionally guided by a parent JSON/MCP
    /// `key_context` (e.g. `"customer_name"`, `"shipping_address"`).
    fn recognize(&self, text: &str, key_context: Option<&str>) -> Vec<NerSpan>;
}

/// Deterministically merges structured DFA matches with probabilistic NER spans.
///
/// Resolution rules:
/// 1. Structured `dfa_matches` always win over any overlapping [`NerSpan`].
/// 2. Invalid spans (out of bounds, non-UTF-8 boundaries, empty, below
///    `config.min_confidence`, or disabled entity type) are discarded.
/// 3. Surviving `ADDRESS` spans supersede strictly contained constituent NER
///    sub-spans (e.g. an inner `LOCATION` city or `PERSON` street name with a
///    higher uncalibrated softmax score) so composite addresses are preserved.
/// 4. Among remaining overlapping NER spans, higher confidence wins, then longer
///    byte span, then earlier start offset.
/// 5. Returned matches are sorted by `start` ascending and non-overlapping.
pub fn merge_matches(
    text: &str,
    dfa_matches: Vec<EntityMatch>,
    ner_spans: &[NerSpan],
    config: &NerConfig,
) -> Vec<EntityMatch> {
    if ner_spans.is_empty() {
        return dfa_matches;
    }

    let mut candidates: Vec<&NerSpan> = ner_spans
        .iter()
        .filter(|s| {
            s.start < s.end
                && s.end <= text.len()
                && text.is_char_boundary(s.start)
                && text.is_char_boundary(s.end)
                && s.confidence >= config.min_confidence
                && config.is_entity_enabled(&s.entity_type)
                && !is_already_redacted_token(&text[s.start..s.end])
                && !dfa_matches
                    .iter()
                    .any(|dfa| spans_overlap(s.start, s.end, dfa.start, dfa.end))
        })
        .collect();

    // Suppress shorter constituent NER spans that overlap a surviving composite
    // ADDRESS span (contained or boundary-overlapping) so high-confidence inner
    // tokens (e.g. ONNX LOCATION/PERSON/ORG on a city or street fragment) do not
    // discard the full address.
    let address_bounds: Vec<(usize, usize)> = candidates
        .iter()
        .filter(|s| s.entity_type == EntityType::Address)
        .map(|s| (s.start, s.end))
        .collect();
    if !address_bounds.is_empty() {
        candidates.retain(|s| {
            !address_bounds.iter().any(|&(a_start, a_end)| {
                spans_overlap(a_start, a_end, s.start, s.end)
                    && (a_end - a_start) > (s.end - s.start)
                    && matches!(
                        s.entity_type,
                        EntityType::Location | EntityType::Person | EntityType::Organization
                    )
            })
        });
    }

    // Sort candidates: highest confidence first, then longest span, then earliest start.
    candidates.sort_by(|a, b| {
        b.confidence
            .total_cmp(&a.confidence)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut accepted: Vec<EntityMatch> = dfa_matches;
    for span in candidates {
        let overlaps = accepted
            .iter()
            .any(|existing| spans_overlap(span.start, span.end, existing.start, existing.end));
        if !overlaps {
            accepted.push(EntityMatch {
                entity_type: span.entity_type.clone(),
                start: span.start,
                end: span.end,
            });
        }
    }

    accepted.sort_by_key(|m| (m.start, m.end));
    accepted
}

/// Returns true iff half-open intervals `[a_start, a_end)` and `[b_start, b_end)` overlap.
#[inline]
pub(crate) fn spans_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start < b_end && b_start < a_end
}

#[inline]
pub(crate) fn is_already_redacted_token(slice: &str) -> bool {
    let t = slice.trim();
    t.starts_with('<')
        && t.ends_with('>')
        && t.len() >= 4
        && t[1..t.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b':')
}

// ---------------------------------------------------------------------------
// Built-in Zero-ML Contextual NER Recognizer (Indonesian + English)
// ---------------------------------------------------------------------------

/// Zero-dependency, Wasm-compatible contextual NER recognizer optimized for
/// Indonesian & English social media / WhatsApp customer service messages.
///
/// Detects:
/// - `PERSON`: self-introductions (`nama saya ...`, `my name is ...`), labels
///   (`atas nama ...`, `penerima: ...`, `recipient: ...`), and honorifics
///   (`Bapak/Ibu/Kak/Mas/Mbak/Mr./Ms./Dr. ...`).
/// - `ADDRESS`: Indonesian street/residential addresses (`Jl./Jalan/Perum/Komp ... RT/RW ...`),
///   English street addresses (`742 Evergreen Terrace, Apt 4B`), and cue-led
///   addresses (`alamat: ...`, `kirim ke ...`, `ship to: ...`).
/// - `ORGANIZATION`: Indonesian legal/store entities (`PT/CV/UD/Toko/Apotek/Klinik ...`)
///   and English/international corporate suffixes (`... Inc./LLC/Ltd./Pte Ltd/Sdn Bhd`).
/// - `LOCATION`: curated Indonesian & international cities/provinces/regions
///   (Title Case or cue-led) and JSON location keys.
/// - `SOCIAL_HANDLE`: `@username` handles (Instagram/TikTok/X/Telegram/WhatsApp)
///   with email exclusion.
pub struct ContextualNerRecognizer {
    social_handle_re: Regex,
    id_address_re: Regex,
    en_address_re: Regex,
    address_cue_re: Regex,
    person_cue_re: Regex,
    self_intro_re: Regex,
    person_trailing_verb_re: Regex,
    honorific_re: Regex,
    id_org_re: Regex,
    en_org_re: Regex,
    location_re: Regex,
}

impl Default for ContextualNerRecognizer {
    fn default() -> Self {
        Self::new()
    }
}

/// JSON/MCP object keys that strongly indicate a specific NER entity type.
const PERSON_KEYS: &[&str] = &[
    "name",
    "full_name",
    "fullname",
    "customer_name",
    "recipient_name",
    "sender_name",
    "first_name",
    "last_name",
    "contact_name",
    "profile_name",
    "wa_name",
    "nama",
    "nama_lengkap",
    "nama_penerima",
    "nama_pengirim",
    "atas_nama",
];

const ADDRESS_KEYS: &[&str] = &[
    "address",
    "street_address",
    "shipping_address",
    "billing_address",
    "home_address",
    "delivery_address",
    "postal_address",
    "alamat",
    "alamat_pengiriman",
    "alamat_rumah",
    "alamat_kirim",
    "domisili",
];

const LOCATION_KEYS: &[&str] = &[
    "city",
    "province",
    "region",
    "location",
    "kota",
    "provinsi",
    "kabupaten",
    "kecamatan",
    "kelurahan",
    "lokasi",
    "wilayah",
];

const ORG_KEYS: &[&str] = &[
    "company",
    "company_name",
    "organization",
    "organisation",
    "org_name",
    "store_name",
    "merchant",
    "merchant_name",
    "perusahaan",
    "instansi",
];

const SOCIAL_HANDLE_KEYS: &[&str] = &[
    "username",
    "handle",
    "social_handle",
    "instagram",
    "twitter",
    "tiktok",
    "telegram",
    "ig_handle",
    "wa_handle",
];

/// Lowercase stopwords that terminate a cue-led person name span so casual
/// WhatsApp phrasing (e.g. `"Halo Pak, tolong cek pesanan"` or
/// `"nama saya Budi mau tanya"`) never over-captures verbs or nouns.
const PERSON_STOPWORDS: &[&str] = &[
    // Indonesian
    "yang",
    "dan",
    "atau",
    "di",
    "ke",
    "dari",
    "untuk",
    "dengan",
    "pada",
    "dalam",
    "ini",
    "itu",
    "saya",
    "aku",
    "kami",
    "kita",
    "anda",
    "kamu",
    "dia",
    "mereka",
    "mau",
    "ingin",
    "butuh",
    "perlu",
    "bisa",
    "dapat",
    "boleh",
    "tolong",
    "mohon",
    "silakan",
    "silahkan",
    "sudah",
    "udah",
    "belum",
    "blm",
    "sedang",
    "lagi",
    "akan",
    "telah",
    "ada",
    "tidak",
    "nggak",
    "gak",
    "ga",
    "bukan",
    "jangan",
    "kalau",
    "kalo",
    "jika",
    "bila",
    "karena",
    "karna",
    "sebab",
    "tapi",
    "tetapi",
    "namun",
    "juga",
    "saja",
    "aja",
    "dong",
    "deh",
    "nih",
    "sih",
    "ya",
    "yah",
    "kak",
    "kakak",
    "pak",
    "bapak",
    "bu",
    "ibu",
    "mas",
    "mbak",
    "mba",
    "bang",
    "abang",
    "ci",
    "cici",
    "koh",
    "ko",
    "koko",
    "gan",
    "agan",
    "sis",
    "sista",
    "bro",
    "om",
    "tante",
    "teh",
    "teteh",
    "kang",
    "akang",
    "neng",
    "min",
    "admin",
    "cs",
    "halo",
    "hai",
    "selamat",
    "pagi",
    "siang",
    "sore",
    "malam",
    "terima",
    "kasih",
    "makasih",
    "thanks",
    "alamat",
    "nomor",
    "no",
    "hp",
    "wa",
    "whatsapp",
    "email",
    "paket",
    "pesanan",
    "order",
    "orderan",
    "invoice",
    "resi",
    "barang",
    "produk",
    "transaksi",
    "pembayaran",
    "bayar",
    "transfer",
    "kirim",
    "pengiriman",
    "komplain",
    "keluhan",
    "kendala",
    "tanya",
    "cek",
    "bantu",
    "bantuan",
    "info",
    "informasi",
    "status",
    "refund",
    "retur",
    "domisili",
    "tinggal",
    "nik",
    "ktp",
    "npwp",
    "rekening",
    // English
    "the",
    "and",
    "or",
    "in",
    "on",
    "at",
    "to",
    "from",
    "for",
    "with",
    "about",
    "regarding",
    "is",
    "am",
    "are",
    "was",
    "were",
    "be",
    "been",
    "have",
    "has",
    "had",
    "do",
    "does",
    "did",
    "can",
    "could",
    "would",
    "should",
    "will",
    "shall",
    "may",
    "might",
    "must",
    "need",
    "want",
    "please",
    "help",
    "check",
    "track",
    "cancel",
    "refund",
    "return",
    "order",
    "package",
    "delivery",
    "shipping",
    "address",
    "phone",
    "number",
    "email",
    "account",
    "invoice",
    "payment",
    "issue",
    "problem",
    "question",
    "calling",
    "writing",
    "asking",
    "reaching",
    "contacting",
    "here",
    "there",
    "my",
    "your",
    "our",
    "their",
    "this",
    "that",
    "hi",
    "hello",
    "hey",
    "good",
    "morning",
    "afternoon",
    "evening",
    "thank",
    "you",
    "sorry",
    "excuse",
    "me",
    "just",
    "still",
    "already",
    "not",
    "no",
    "yes",
    "ok",
    "okay",
    "as",
    "by",
    "of",
];

/// Clause-breaking keywords that stop a free-text address span from swallowing
/// the rest of a chat message.
const ADDRESS_STOP_MARKERS: &[&str] = &[
    " tolong ",
    " mohon ",
    " terima kasih",
    " makasih",
    " ya kak",
    " ya min",
    " please ",
    " thanks",
    " thank you",
    " nomor hp",
    " no hp",
    " no. hp",
    " no wa",
    " whatsapp",
    " phone ",
    " email ",
    ", email",
    " ig ",
    ", ig ",
    " instagram",
    " tiktok",
    " twitter",
    " telegram",
    " atas nama ",
    " a.n. ",
    " a/n ",
    " penerima ",
    " recipient ",
    " nama ",
];

/// Lowercase store/merchant prefixes that precede a person-like business name
/// (e.g. `"Warung Bu Siti"`, `"Bakso Pak Kumis"`, `"Toko Pak Budi"`), used to
/// prevent honorific cues from misclassifying merchant names as `PERSON`.
const STORE_PREFIXES: &[&str] = &[
    "warung",
    "warteg",
    "bakso",
    "soto",
    "sate",
    "mie",
    "nasi",
    "ayam",
    "kedai",
    "depot",
    "kafe",
    "cafe",
    "kopi",
    "resto",
    "restoran",
    "rm",
    "makan",
    "toko",
    "kios",
    "lapak",
    "outlet",
    "gerai",
    "bengkel",
    "laundry",
    "salon",
    "barbershop",
    "butik",
    "konter",
    "counter",
    "grosir",
    "minimarket",
    "supermarket",
    "mart",
    "apotek",
    "klinik",
    "pt",
    "cv",
    "ud",
];

impl ContextualNerRecognizer {
    pub fn new() -> Self {
        let meta_config = Config::new()
            .nfa_size_limit(Some(4 * 1024 * 1024))
            .dfa_size_limit(Some(1024 * 1024));

        let build = |pat: &str| {
            Regex::builder()
                .configure(meta_config.clone())
                .build(pat)
                .expect("builtin contextual NER regex must compile")
        };

        // Social handle: @username (validated against preceding char so emails are excluded)
        let social_handle_re = build(r"@[A-Za-z0-9_][A-Za-z0-9._]{1,29}");

        // Indonesian street / residential address starting at street/complex prefix
        let id_address_re = build(
            r"(?i-u:\b(?:Jl\.?|Jln\.?|Jalan|Gg\.?|Gang|Komplek|Komp\.?|Perum\.?|Perumahan|Kav\.?|Ruko|Cluster)\s+[A-Za-z0-9])[^\n;!?@]{3,140}",
        );

        // English street address: house number + street name + street suffix + optional unit/city/state/zip
        let en_address_re = build(
            r"(?i-u:\b\d{1,6}\s+(?:[NSEW]\.?\s+)?(?:[A-Za-z0-9'\-\.]+\s+){1,4}(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Lane|Ln\.?|Drive|Dr\.?|Court|Ct\.?|Way|Place|Pl\.?|Terrace|Ter\.?|Parkway|Pkwy\.?|Circle|Cir\.?)(?:[,\s]+(?:Apt\.?|Apartment|Suite|Ste\.?|Unit|Floor|Fl\.?|#)\s*[A-Za-z0-9\-]+)?(?:,\s*[A-Za-z][A-Za-z\s\.]{1,30}(?:,\s*[A-Z]{2}(?:\s+\d{5}(?:-\d{4})?)?)?)?)",
        );

        // Cue-led address (colon/equals or delivery phrasing)
        let address_cue_re = build(
            r"(?i-u:\b(?:alamat(?:\s+(?:pengiriman|rumah|kirim|lengkap|tujuan))?|domisili|(?:shipping|billing|home|delivery|street)\s+address|address)\s*[:=]\s*)",
        );

        // Explicit person intro / label cues
        let person_cue_re = build(
            r"(?i-u:\b(?:nama\s+saya(?:\s+adalah)?|nama\s+lengkap|nama\s+penerima|nama\s+pengirim|atas\s+nama|a\.n\.?|a/n|dengan\s+saya|perkenalkan\s+saya|penerima|pengirim|nama|my\s+name\s+is|full\s+name|customer\s+name|recipient|sender|contact\s+name|attn|name)\s*(?:[:=]\s*|\s+))",
        );

        // Mid-sentence bare Indonesian self-introduction (`saya Budi Santoso`, `aku Dewi`)
        // Requires capitalized following name tokens and excludes acronyms/locations.
        let self_intro_re = build(r"(?i-u:\b(?:saya|aku)[ \t]+)");

        // Trailing-verb Indonesian customer-service cue (`Budi Santoso yang pesen`, `Dewi yang transfer`)
        let person_trailing_verb_re = build(
            r"\b[A-Z][a-z']{1,20}(?:[ \t]+[A-Z][a-z']{1,20}){0,2}[ \t]+(?i-u:yang[ \t]+(?:pesen|pesan|order|beli|transfer|bayar|kirim|chat|hubungi|komplain|tanya))\b",
        );

        // Honorific / salutation cues (case-insensitive cue, requires capitalized name token following)
        let honorific_re = build(
            r"(?i-u:\b(?:Bapak|Bpk\.?|Ibu|Bu|Pak|Mas|Mbak|Mba|Kak|Kakak|Bang|Abang|Ci|Cici|Koh|Ko|Koko|Gan|Agan|Sis|Sista|Bro|Om|Tante|Teh|Teteh|Kang|Akang|Neng|Cak|Ning|Sdr\.?|Sdri\.?|Mr\.?|Mrs\.?|Ms\.?|Miss|Dr\.?|Prof\.?))[ \t]+",
        );

        // Indonesian organization & merchant prefixes
        let id_org_re = build(
            r"\b(?:PT\.?|CV\.?|UD\.?|Yayasan|Koperasi|Toko|Apotek|Klinik|RSUD|Rumah[ \t]+Sakit|Rumah[ \t]+Makan|RM\.?|Warung|Warteg|Bakso|Soto|Sate|Kedai|Depot|Resto|Restoran|Bengkel|Laundry|Salon|Barbershop|Kios|Lapak)[ \t]+[A-Z][A-Za-z0-9&'\-]*(?:[ \t]+[A-Z0-9][A-Za-z0-9&'\-\.]*){0,5}",
        );

        // English / international organization suffixes
        let en_org_re = build(
            r"\b[A-Z][A-Za-z0-9&'\-]*(?:[ \t]+[A-Z][A-Za-z0-9&'\-]*){0,4}[ \t]+(?:Inc\.?|LLC|Ltd\.?|Corp\.?|Corporation|Pte\.?[ \t]+Ltd\.?|Sdn\.?[ \t]+Bhd\.?|GmbH|PLC)\b",
        );

        // Curated Indonesian + SEA + global major cities/provinces (longest-first alternation)
        let location_re = build(
            r"\b(?:Jakarta[ \t]+Selatan|Jakarta[ \t]+Pusat|Jakarta[ \t]+Barat|Jakarta[ \t]+Timur|Jakarta[ \t]+Utara|Bandar[ \t]+Lampung|Tangerang[ \t]+Selatan|Jawa[ \t]+Barat|Jawa[ \t]+Tengah|Jawa[ \t]+Timur|Sumatera[ \t]+Utara|Sumatera[ \t]+Barat|Sumatera[ \t]+Selatan|Kalimantan[ \t]+Timur|Kalimantan[ \t]+Selatan|Kalimantan[ \t]+Barat|Sulawesi[ \t]+Selatan|Sulawesi[ \t]+Utara|Nusa[ \t]+Tenggara[ \t]+Barat|Nusa[ \t]+Tenggara[ \t]+Timur|DKI[ \t]+Jakarta|DI[ \t]+Yogyakarta|Kuala[ \t]+Lumpur|San[ \t]+Francisco|Los[ \t]+Angeles|New[ \t]+York|Jakarta|Surabaya|Bandung|Medan|Semarang|Makassar|Palembang|Tangerang|Depok|Bekasi|Bogor|Yogyakarta|Jogjakarta|Jogja|Denpasar|Malang|Surakarta|Solo|Balikpapan|Banjarmasin|Pontianak|Manado|Batam|Pekanbaru|Padang|Samarinda|Cirebon|Tasikmalaya|Serang|Mataram|Kupang|Jayapura|Ambon|Bali|Lombok|Singapore|Singapura|Bangkok|Manila|London|Berlin|Paris|Tokyo|Sydney)\b",
        );

        Self {
            social_handle_re,
            id_address_re,
            en_address_re,
            address_cue_re,
            person_cue_re,
            self_intro_re,
            person_trailing_verb_re,
            honorific_re,
            id_org_re,
            en_org_re,
            location_re,
        }
    }

    fn detect_from_key_context(&self, text: &str, key: &str) -> Option<NerSpan> {
        let trimmed = text.trim();
        if trimmed.is_empty()
            || is_already_redacted_token(trimmed)
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("false")
            || trimmed.eq_ignore_ascii_case("null")
            || trimmed.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }

        let start = text.find(trimmed)?;
        let end = start + trimmed.len();
        let key_bytes = key.as_bytes();

        let matched_type = if ADDRESS_KEYS
            .iter()
            .any(|k| contains_key_fragment(key_bytes, k.as_bytes()))
        {
            Some(EntityType::Address)
        } else if PERSON_KEYS
            .iter()
            .any(|k| contains_key_fragment(key_bytes, k.as_bytes()))
        {
            Some(EntityType::Person)
        } else if SOCIAL_HANDLE_KEYS
            .iter()
            .any(|k| contains_key_fragment(key_bytes, k.as_bytes()))
        {
            Some(EntityType::SocialHandle)
        } else if ORG_KEYS
            .iter()
            .any(|k| contains_key_fragment(key_bytes, k.as_bytes()))
        {
            Some(EntityType::Organization)
        } else if LOCATION_KEYS
            .iter()
            .any(|k| contains_key_fragment(key_bytes, k.as_bytes()))
        {
            Some(EntityType::Location)
        } else {
            None
        };

        matched_type.map(|entity_type| NerSpan::new(entity_type, start, end, 0.90, self.name()))
    }

    fn scan_social_handles(&self, text: &str, out: &mut Vec<NerSpan>) {
        let bytes = text.as_bytes();
        let mut pos = 0;
        while pos < text.len() {
            let input = Input::new(text).span(pos..text.len());
            let Some(m) = self.social_handle_re.find(input) else {
                break;
            };
            let start = m.start();
            let mut end = m.end();

            // Exclude email addresses: preceding byte must not be part of an email local-part.
            let prev_ok = start == 0 || {
                let p = bytes[start - 1];
                !(p.is_ascii_alphanumeric() || matches!(p, b'.' | b'_' | b'+' | b'-' | b'%'))
            };

            if prev_ok {
                // Trim trailing punctuation like sentence-ending periods.
                while end > start + 2 && bytes[end - 1] == b'.' {
                    end -= 1;
                }
                let handle = &text[start + 1..end];
                // Reject bare domain-like strings such as `@gmail.com` if somehow standalone
                let looks_like_email_domain = handle.ends_with(".com")
                    || handle.ends_with(".co.id")
                    || handle.ends_with(".org")
                    || handle.ends_with(".net");
                if handle.len() >= 2 && !looks_like_email_domain {
                    out.push(NerSpan::new(
                        EntityType::SocialHandle,
                        start,
                        end,
                        0.88,
                        self.name(),
                    ));
                }
            }

            pos = m.end();
        }
    }

    fn scan_addresses(&self, text: &str, out: &mut Vec<NerSpan>) {
        // 1. Indonesian street / residential addresses
        let mut pos = 0;
        while pos < text.len() {
            let input = Input::new(text).span(pos..text.len());
            let Some(m) = self.id_address_re.find(input) else {
                break;
            };
            let raw = &text[m.start()..m.end()];
            let trimmed_end = trim_address_clause(raw);
            if trimmed_end >= 6 {
                out.push(NerSpan::new(
                    EntityType::Address,
                    m.start(),
                    m.start() + trimmed_end,
                    0.85,
                    self.name(),
                ));
                pos = m.start() + trimmed_end;
            } else {
                pos = m.end();
            }
        }

        // 2. English street addresses
        pos = 0;
        while pos < text.len() {
            let input = Input::new(text).span(pos..text.len());
            let Some(m) = self.en_address_re.find(input) else {
                break;
            };
            let raw = &text[m.start()..m.end()];
            let trimmed_end = trim_trailing_punct(raw);
            if trimmed_end >= 6 {
                out.push(NerSpan::new(
                    EntityType::Address,
                    m.start(),
                    m.start() + trimmed_end,
                    0.85,
                    self.name(),
                ));
            }
            pos = m.end();
        }

        // 3. Explicit cue-led addresses (`alamat: ...`, `shipping address: ...`)
        pos = 0;
        while pos < text.len() {
            let input = Input::new(text).span(pos..text.len());
            let Some(m) = self.address_cue_re.find(input) else {
                break;
            };
            let value_start = m.end();
            if value_start < text.len() {
                let rest = &text[value_start..];
                let line_end = rest
                    .find(['\n', '\r', ';', '?', '!'])
                    .unwrap_or(rest.len())
                    .min(160);
                let clause = &rest[..line_end];
                let trimmed_len = trim_address_clause(clause);
                if trimmed_len >= 5 {
                    out.push(NerSpan::new(
                        EntityType::Address,
                        value_start,
                        value_start + trimmed_len,
                        0.82,
                        self.name(),
                    ));
                    pos = value_start + trimmed_len;
                    continue;
                }
            }
            pos = m.end();
        }
    }

    fn scan_persons(&self, text: &str, out: &mut Vec<NerSpan>) {
        // 1. Explicit intro / label cues (`nama saya Budi Santoso`, `my name is Sarah Johnson`, `atas nama ...`)
        let mut pos = 0;
        while pos < text.len() {
            let input = Input::new(text).span(pos..text.len());
            let Some(m) = self.person_cue_re.find(input) else {
                break;
            };
            let cue_str = &text[m.start()..m.end()];
            let is_colon_cue = cue_str.contains(':') || cue_str.contains('=');
            let value_start = m.end();
            if let Some(span_end) = extract_person_name_span(text, value_start, !is_colon_cue, true)
            {
                out.push(NerSpan::new(
                    EntityType::Person,
                    value_start,
                    span_end,
                    if is_colon_cue { 0.88 } else { 0.84 },
                    self.name(),
                ));
                pos = span_end;
            } else {
                pos = m.end();
            }
        }

        // 2. Mid-sentence bare Indonesian self-introduction (`saya Budi Santoso`, `aku Dewi`)
        pos = 0;
        while pos < text.len() {
            let input = Input::new(text).span(pos..text.len());
            let Some(m) = self.self_intro_re.find(input) else {
                break;
            };
            let value_start = m.end();
            if let Some(span_end) = extract_person_name_span(text, value_start, true, false) {
                let candidate = &text[value_start..span_end];
                let first_word_lower = candidate
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let already_covered = out.iter().any(|s| {
                    s.entity_type == EntityType::Person
                        && spans_overlap(s.start, s.end, value_start, span_end)
                });
                if !already_covered
                    && !self.location_re.is_match(candidate)
                    && !STORE_PREFIXES.contains(&first_word_lower.as_str())
                {
                    out.push(NerSpan::new(
                        EntityType::Person,
                        value_start,
                        span_end,
                        0.78,
                        self.name(),
                    ));
                    pos = span_end;
                    continue;
                }
            }
            pos = m.end();
        }

        // 3. Honorific / salutation cues (`Bapak Budi Santoso`, `bang Riko`, `ci Mei`, `Mr. John Doe`)
        pos = 0;
        while pos < text.len() {
            let input = Input::new(text).span(pos..text.len());
            let Some(m) = self.honorific_re.find(input) else {
                break;
            };
            // Skip merchant/store names like "Warung Bu Siti" or "Bakso Pak Kumis".
            if preceded_by_store_prefix(text, m.start()) {
                pos = m.end();
                continue;
            }
            let value_start = m.end();
            // For honorifics, require capitalized words to avoid false positives on
            // casual sentences like `"Kak tolong cek pesanan"` or `"Pak saya mau tanya"`.
            if let Some(span_end) = extract_person_name_span(text, value_start, true, false) {
                let candidate = &text[value_start..span_end];
                let already_covered = out.iter().any(|s| {
                    s.entity_type == EntityType::Person
                        && spans_overlap(s.start, s.end, value_start, span_end)
                });
                if !already_covered && !self.location_re.is_match(candidate) {
                    out.push(NerSpan::new(
                        EntityType::Person,
                        value_start,
                        span_end,
                        0.80,
                        self.name(),
                    ));
                    pos = span_end;
                    continue;
                }
            }
            pos = m.end();
        }

        // 4. Trailing-verb Indonesian CS cues (`Budi Santoso yang pesen`, `Dewi yang transfer`)
        pos = 0;
        while pos < text.len() {
            let input = Input::new(text).span(pos..text.len());
            let Some(m) = self.person_trailing_verb_re.find(input) else {
                break;
            };
            let matched = &text[m.start()..m.end()];
            let lower_matched = matched.to_ascii_lowercase();
            if let Some(yang_off) = lower_matched.find(" yang ") {
                let candidate = matched[..yang_off].trim_end();
                let span_start = m.start();
                let span_end = m.start() + candidate.len();
                let all_words_valid = !candidate.is_empty()
                    && candidate.split_whitespace().all(|w| {
                        let wl = w.to_ascii_lowercase();
                        !PERSON_STOPWORDS.contains(&wl.as_str())
                            && !STORE_PREFIXES.contains(&wl.as_str())
                    });
                let already_covered = out.iter().any(|s| {
                    s.entity_type == EntityType::Person
                        && spans_overlap(s.start, s.end, span_start, span_end)
                });
                if all_words_valid
                    && !already_covered
                    && !preceded_by_store_prefix(text, span_start)
                    && !self.location_re.is_match(candidate)
                {
                    out.push(NerSpan::new(
                        EntityType::Person,
                        span_start,
                        span_end,
                        0.78,
                        self.name(),
                    ));
                }
            }
            pos = m.end();
        }
    }

    fn scan_organizations(&self, text: &str, out: &mut Vec<NerSpan>) {
        for re in [&self.id_org_re, &self.en_org_re] {
            let mut pos = 0;
            while pos < text.len() {
                let input = Input::new(text).span(pos..text.len());
                let Some(m) = re.find(input) else {
                    break;
                };
                let raw = &text[m.start()..m.end()];
                let trimmed_len = trim_trailing_punct(raw);
                if trimmed_len >= 4 {
                    out.push(NerSpan::new(
                        EntityType::Organization,
                        m.start(),
                        m.start() + trimmed_len,
                        0.82,
                        self.name(),
                    ));
                }
                pos = m.end();
            }
        }
    }

    fn scan_locations(&self, text: &str, out: &mut Vec<NerSpan>) {
        let mut pos = 0;
        while pos < text.len() {
            let input = Input::new(text).span(pos..text.len());
            let Some(m) = self.location_re.find(input) else {
                break;
            };
            out.push(NerSpan::new(
                EntityType::Location,
                m.start(),
                m.end(),
                0.76,
                self.name(),
            ));
            pos = m.end();
        }
    }
}

impl EntityRecognizer for ContextualNerRecognizer {
    fn name(&self) -> &str {
        "contextual-ner"
    }

    fn recognize(&self, text: &str, key_context: Option<&str>) -> Vec<NerSpan> {
        let mut spans = Vec::new();

        if let Some(key) = key_context {
            if let Some(span) = self.detect_from_key_context(text, key) {
                spans.push(span);
                return spans;
            }
        }

        self.scan_social_handles(text, &mut spans);
        self.scan_addresses(text, &mut spans);
        self.scan_persons(text, &mut spans);
        self.scan_organizations(text, &mut spans);
        self.scan_locations(text, &mut spans);

        spans
    }
}

/// Extracts a 1..=4 word person name starting at `start` in `text`.
///
/// - When `allow_lowercase_after_cue` is `true`, lowercase names after explicit
///   cues like `"nama saya budi santoso"` are accepted (still rejecting stopwords).
/// - When `allow_lowercase_after_cue` is `false` (e.g. after honorifics like
///   `"Pak"` / `"Kak"`), every word must start with an uppercase ASCII/Unicode
///   letter to avoid capturing ordinary prose.
fn extract_person_name_span(
    text: &str,
    start: usize,
    stop_on_comma: bool,
    allow_lowercase_after_cue: bool,
) -> Option<usize> {
    if start >= text.len() {
        return None;
    }

    let mut cur = start;
    let mut last_word_end: Option<usize> = None;
    let mut word_count = 0usize;

    while cur < text.len() && word_count < 4 {
        // Consume single spaces between name tokens (not newlines)
        if word_count > 0 {
            let ws_start = cur;
            while cur < text.len() && text.as_bytes()[cur] == b' ' {
                cur += 1;
            }
            if cur == ws_start || cur >= text.len() {
                break;
            }
        }

        // Read next token
        let tok_start = cur;
        for (off, ch) in text[tok_start..].char_indices() {
            if ch.is_alphabetic() || matches!(ch, '\'' | '-' | '.') {
                cur = tok_start + off + ch.len_utf8();
            } else {
                break;
            }
        }

        if cur == tok_start {
            break;
        }

        // Strip trailing period if not a single-letter initial like "A."
        let mut tok_end = cur;
        while tok_end > tok_start && text.as_bytes()[tok_end - 1] == b'.' {
            let without_dot = &text[tok_start..tok_end - 1];
            if without_dot.chars().count() == 1 && without_dot.chars().all(|c| c.is_uppercase()) {
                break; // Keep initial like "M."
            }
            tok_end -= 1;
        }

        if tok_end <= tok_start {
            break;
        }

        let token = &text[tok_start..tok_end];
        let lower = token.to_ascii_lowercase();

        // Reject stopwords and short connector words
        if PERSON_STOPWORDS.contains(&lower.as_str()) {
            break;
        }

        // Reject tokens that look like honorifics starting a new phrase or pure punctuation
        let first_char = token.chars().next()?;
        if !first_char.is_alphabetic() {
            break;
        }

        if !allow_lowercase_after_cue {
            if !first_char.is_uppercase() {
                break;
            }
            // Reject all-uppercase acronyms (e.g. BCA, JNE, COD, KTP, WA) after
            // weak cues like bare "saya" or honorifics.
            let alpha_count = token.chars().filter(|c| c.is_alphabetic()).count();
            if alpha_count >= 2
                && token
                    .chars()
                    .filter(|c| c.is_alphabetic())
                    .all(|c| c.is_uppercase())
            {
                break;
            }
        }

        // Require at least 2 chars for the first word unless it's a capitalized initial
        if word_count == 0 && token.chars().count() < 2 {
            break;
        }

        word_count += 1;
        last_word_end = Some(tok_end);

        // If a trailing sentence-ending period was stripped from this token, stop here.
        if tok_end < cur {
            break;
        }

        // If followed immediately by sentence/clause punctuation, stop after this word
        if cur < text.len() {
            let next_byte = text.as_bytes()[cur];
            if matches!(
                next_byte,
                b'\n' | b'\r' | b';' | b'?' | b'!' | b')' | b']' | b'"'
            ) || (stop_on_comma && next_byte == b',')
            {
                break;
            }
            // Period followed by whitespace or end-of-text ends the sentence
            if next_byte == b'.'
                && (cur + 1 >= text.len() || text.as_bytes()[cur + 1].is_ascii_whitespace())
            {
                break;
            }
        }
    }

    last_word_end
}

/// Returns `true` if the token immediately preceding `offset` (ignoring
/// horizontal whitespace and a trailing `.`) is a known Indonesian store or
/// merchant prefix (e.g. `"Warung Bu Siti"`, `"Bakso Pak Kumis"`).
fn preceded_by_store_prefix(text: &str, offset: usize) -> bool {
    let prefix = text[..offset].trim_end_matches([' ', '\t']);
    if prefix.is_empty() {
        return false;
    }
    let last_word = prefix
        .rsplit(|c: char| !c.is_alphabetic() && c != '.')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    STORE_PREFIXES.contains(&last_word.as_str())
}

/// Trims a candidate address slice at conversational clause markers and trailing punctuation.
fn trim_address_clause(raw: &str) -> usize {
    let lower = raw.to_ascii_lowercase();
    let mut end = raw.len();

    for marker in ADDRESS_STOP_MARKERS {
        if let Some(idx) = lower.find(marker) {
            if idx < end {
                end = idx;
            }
        }
    }

    // Also stop at a period followed by a space + non-address continuation when not an abbreviation
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i + 2 < end {
        if bytes[i] == b'.' && bytes[i + 1] == b' ' {
            let prefix = &raw[..i];
            let last_word = prefix
                .rsplit(|c: char| !c.is_alphabetic())
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_addr_abbrev = matches!(
                last_word.as_str(),
                "jl" | "jln"
                    | "gg"
                    | "no"
                    | "rt"
                    | "rw"
                    | "kel"
                    | "kec"
                    | "kab"
                    | "komp"
                    | "perum"
                    | "kav"
                    | "st"
                    | "ave"
                    | "rd"
                    | "blvd"
                    | "ln"
                    | "dr"
                    | "ct"
                    | "pl"
                    | "ter"
                    | "apt"
                    | "ste"
                    | "fl"
            );
            if !is_addr_abbrev {
                end = i;
                break;
            }
        }
        i += 1;
    }

    trim_trailing_punct(&raw[..end])
}

fn trim_trailing_punct(s: &str) -> usize {
    let mut end = s.len();
    while end > 0 {
        let b = s.as_bytes()[end - 1];
        if matches!(
            b,
            b' ' | b'\t' | b',' | b'.' | b';' | b':' | b')' | b']' | b'"'
        ) {
            end -= 1;
        } else {
            break;
        }
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_standard_ner_labels() {
        assert_eq!(normalize_ner_label("B-PER"), Some(EntityType::Person));
        assert_eq!(normalize_ner_label("I-PERSON"), Some(EntityType::Person));
        assert_eq!(normalize_ner_label("ADDRESS"), Some(EntityType::Address));
        assert_eq!(normalize_ner_label("B-LOC"), Some(EntityType::Location));
        assert_eq!(normalize_ner_label("GPE"), Some(EntityType::Location));
        assert_eq!(normalize_ner_label("I-ORG"), Some(EntityType::Organization));
        assert_eq!(
            normalize_ner_label("SOCIAL_HANDLE"),
            Some(EntityType::SocialHandle)
        );
        assert_eq!(normalize_ner_label("O"), None);
    }

    #[test]
    fn whatsapp_indonesian_customer_service_message() {
        let ner = ContextualNerRecognizer::new();
        let msg = "Halo kak, nama saya Budi Santoso, alamat kirim ke Jl. Sudirman No. 45 RT 02/RW 05, Jakarta Selatan. IG saya @budi.santoso99";
        let spans = ner.recognize(msg, None);

        let persons: Vec<&str> = spans
            .iter()
            .filter(|s| s.entity_type == EntityType::Person)
            .map(|s| &msg[s.start..s.end])
            .collect();
        assert_eq!(persons, vec!["Budi Santoso"]);

        let addrs: Vec<&str> = spans
            .iter()
            .filter(|s| s.entity_type == EntityType::Address)
            .map(|s| &msg[s.start..s.end])
            .collect();
        assert_eq!(
            addrs,
            vec!["Jl. Sudirman No. 45 RT 02/RW 05, Jakarta Selatan"]
        );

        let handles: Vec<&str> = spans
            .iter()
            .filter(|s| s.entity_type == EntityType::SocialHandle)
            .map(|s| &msg[s.start..s.end])
            .collect();
        assert_eq!(handles, vec!["@budi.santoso99"]);
    }

    #[test]
    fn whatsapp_english_customer_service_message() {
        let ner = ContextualNerRecognizer::new();
        let msg = "Hi, my name is Sarah Johnson. Please ship to 742 Evergreen Terrace, Apt 4B, Springfield. Contact @sarah_j or Acme Logistics Inc.";
        let spans = ner.recognize(msg, None);

        assert!(spans.iter().any(
            |s| s.entity_type == EntityType::Person && &msg[s.start..s.end] == "Sarah Johnson"
        ));
        assert!(spans.iter().any(|s| s.entity_type == EntityType::Address
            && msg[s.start..s.end].starts_with("742 Evergreen Terrace, Apt 4B")));
        assert!(spans.iter().any(
            |s| s.entity_type == EntityType::SocialHandle && &msg[s.start..s.end] == "@sarah_j"
        ));
        assert!(spans
            .iter()
            .any(|s| s.entity_type == EntityType::Organization
                && &msg[s.start..s.end] == "Acme Logistics Inc"));
    }

    #[test]
    fn honorific_does_not_redact_casual_stopwords() {
        let ner = ContextualNerRecognizer::new();
        let msg = "Halo Kak, tolong cek pesanan saya dong. Pak mau tanya resi.";
        let spans = ner.recognize(msg, None);
        assert!(
            spans.iter().all(|s| s.entity_type != EntityType::Person),
            "Casual greetings must not trigger PERSON: {:?}",
            spans
        );
    }

    #[test]
    fn social_handle_ignores_emails() {
        let ner = ContextualNerRecognizer::new();
        let msg = "Email saya budi.santoso@gmail.com, IG @budi_wa";
        let spans = ner.recognize(msg, None);
        let handles: Vec<&str> = spans
            .iter()
            .filter(|s| s.entity_type == EntityType::SocialHandle)
            .map(|s| &msg[s.start..s.end])
            .collect();
        assert_eq!(handles, vec!["@budi_wa"]);
    }

    #[test]
    fn json_key_context_classifies_fields() {
        let ner = ContextualNerRecognizer::new();
        let spans = ner.recognize("Dewi Lestari", Some("customer_name"));
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].entity_type, EntityType::Person);

        let addr_spans = ner.recognize(
            "Komplek Griya Asri Blok C3 No. 12",
            Some("shipping_address"),
        );
        assert_eq!(addr_spans.len(), 1);
        assert_eq!(addr_spans[0].entity_type, EntityType::Address);
    }

    #[test]
    fn merge_prefers_structured_dfa_over_overlapping_ner() {
        let text = "budi@gmail.com";
        let dfa = vec![EntityMatch {
            entity_type: EntityType::Email,
            start: 0,
            end: text.len(),
        }];
        let ner = vec![NerSpan::new(EntityType::Person, 0, 4, 0.95, "onnx-ner")];
        let merged = merge_matches(text, dfa, &ner, &NerConfig::default());
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].entity_type, EntityType::Email);
    }

    #[test]
    fn merge_preserves_address_over_higher_confidence_inner_location() {
        let text = "Kirim ke Jl. Sudirman No. 45 RT 02/RW 05, Jakarta Selatan";
        let addr_start = text.find("Jl.").unwrap();
        let addr_end = text.len();
        let sudirman_start = text.find("Sudirman").unwrap();
        let jaksel_start = text.find("Jakarta Selatan").unwrap();

        let ner = vec![
            NerSpan::new(
                EntityType::Address,
                addr_start,
                addr_end,
                0.85,
                "contextual-ner",
            ),
            NerSpan::new(
                EntityType::Person,
                sudirman_start,
                sudirman_start + "Sudirman".len(),
                0.97,
                "onnx-ner",
            ),
            NerSpan::new(
                EntityType::Location,
                jaksel_start,
                addr_end,
                0.99,
                "onnx-ner",
            ),
        ];
        let merged = merge_matches(text, Vec::new(), &ner, &NerConfig::default());
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].entity_type, EntityType::Address);
        assert_eq!(
            &text[merged[0].start..merged[0].end],
            "Jl. Sudirman No. 45 RT 02/RW 05, Jakarta Selatan"
        );
    }

    #[test]
    fn indonesian_informal_honorifics_and_bare_saya_intro() {
        let ner = ContextualNerRecognizer::new();

        let msg = "Halo min, saya Budi Santoso mau tanya pesanan untuk bang Riko, ci Mei Ling, koh Andi, dan gan Dedi.";
        let spans = ner.recognize(msg, None);
        let persons: Vec<&str> = spans
            .iter()
            .filter(|s| s.entity_type == EntityType::Person)
            .map(|s| &msg[s.start..s.end])
            .collect();
        assert!(persons.contains(&"Budi Santoso"), "got {:?}", persons);
        assert!(persons.contains(&"Riko"), "got {:?}", persons);
        assert!(persons.contains(&"Mei Ling"), "got {:?}", persons);
        assert!(persons.contains(&"Andi"), "got {:?}", persons);
        assert!(persons.contains(&"Dedi"), "got {:?}", persons);

        // Must NOT trigger on acronyms, locations, or casual verbs after saya/honorifics
        let neg = "Halo gan, saya mau transfer via BCA ke Jakarta. Bang tolong cek resi.";
        let neg_spans = ner.recognize(neg, None);
        assert!(
            neg_spans
                .iter()
                .all(|s| s.entity_type != EntityType::Person),
            "Unexpected PERSON in negative sample: {:?}",
            neg_spans
        );
    }

    #[test]
    fn store_names_not_tagged_as_person() {
        let ner = ContextualNerRecognizer::new();
        let msg = "Pesan dari Warung Bu Siti dan Bakso Pak Kumis di dekat Toko Pak Budi.";
        let spans = ner.recognize(msg, None);
        let persons: Vec<&str> = spans
            .iter()
            .filter(|s| s.entity_type == EntityType::Person)
            .map(|s| &msg[s.start..s.end])
            .collect();
        assert!(
            persons.is_empty(),
            "Store names must not be tagged as PERSON, got {:?}",
            persons
        );
        let orgs: Vec<&str> = spans
            .iter()
            .filter(|s| s.entity_type == EntityType::Organization)
            .map(|s| &msg[s.start..s.end])
            .collect();
        assert!(orgs.contains(&"Warung Bu Siti"), "got {:?}", orgs);
        assert!(orgs.contains(&"Bakso Pak Kumis"), "got {:?}", orgs);
        assert!(orgs.contains(&"Toko Pak Budi"), "got {:?}", orgs);
    }

    #[test]
    fn indonesian_an_without_dot_and_yang_pesen() {
        let ner = ContextualNerRecognizer::new();
        let msg = "Tolong cek paket, a.n Dewi Lestari. Budi Santoso yang pesen kemarin.";
        let spans = ner.recognize(msg, None);
        let persons: Vec<&str> = spans
            .iter()
            .filter(|s| s.entity_type == EntityType::Person)
            .map(|s| &msg[s.start..s.end])
            .collect();
        assert!(persons.contains(&"Dewi Lestari"), "got {:?}", persons);
        assert!(persons.contains(&"Budi Santoso"), "got {:?}", persons);

        // Stopwords / locations before "yang pesen" must not trigger PERSON
        let neg = "Saya yang pesen kemarin dari Jakarta yang kirim.";
        let neg_spans = ner.recognize(neg, None);
        assert!(
            neg_spans
                .iter()
                .all(|s| s.entity_type != EntityType::Person),
            "Unexpected PERSON: {:?}",
            neg_spans
        );
    }

    #[test]
    fn merge_preserves_address_over_partially_overlapping_shorter_location() {
        let text = "Kirim ke Jl. Sudirman No. 45 RT 02/RW 05, Jakarta Selatan.";
        let addr_start = text.find("Jl.").unwrap();
        let addr_end = text.len() - 1;
        // Simulate an ONNX LOCATION span that partially extends past the start of ADDRESS
        let loc_start = text.find("ke Jl.").unwrap();
        let loc_end = text.find(" No.").unwrap();

        let ner = vec![
            NerSpan::new(
                EntityType::Address,
                addr_start,
                addr_end,
                0.85,
                "contextual-ner",
            ),
            NerSpan::new(EntityType::Location, loc_start, loc_end, 0.99, "onnx-ner"),
        ];
        let merged = merge_matches(text, Vec::new(), &ner, &NerConfig::default());
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].entity_type, EntityType::Address);
    }
}
