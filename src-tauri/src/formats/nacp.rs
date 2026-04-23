//! NACP — the application control file (`control.nacp`) that lives inside
//! the Control NCA's RomFs. Contains per-language title names + publishers,
//! display version, ratings, supported languages, etc. We extract the
//! subset used by the UI.

use serde::Serialize;

#[derive(Serialize, Clone, Debug, Default)]
pub struct NacpLanguageEntry {
    pub language: String,
    pub name: String,
    pub publisher: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Nacp {
    /// All non-empty language entries (ordered by language index).
    pub languages: Vec<NacpLanguageEntry>,
    /// Best-effort primary title (first non-empty language, preferring en-US/en-GB).
    pub title: Option<String>,
    pub publisher: Option<String>,
    pub display_version: Option<String>,
    pub application_version: Option<String>,
    pub isbn: Option<String>,
}

const LANGUAGES: [&str; 16] = [
    "AmericanEnglish",
    "BritishEnglish",
    "Japanese",
    "French",
    "German",
    "LatinAmericanSpanish",
    "Spanish",
    "Italian",
    "Dutch",
    "CanadianFrench",
    "Portuguese",
    "Russian",
    "Korean",
    "TraditionalChinese",
    "SimplifiedChinese",
    "BrazilianPortuguese",
];

fn take_cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).trim().to_string()
}

impl Nacp {
    pub fn parse(buf: &[u8]) -> Self {
        let mut out = Nacp::default();
        // 16 language entries of 0x300 bytes each (0x200 name, 0x100 publisher).
        for (i, lang) in LANGUAGES.iter().enumerate() {
            let base = i * 0x300;
            if base + 0x300 > buf.len() {
                break;
            }
            let name = take_cstr(&buf[base..base + 0x200]);
            let publisher = take_cstr(&buf[base + 0x200..base + 0x300]);
            if name.is_empty() && publisher.is_empty() {
                continue;
            }
            out.languages.push(NacpLanguageEntry {
                language: lang.to_string(),
                name,
                publisher,
            });
        }

        // Pick primary: AmericanEnglish → BritishEnglish → first available.
        if let Some(primary) = out
            .languages
            .iter()
            .find(|l| l.language == "AmericanEnglish")
            .or_else(|| out.languages.iter().find(|l| l.language == "BritishEnglish"))
            .or_else(|| out.languages.first())
        {
            if !primary.name.is_empty() {
                out.title = Some(primary.name.clone());
            }
            if !primary.publisher.is_empty() {
                out.publisher = Some(primary.publisher.clone());
            }
        }

        // ISBN at 0x3000 (0x25 bytes).
        if buf.len() >= 0x3025 {
            let s = take_cstr(&buf[0x3000..0x3025]);
            if !s.is_empty() {
                out.isbn = Some(s);
            }
        }

        // DisplayVersion at 0x3060 (0x10 bytes).
        if buf.len() >= 0x3070 {
            let s = take_cstr(&buf[0x3060..0x3070]);
            if !s.is_empty() {
                out.display_version = Some(s);
            }
        }

        // ApplicationVersion / Version at 0x3680 for newer SDK. This field
        // isn't universal; guard on buffer length.
        if buf.len() >= 0x3080 {
            let s = take_cstr(&buf[0x3070..0x3080]);
            if !s.is_empty() {
                out.application_version = Some(s);
            }
        }

        out
    }
}
