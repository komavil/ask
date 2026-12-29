// SPDX-License-Identifier: AGPL-3.0-or-later
//! Décodage de la sortie des outils console Windows.
//!
//! En pratique (vérifié sur un DC FR), `repadmin`/`dcdiag`/`nltest` écrivent leur
//! texte en **Windows-1252 (CP1252, codepage ANSI)** quand leur sortie est
//! redirigée — pas en UTF-8, ni en OEM/CP850. Le lire comme de l'UTF-8 donne des
//! « � » ; le lire comme du CP850 donne des accents faux (é→Ú, À→└…). On mappe
//! donc ici chaque octet selon CP1252.
//!
//! CP1252 : 0x00–0x7F = ASCII ; 0xA0–0xFF = Latin-1 (octet = point de code) ;
//! 0x80–0x9F = table spéciale (guillemets typographiques, €, etc.).

/// Octets 0x80..=0x9F de CP1252 (les positions « indéfinies » gardent le code de contrôle).
const HIGH: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}', // 80-87
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}', // 88-8F
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}', // 90-97
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}', // 98-9F
];

/// Décode des octets de sortie console (CP1252 / ANSI Windows) en `String` UTF-8.
pub fn decode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            0x00..=0x7F => b as char,
            0x80..=0x9F => HIGH[(b - 0x80) as usize],
            _ => char::from_u32(b as u32).unwrap_or('\u{FFFD}'), // 0xA0..=0xFF : Latin-1 direct
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_inchange() {
        assert_eq!(decode(b"repadmin /showrepl"), "repadmin /showrepl");
    }

    #[test]
    fn accents_cp1252() {
        // CP1252 : é = 0xE9, è = 0xE8, À = 0xC0, espace insécable = 0xA0
        assert_eq!(decode(&[b'd', 0xE9, b't', b'e', b'n', b'u', b's']), "détenus");
        assert_eq!(decode(&[b'r', 0xE9, b'p', b'l']), "répl");
        assert_eq!(decode(&[0xC0, b' ', b'p']), "À p");
        assert_eq!(decode(&[b'c', b'o', b'u', b'r', b's', 0xA0, b':']), "cours\u{A0}:");
        // guillemet typographique « = 0xAB, » = 0xBB
        assert_eq!(decode(&[0xAB, b'x', 0xBB]), "«x»");
    }
}
