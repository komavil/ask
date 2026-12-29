// SPDX-License-Identifier: AGPL-3.0-or-later
//! Active Directory : réplication (`repadmin`), diagnostic d'un DC, diff
//! d'objets entre DC, actions de réparation. Fonctionne depuis un DC (ou un
//! poste avec les outils RSAT) ; ailleurs, renvoie `unsupported` sauf en démo.

pub mod adfix;
pub mod addiff;
pub mod adrepl;
pub mod diag;

/// Vrai si `name` apparaît dans `hay` comme mot entier (insensible à la casse) :
/// « dc1 » ne correspond pas à « dc10 ».
pub(crate) fn contains_word(hay: &str, name: &str) -> bool {
    let (h, n) = (hay.to_lowercase(), name.to_lowercase());
    if n.is_empty() {
        return false;
    }
    let is_word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '-' || c == '_');
    let mut from = 0;
    while let Some(i) = h[from..].find(&n) {
        let s = from + i;
        let e = s + n.len();
        if !is_word(h[..s].chars().next_back()) && !is_word(h[e..].chars().next()) {
            return true;
        }
        from = s + n.len().max(1);
    }
    false
}

/// Découpe une ligne CSV (guillemets doublés gérés).
pub(crate) fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_q && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_q = !in_q,
            ',' if !in_q => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        assert!(contains_word("source: Site\\DC02 ok", "dc02"));
        assert!(contains_word("dc02.corp.example", "DC02"));
        assert!(!contains_word("DC10", "dc1"));
        assert!(!contains_word("xdc1", "dc1"));
        assert!(!contains_word("abc", ""));
        assert_eq!(parse_csv_line(r#"a,"b,c","d""e",,"#), vec!["a", "b,c", "d\"e", "", ""]);
    }
}
