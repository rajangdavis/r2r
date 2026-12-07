use std::collections::BTreeSet;

/// Levenshtein edit distance between two strings (character-based, UTF-8 safe).
pub fn distance(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = Vec::with_capacity(b_chars.len() + 1);
        cur.push(i + 1);
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let del = prev[j + 1] + 1;
            let ins = cur[j] + 1;
            let sub = prev[j] + cost;
            cur.push(del.min(ins).min(sub));
        }
        prev = cur;
    }
    *prev.last().unwrap_or(&0)
}

/// Up to `limit` candidates close to `word`, nearest first; ties break alphabetically.
///
/// Mirrors `R2rCore::Suggest.nearest_n`: a candidate is close when its case-insensitive
/// edit distance is at most `clamp(max_len / 3, 1, 3)`, or when one contains the other
/// and both are at least 4 characters long.
pub fn nearest_n<I, S>(word: &str, candidates: I, limit: usize) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let w_len = word.chars().count();
    let w_lower = word.to_lowercase();
    let unique: BTreeSet<String> = candidates
        .into_iter()
        .map(|c| c.as_ref().to_string())
        .collect();

    let mut scored: Vec<(usize, String)> = unique
        .into_iter()
        .filter_map(|c| {
            if c == word {
                return None;
            }
            let c_len = c.chars().count();
            let d = distance(&w_lower, &c.to_lowercase());
            let max_dist = (w_len.max(c_len) / 3).clamp(1, 3);
            let contained = w_len.min(c_len) >= 4 && (c.contains(word) || word.contains(&c));
            if d <= max_dist || contained {
                Some((d, c))
            } else {
                None
            }
        })
        .collect();

    scored.sort_by(|(da, ca), (db, cb)| da.cmp(db).then_with(|| ca.cmp(cb)));
    scored.into_iter().take(limit).map(|(_, c)| c).collect()
}

/// The single nearest candidate, or `None` when nothing is close.
pub fn nearest<I, S>(word: &str, candidates: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    nearest_n(word, candidates, 1).into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levenshtein_basics() {
        assert_eq!(distance("", ""), 0);
        assert_eq!(distance("abc", ""), 3);
        assert_eq!(distance("deamon", "daemon"), 2);
        assert_eq!(distance("café", "cafe"), 1);
    }

    #[test]
    fn nearest_matches_ruby_rules() {
        assert_eq!(
            nearest("deamon", ["daemon", "indexer"]),
            Some("daemon".to_string())
        );
        assert_eq!(
            nearest("serve", ["server", "indexer"]),
            Some("server".to_string())
        );
        // Ties break alphabetically, exact matches are excluded.
        assert_eq!(
            nearest_n("cat", ["cat", "hat", "bat", "mat", "rat"], 3),
            vec!["bat".to_string(), "hat".to_string(), "mat".to_string()]
        );
        // Substring rule applies when both are >= 4 chars even if edit distance > 3.
        assert_eq!(
            nearest("auth", ["authentication_service", "other"]),
            Some("authentication_service".to_string())
        );
        // Substring rule does NOT apply when shorter is < 4 chars and distance > max.
        assert_eq!(nearest("foo", ["foo_bar_baz_qux"]), None);
        // Case-insensitive distance.
        assert_eq!(nearest("DAEMON", ["daemon"]), Some("daemon".to_string()));
    }
}
