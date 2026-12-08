// Text formatting shared by every output: column fitting, hard clipping, commit-subject
// abbreviation and byte sizes. Each form is defined once here; a module needing one of them calls
// it rather than restating the logic, so the CLI, the reports and the browser render the same value
// the same way.

/// `s` fitted to a column of `n` characters: unchanged when it fits, otherwise cut to `n - 1`
/// characters followed by `…`. Character-based, so a multi-byte subject is never split.
pub fn fit(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

/// `s` cut to `width` characters, with no marker (terminal lines that are redrawn in place).
pub fn clip(s: &str, width: usize) -> String {
    s.chars().take(width).collect()
}

/// Characters of a commit subject kept in a commit message body before it is abbreviated.
pub const SUBJECT_KEEP: usize = 100;

/// A commit subject as listed in a commit message body: unchanged up to `SUBJECT_KEEP` characters,
/// otherwise the first `SUBJECT_KEEP` followed by `...` (so never more than `SUBJECT_KEEP + 3`).
/// ASCII dots rather than `…` so the line reads the same in every pager and mail client.
pub fn subject_line(s: &str) -> String {
    if s.chars().count() <= SUBJECT_KEEP {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(SUBJECT_KEEP).collect();
        t.push_str("...");
        t
    }
}

/// Bytes as a short figure in powers of 1024 (`512B`, `9.5K`, `27G`): one decimal below 10 of a
/// unit, none above.
pub fn bytes(b: u64) -> String {
    let units = ["B", "K", "M", "G", "T"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 10.0 || i == 0 {
        format!("{:.0}{}", v, units[i])
    } else {
        format!("{:.1}{}", v, units[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_and_clip() {
        assert_eq!(fit("abcdef", 6), "abcdef");
        assert_eq!(fit("abcdefg", 6), "abcde…");
        assert_eq!(fit("äöüäöüä", 4), "äöü…");
        assert_eq!(clip("abcdef", 3), "abc");
    }

    #[test]
    fn subject_line_limit() {
        let short = "x".repeat(100);
        assert_eq!(subject_line(&short), short);
        let long = "y".repeat(150);
        let got = subject_line(&long);
        assert_eq!(got.chars().count(), 103);
        assert!(got.ends_with("..."));
    }

    #[test]
    fn byte_sizes() {
        assert_eq!(bytes(512), "512B");
        assert_eq!(bytes(9728), "9.5K");
        assert_eq!(bytes(27 * (1 << 30)), "27G");
    }
}
