// Conflict blocks of a text file, for the resolve screen (issue #36). Ported from gitomic's
// `conflict.rs` and changed in three ways: the common-ancestor section of a zdiff3 marker block is
// kept rather than discarded (a block without one is refused, so such a file goes to the editor);
// every marker block is split into finer blocks by a line diff of its two sides, so lines both
// sides agree on are plain text and only what truly differs is left to decide; the line diff
// anchors on lines unique to both sides before it falls back to a longest common subsequence
// (patience style), which keeps recurring structural lines (`/**`, `}`, blank lines) from
// pairing with a distant copy of themselves (gitomic #89).
//
// No git and no terminal dependency: the module is exercised by ordinary unit tests.
//
// Side A is the copy already in the tree (the base the pick lands on); side B is the version the
// picked upstream commit carries.

/// One block left to decide. `base` is the common ancestor of the git marker block the block came
/// from; a marker block split into several blocks gives each of them the whole of its ancestor,
/// since the ancestor has no line alignment to the parts. `group` numbers the marker blocks of the
/// file from 0, so blocks of one marker block share it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Block {
    pub ours: Vec<u8>,
    pub base: Vec<u8>,
    pub theirs: Vec<u8>,
    pub group: usize,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Segment {
    Text(Vec<u8>),
    Block(Block),
}

// Length of a marker line's run of marker characters. Git lengthens the run only when the file
// itself holds such lines; that case fails the parse and the file goes to the editor.
const MARKER: usize = 7;

fn strip_eol(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

// True when `line` is a marker made of `ch`, optionally followed by a space and a label.
fn is_marker(line: &[u8], ch: u8) -> bool {
    let body = strip_eol(line);
    body.len() >= MARKER
        && body[..MARKER].iter().all(|&b| b == ch)
        && (body.len() == MARKER || body[MARKER] == b' ')
}

/// True when `content` holds any conflict marker line, well formed or not.
pub fn has_markers(content: &[u8]) -> bool {
    content
        .split_inclusive(|&b| b == b'\n')
        .any(|l| is_marker(l, b'<') || is_marker(l, b'>') || is_marker(l, b'|'))
}

/// A run looks binary by the rule git applies: a NUL byte within the first 8000 bytes.
pub fn looks_binary(b: &[u8]) -> bool {
    b.iter().take(8000).any(|&c| c == 0)
}

#[derive(PartialEq)]
enum State {
    Text,
    Ours,
    Base,
    Theirs,
}

/// Split `content` into text and marker blocks, one block per marker block, unsplit. Returns None
/// when the file holds no complete conflict, when the markers are not well formed, or when a block
/// has no common-ancestor section (`|||||||`): a caller never guesses at a structure it cannot
/// verify, and a conflict without its ancestor is left to the editor.
pub fn parse(content: &[u8]) -> Option<Vec<Segment>> {
    let mut segments: Vec<Segment> = Vec::new();
    let mut text: Vec<u8> = Vec::new();
    let (mut ours, mut base, mut theirs) = (Vec::new(), Vec::new(), Vec::new());
    let mut state = State::Text;
    let mut saw_base = false;
    let mut group = 0usize;

    for line in content.split_inclusive(|&b| b == b'\n') {
        match state {
            State::Text => {
                if is_marker(line, b'<') {
                    if !text.is_empty() {
                        segments.push(Segment::Text(std::mem::take(&mut text)));
                    }
                    state = State::Ours;
                    saw_base = false;
                } else {
                    // A lone separator outside a block is ordinary text (a setext heading).
                    text.extend_from_slice(line);
                }
            }
            State::Ours => {
                if is_marker(line, b'|') {
                    state = State::Base;
                    saw_base = true;
                } else if is_marker(line, b'=') || is_marker(line, b'<') || is_marker(line, b'>') {
                    return None;
                } else {
                    ours.extend_from_slice(line);
                }
            }
            State::Base => {
                if is_marker(line, b'=') {
                    state = State::Theirs;
                } else if is_marker(line, b'<') || is_marker(line, b'>') || is_marker(line, b'|') {
                    return None;
                } else {
                    base.extend_from_slice(line);
                }
            }
            State::Theirs => {
                if is_marker(line, b'>') {
                    if !saw_base {
                        return None;
                    }
                    segments.push(Segment::Block(Block {
                        ours: std::mem::take(&mut ours),
                        base: std::mem::take(&mut base),
                        theirs: std::mem::take(&mut theirs),
                        group,
                    }));
                    group += 1;
                    state = State::Text;
                } else if is_marker(line, b'<') || is_marker(line, b'=') || is_marker(line, b'|') {
                    return None;
                } else {
                    theirs.extend_from_slice(line);
                }
            }
        }
    }
    if state != State::Text || group == 0 {
        return None;
    }
    if !text.is_empty() {
        segments.push(Segment::Text(text));
    }
    Some(segments)
}

/// Split every block into the finer blocks a line diff of its two sides gives. Lines both sides
/// share become text; adjacent text runs are merged. A block whose sides are identical disappears
/// into text. Rendering every resulting block as A (or B) gives the same bytes as rendering the
/// unsplit blocks as A (or B).
pub fn split(segments: Vec<Segment>) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    let push = |out: &mut Vec<Segment>, seg: Segment| match (out.last_mut(), seg) {
        (Some(Segment::Text(prev)), Segment::Text(t)) => prev.extend_from_slice(&t),
        (_, seg) => out.push(seg),
    };
    for seg in segments {
        match seg {
            Segment::Text(t) => push(&mut out, Segment::Text(t)),
            Segment::Block(b) => {
                for part in diff(&b.ours, &b.theirs) {
                    match part {
                        Part::Same(t) => push(&mut out, Segment::Text(t)),
                        Part::Differ(ours, theirs) => push(
                            &mut out,
                            Segment::Block(Block {
                                ours,
                                base: b.base.clone(),
                                theirs,
                                group: b.group,
                            }),
                        ),
                    }
                }
            }
        }
    }
    out
}

/// One run of a line diff: lines both sides share, or a differing run (A's lines, B's lines).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Part {
    Same(Vec<u8>),
    Differ(Vec<u8>, Vec<u8>),
}

// Largest product of line counts for which the exact longest-common-subsequence table is built (4
// bytes a cell). Beyond it, a region with no unique shared line becomes one differing run.
const DIFF_CELL_LIMIT: usize = 4_000_000;

/// The line-level difference between `a` and `b`. The common head and tail are set aside; the
/// middle is split recursively at a line occurring exactly once on each side (nearest the middle of
/// `a`), and only a region with no such line is diffed by longest common subsequence. A final line
/// without a terminator differs from the same text with one.
pub fn diff(a: &[u8], b: &[u8]) -> Vec<Part> {
    let la: Vec<&[u8]> = a.split_inclusive(|&c| c == b'\n').collect();
    let lb: Vec<&[u8]> = b.split_inclusive(|&c| c == b'\n').collect();
    let mut out = Out::default();
    region(&la, &lb, &mut out);
    out.finish()
}

// The common tail is taken before the common head. For an insertion whose edges repeat (a new
// `/**`-opened member above an existing one) this keeps the inserted run whole, opener included,
// where taking the head first would pair the opener with the neighbour's and leave the run
// starting mid-comment.
fn region(ma: &[&[u8]], mb: &[&[u8]], out: &mut Out) {
    let tail = ma
        .iter()
        .rev()
        .zip(mb.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (body_a, body_b) = (&ma[..ma.len() - tail], &mb[..mb.len() - tail]);
    let head = body_a
        .iter()
        .zip(body_b)
        .take_while(|(x, y)| x == y)
        .count();
    out.same(&body_a[..head]);
    let (core_a, core_b) = (&body_a[head..], &body_b[head..]);
    if core_a.is_empty() || core_b.is_empty() {
        out.ours(core_a);
        out.theirs(core_b);
    } else if let Some((i, j)) = mid_anchor(core_a, core_b) {
        region(&core_a[..i], &core_b[..j], out);
        out.same(&core_a[i..=i]);
        region(&core_a[i + 1..], &core_b[j + 1..], out);
    } else if core_a.len().saturating_mul(core_b.len()) <= DIFF_CELL_LIMIT {
        lcs_emit(core_a, core_b, out);
    } else {
        out.ours(core_a);
        out.theirs(core_b);
    }
    out.same(&ma[ma.len() - tail..]);
}

// Build the exact LCS table for (ma, mb) and walk it, emitting shared lines as text and the
// differing runs as the two sides of a run.
fn lcs_emit(ma: &[&[u8]], mb: &[&[u8]], out: &mut Out) {
    let w = mb.len() + 1;
    let mut lcs = vec![0u32; (ma.len() + 1) * w];
    for i in (0..ma.len()).rev() {
        for j in (0..mb.len()).rev() {
            lcs[i * w + j] = if ma[i] == mb[j] {
                lcs[(i + 1) * w + j + 1] + 1
            } else {
                lcs[(i + 1) * w + j].max(lcs[i * w + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < ma.len() && j < mb.len() {
        if ma[i] == mb[j] {
            out.same(&ma[i..=i]);
            i += 1;
            j += 1;
        } else if lcs[(i + 1) * w + j] >= lcs[i * w + j + 1] {
            out.ours(&ma[i..=i]);
            i += 1;
        } else {
            out.theirs(&mb[j..=j]);
            j += 1;
        }
    }
    out.ours(&ma[i..]);
    out.theirs(&mb[j..]);
}

// A line present exactly once on each side, nearest the middle of `ma` (ties to the lower index).
// A blank or whitespace-only line is never an anchor: it carries no position.
fn mid_anchor(ma: &[&[u8]], mb: &[&[u8]]) -> Option<(usize, usize)> {
    use std::collections::HashMap;
    let count = |lines: &[&[u8]]| {
        let mut seen: HashMap<Vec<u8>, (usize, usize)> = HashMap::with_capacity(lines.len());
        for (i, &l) in lines.iter().enumerate() {
            let e = seen.entry(l.to_vec()).or_insert((0, 0));
            e.0 += 1;
            e.1 = i;
        }
        seen
    };
    let (a_seen, b_seen) = (count(ma), count(mb));
    let mid = ma.len() / 2;
    let mut best: Option<(usize, usize, usize)> = None;
    for (l, &(count_a, i)) in &a_seen {
        if count_a != 1 || l.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if let Some(&(1, j)) = b_seen.get(l) {
            let dist = i.abs_diff(mid);
            if best.is_none_or(|(d, bi, _)| dist < d || (dist == d && i < bi)) {
                best = Some((dist, i, j));
            }
        }
    }
    best.map(|(_, i, j)| (i, j))
}

#[derive(Default)]
struct Out {
    parts: Vec<Part>,
    text: Vec<u8>,
    ours: Vec<u8>,
    theirs: Vec<u8>,
}

impl Out {
    fn close(&mut self) {
        if !self.ours.is_empty() || !self.theirs.is_empty() {
            self.parts.push(Part::Differ(
                std::mem::take(&mut self.ours),
                std::mem::take(&mut self.theirs),
            ));
        }
    }

    fn same(&mut self, lines: &[&[u8]]) {
        if lines.is_empty() {
            return;
        }
        self.close();
        for l in lines {
            self.text.extend_from_slice(l);
        }
    }

    fn flush_text(&mut self) {
        if !self.text.is_empty() {
            self.parts.push(Part::Same(std::mem::take(&mut self.text)));
        }
    }

    fn ours(&mut self, lines: &[&[u8]]) {
        if !lines.is_empty() {
            self.flush_text();
        }
        for l in lines {
            self.ours.extend_from_slice(l);
        }
    }

    fn theirs(&mut self, lines: &[&[u8]]) {
        if !lines.is_empty() {
            self.flush_text();
        }
        for l in lines {
            self.theirs.extend_from_slice(l);
        }
    }

    fn finish(mut self) -> Vec<Part> {
        self.close();
        self.flush_text();
        self.parts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(segs: &[Segment], take_b: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for s in segs {
            match s {
                Segment::Text(t) => out.extend_from_slice(t),
                Segment::Block(b) => {
                    out.extend_from_slice(if take_b { &b.theirs } else { &b.ours })
                }
            }
        }
        out
    }

    const ZDIFF3: &str = "top\n\
<<<<<<< HEAD\n\
a1\n\
same\n\
a2\n\
||||||| parent of 1234\n\
o1\n\
same\n\
o2\n\
=======\n\
b1\n\
same\n\
b2\n\
>>>>>>> 1234 (fix)\n\
bottom\n";

    #[test]
    fn parse_keeps_the_ancestor() {
        let segs = parse(ZDIFF3.as_bytes()).unwrap();
        assert_eq!(segs.len(), 3);
        let Segment::Block(b) = &segs[1] else {
            panic!()
        };
        assert_eq!(b.ours, b"a1\nsame\na2\n");
        assert_eq!(b.base, b"o1\nsame\no2\n");
        assert_eq!(b.theirs, b"b1\nsame\nb2\n");
    }

    #[test]
    fn a_block_without_an_ancestor_is_refused() {
        let merge = "<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x\n";
        assert!(parse(merge.as_bytes()).is_none());
        assert!(has_markers(merge.as_bytes()));
    }

    #[test]
    fn malformed_markers_are_refused() {
        assert!(parse(b"<<<<<<< HEAD\na\n||||||| o\n").is_none());
        assert!(parse(b"plain\n").is_none());
    }

    #[test]
    fn split_leaves_shared_lines_as_text_and_round_trips() {
        let segs = parse(ZDIFF3.as_bytes()).unwrap();
        let fine = split(segs.clone());
        let blocks = fine
            .iter()
            .filter(|s| matches!(s, Segment::Block(_)))
            .count();
        assert_eq!(blocks, 2);
        assert_eq!(render(&fine, false), render(&segs, false));
        assert_eq!(render(&fine, true), render(&segs, true));
        // Both parts carry the whole ancestor and the marker block's number.
        for s in &fine {
            if let Segment::Block(b) = s {
                assert_eq!(b.base, b"o1\nsame\no2\n");
                assert_eq!(b.group, 0);
            }
        }
    }

    #[test]
    fn an_inserted_doc_block_keeps_its_opener() {
        // gitomic #89: an incoming `/**`-opened member next to an existing one. The insertion must
        // be one run that holds its own opener, not shredded around the neighbour's `/**`.
        let a = "    /**\n     * old\n     */\n    fun old()\n";
        let b = concat!(
            "    /**\n     * new\n     */\n    fun new()\n\n",
            "    /**\n     * old\n     */\n    fun old()\n"
        );
        let parts = diff(a.as_bytes(), b.as_bytes());
        let inserted: Vec<&Part> = parts
            .iter()
            .filter(|p| matches!(p, Part::Differ(..)))
            .collect();
        assert_eq!(inserted.len(), 1, "{parts:?}");
        let Part::Differ(ours, theirs) = inserted[0] else {
            panic!()
        };
        assert!(ours.is_empty());
        assert!(String::from_utf8_lossy(theirs).starts_with("    /**\n     * new"));
    }

    #[test]
    fn diff_round_trips() {
        let a = "1\n2\n3\n4\n5\n6\n";
        let b = "1\nX\n3\n4\nY\n6\n7\n";
        let parts = diff(a.as_bytes(), b.as_bytes());
        let (mut ra, mut rb) = (Vec::new(), Vec::new());
        for p in &parts {
            match p {
                Part::Same(t) => {
                    ra.extend_from_slice(t);
                    rb.extend_from_slice(t);
                }
                Part::Differ(x, y) => {
                    ra.extend_from_slice(x);
                    rb.extend_from_slice(y);
                }
            }
        }
        assert_eq!(ra, a.as_bytes());
        assert_eq!(rb, b.as_bytes());
        assert_eq!(parts.len(), 6);
    }
}
