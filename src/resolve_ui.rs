// The resolve screen (issue #36): conflicts decided block by block, in place of an editor on
// conflict-marker files. Ported from gitomic's `graft` screen and extended.
//
// Side A is the tree's copy (the base the pick lands on), side B the picked upstream commit's.
// Each conflict block is decided one of three ways:
//   A          keep the tree's lines
//   B          take the commit's lines in place of them
//   Graft{at}  keep the tree's lines and insert the commit's lines before line `at` of the tree's
//              copy of the file, a boundary picked by hand (0 is before the first line)
// Any line of the result can then be struck (trim), for the line a graft or a take doubles up: a
// repeated `}`, blank line or `/**` opener. A strike names the line by where it comes from (a line
// of the tree's copy, or a line of one block's B side), so it holds while decisions change.
//
// Insertion points anchor to the tree's copy of the file, read once and never changed during the
// session, so a boundary chosen for one block cannot drift as other blocks are decided. The
// file is assembled in one deterministic pass (`File::layout`). The logic half has no git or
// terminal dependency and is covered by unit tests; `run` owns the terminal.

use std::collections::HashSet;

use anyhow::Result;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block as Pane, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::conflict::{self, Segment};

// Lines shown either side of the block under decision, as context.
const CONTEXT: usize = 3;
// Lines moved by a page key where the pane height is not known (tests); the screen uses its height.
const PAGE: usize = 10;

/// The decision for one block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decide {
    Undecided,
    A,
    B,
    Graft { at: usize },
}

/// Where a line of the result comes from: line `n` of the tree's copy of the file, or line `n` of
/// block `k`'s B side.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum LineId {
    A(usize),
    B(usize, usize),
}

/// One line of the assembled file.
#[derive(Clone, Debug)]
pub struct Row {
    pub id: LineId,
    pub text: Vec<u8>,
    /// The block the line belongs to, None for text both sides share.
    pub block: Option<usize>,
    /// The line stands in for an undecided block (shown as A until it is decided).
    pub undecided: bool,
}

/// One conflicted file.
pub struct File {
    pub path: String,
    // Text and blocks, blocks already split to what truly differs.
    segs: Vec<Segment>,
    // The tree's copy of the file, one entry per line with its terminator, tagged with the block
    // that owns it (None for shared text).
    alines: Vec<(Vec<u8>, Option<usize>)>,
    // Line of the tree's copy at which each block begins.
    block_pos: Vec<usize>,
    decide: Vec<Decide>,
    struck: HashSet<LineId>,
    /// Set when the file cannot be decided here and goes to the editor, with the reason.
    pub editor: Option<String>,
    /// The content the editor left, once it holds no conflict marker.
    edited: Option<Vec<u8>>,
    /// The content the file was made from, for an editor file (what `E` opens).
    raw: Vec<u8>,
}

fn split_lines(b: &[u8]) -> Vec<Vec<u8>> {
    b.split_inclusive(|&c| c == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

fn lossy(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    s.trim_end_matches(['\n', '\r']).replace('\t', "    ")
}

impl File {
    /// The plan for a conflicted file with content `content` (conflict markers in place). A file
    /// that is binary, has no well-formed markers, or has a block without its common ancestor is
    /// kept for the editor.
    pub fn new(path: String, content: &[u8]) -> File {
        let mut f = File {
            path,
            segs: Vec::new(),
            alines: Vec::new(),
            block_pos: Vec::new(),
            decide: Vec::new(),
            struck: HashSet::new(),
            editor: None,
            edited: None,
            raw: Vec::new(),
        };
        if conflict::looks_binary(content) {
            f.raw = content.to_vec();
            f.editor = Some("binary file".to_string());
            return f;
        }
        let Some(segs) = conflict::parse(content) else {
            f.raw = content.to_vec();
            f.editor = Some(if conflict::has_markers(content) {
                "conflict markers without a common ancestor, or malformed".to_string()
            } else {
                "no conflict markers (deleted or renamed on one side?)".to_string()
            });
            return f;
        };
        f.segs = conflict::split(segs);
        let mut k = 0usize;
        for seg in &f.segs {
            match seg {
                Segment::Text(t) => f
                    .alines
                    .extend(split_lines(t).into_iter().map(|l| (l, None))),
                Segment::Block(b) => {
                    f.block_pos.push(f.alines.len());
                    f.alines
                        .extend(split_lines(&b.ours).into_iter().map(|l| (l, Some(k))));
                    k += 1;
                }
            }
        }
        f.decide = vec![Decide::Undecided; k];
        f
    }

    fn blocks(&self) -> Vec<&conflict::Block> {
        self.segs
            .iter()
            .filter_map(|s| match s {
                Segment::Block(b) => Some(b),
                Segment::Text(_) => None,
            })
            .collect()
    }

    pub fn units(&self) -> usize {
        self.decide.len()
    }

    /// Blocks still undecided; an editor file counts one until the editor resolved it.
    pub fn unresolved(&self) -> usize {
        if self.editor.is_some() {
            return usize::from(self.edited.is_none());
        }
        self.decide
            .iter()
            .filter(|d| **d == Decide::Undecided)
            .count()
    }

    pub fn decision(&self, k: usize) -> Option<Decide> {
        self.decide.get(k).copied()
    }

    /// Lines of the tree's copy of the file (the space a graft boundary ranges over, 0..=len).
    fn a_len(&self) -> usize {
        self.alines.len()
    }

    /// The file as the decisions build it, line by line with each line's origin, struck lines
    /// included. With `provisional`, an undecided block stands as A and its rows are flagged;
    /// without, None while any block is undecided.
    pub fn layout(&self, provisional: bool) -> Option<Vec<Row>> {
        if !provisional && self.decide.contains(&Decide::Undecided) {
            return None;
        }
        let blocks = self.blocks();
        let b_rows = |k: usize, out: &mut Vec<Row>| {
            for (i, l) in split_lines(&blocks[k].theirs).into_iter().enumerate() {
                out.push(Row {
                    id: LineId::B(k, i),
                    text: l,
                    block: Some(k),
                    undecided: false,
                });
            }
        };
        let n = self.alines.len();
        let mut out = Vec::new();
        for p in 0..=n {
            for (k, d) in self.decide.iter().enumerate() {
                if *d == (Decide::Graft { at: p }) {
                    b_rows(k, &mut out);
                }
            }
            for (k, d) in self.decide.iter().enumerate() {
                if *d == Decide::B && self.block_pos[k] == p {
                    b_rows(k, &mut out);
                }
            }
            if p < n {
                let (text, owner) = &self.alines[p];
                let d = owner.map(|k| self.decide[k]);
                if d != Some(Decide::B) {
                    out.push(Row {
                        id: LineId::A(p),
                        text: text.clone(),
                        block: *owner,
                        undecided: d == Some(Decide::Undecided),
                    });
                }
            }
        }
        Some(out)
    }

    /// The file's bytes as resolved, or None while anything is undecided.
    pub fn render(&self) -> Option<Vec<u8>> {
        if self.editor.is_some() {
            return self.edited.clone();
        }
        let rows = self.layout(false)?;
        Some(
            rows.into_iter()
                .filter(|r| !self.struck.contains(&r.id))
                .flat_map(|r| r.text)
                .collect(),
        )
    }

    pub fn is_struck(&self, id: LineId) -> bool {
        self.struck.contains(&id)
    }

    pub fn toggle_strike(&mut self, id: LineId) {
        if !self.struck.remove(&id) {
            self.struck.insert(id);
        }
    }

    fn struck_in(&self, k: usize) -> usize {
        self.struck
            .iter()
            .filter(|id| match id {
                LineId::B(b, _) => *b == k,
                LineId::A(n) => self.alines.get(*n).is_some_and(|(_, o)| *o == Some(k)),
            })
            .count()
    }

    /// Strike the lines of each placed B run that only repeat the line next to them: from the
    /// run's top, while its line equals the line just above the run; from its bottom, while its
    /// line equals the line just below. Only B lines are struck. Returns the number struck.
    pub fn trim_duplicates(&mut self) -> usize {
        let Some(rows) = self.layout(true) else {
            return 0;
        };
        let rows: Vec<Row> = rows
            .into_iter()
            .filter(|r| !self.struck.contains(&r.id))
            .collect();
        let mut add = Vec::new();
        let mut i = 0;
        while i < rows.len() {
            let LineId::B(k, _) = rows[i].id else {
                i += 1;
                continue;
            };
            let mut j = i;
            while j < rows.len() && matches!(rows[j].id, LineId::B(b, _) if b == k) {
                j += 1;
            }
            // rows[i..j] is one B run.
            let (mut lo, mut hi) = (i, j);
            if i > 0 {
                while lo < hi && rows[lo].text == rows[i - 1].text {
                    add.push(rows[lo].id);
                    lo += 1;
                }
            }
            if j < rows.len() {
                while hi > lo && rows[hi - 1].text == rows[j].text {
                    add.push(rows[hi - 1].id);
                    hi -= 1;
                }
            }
            i = j;
        }
        let n = add.len();
        self.struck.extend(add);
        n
    }

    /// The file with what is decided so far applied (strikes included) and every undecided block
    /// written back as a zdiff3 marker block, for the editor. Read back with `reload`, the decided
    /// blocks are plain text and the undecided ones are offered again.
    pub fn partial(&self) -> Vec<u8> {
        if self.editor.is_some() {
            return self.edited.clone().unwrap_or_else(|| self.raw.clone());
        }
        let blocks = self.blocks();
        let mut out = Vec::new();
        let emit_b = |k: usize, out: &mut Vec<u8>| {
            for (i, l) in split_lines(&blocks[k].theirs).iter().enumerate() {
                if !self.struck.contains(&LineId::B(k, i)) {
                    out.extend_from_slice(l);
                }
            }
        };
        // A marker section ends on a line break, so the next marker starts its own line.
        let section = |out: &mut Vec<u8>, marker: &str, body: &[u8]| {
            out.extend_from_slice(marker.as_bytes());
            out.extend_from_slice(body);
            if !body.is_empty() && !body.ends_with(b"\n") {
                out.push(b'\n');
            }
        };
        let n = self.alines.len();
        for p in 0..=n {
            for (k, d) in self.decide.iter().enumerate() {
                if *d == (Decide::Graft { at: p }) {
                    emit_b(k, &mut out);
                }
            }
            for (k, d) in self.decide.iter().enumerate() {
                if self.block_pos[k] != p {
                    continue;
                }
                match d {
                    Decide::B => emit_b(k, &mut out),
                    Decide::Undecided => {
                        let b = blocks[k];
                        section(&mut out, "<<<<<<< tree\n", &b.ours);
                        section(&mut out, "||||||| common ancestor\n", &b.base);
                        section(&mut out, "=======\n", &b.theirs);
                        out.extend_from_slice(b">>>>>>> commit\n");
                    }
                    _ => {}
                }
            }
            if let Some((text, owner)) = self.alines.get(p) {
                let replaced =
                    owner.is_some_and(|k| matches!(self.decide[k], Decide::B | Decide::Undecided));
                if !replaced && !self.struck.contains(&LineId::A(p)) {
                    out.extend_from_slice(text);
                }
            }
        }
        out
    }

    /// Replace the file with what the editor left: decided here again when it still holds
    /// well-formed conflicts, done when it holds none, kept for the editor otherwise.
    pub fn reload(&mut self, content: &[u8]) {
        if !conflict::has_markers(content) && !conflict::looks_binary(content) {
            let path = std::mem::take(&mut self.path);
            *self = File::new(path, b"");
            self.editor = Some("resolved in the editor".to_string());
            self.edited = Some(content.to_vec());
            return;
        }
        let path = std::mem::take(&mut self.path);
        *self = File::new(path, content);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Hunks,
    Place,
    Trim,
    Search(Back),
    Help,
}

// The mode a search prompt returns to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Back {
    Hunks,
    Place,
    Trim,
}

/// How the screen was left.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exit {
    Running,
    Submitted,
    Abandoned,
}

pub struct App {
    pub files: Vec<File>,
    file: usize,
    unit: usize,
    mode: Mode,
    // Lines the right pane is scrolled from where it would otherwise sit (the top in Hunks mode,
    // the caret centred in Place and Trim). Reset when the selection moves.
    vscroll: isize,
    // Height of the right pane's body, as last drawn, for page keys.
    view_h: usize,
    place_at: usize,
    place_unit: usize,
    trim_at: usize,
    show_base: bool,
    query: String,
    query_input: String,
    history: Vec<String>,
    history_pos: Option<usize>,
    a_label: String,
    b_label: String,
    pub message: Option<String>,
    pub exit: Exit,
    /// Set when the current file is to be opened in the editor; the caller runs it and reloads.
    pub editor_request: bool,
}

impl App {
    pub fn new(files: Vec<File>, a_label: String, b_label: String) -> App {
        let mut app = App {
            files,
            file: 0,
            unit: 0,
            mode: Mode::Hunks,
            vscroll: 0,
            view_h: PAGE * 2,
            place_at: 0,
            place_unit: 0,
            trim_at: 0,
            show_base: true,
            query: String::new(),
            query_input: String::new(),
            history: Vec::new(),
            history_pos: None,
            a_label,
            b_label,
            message: None,
            exit: Exit::Running,
            editor_request: false,
        };
        app.seek_undecided();
        app
    }

    fn current(&self) -> &File {
        &self.files[self.file]
    }

    pub fn remaining(&self) -> usize {
        self.files.iter().map(File::unresolved).sum()
    }

    /// The selected file and block, for callers and tests.
    pub fn at(&self) -> (usize, usize) {
        (self.file, self.unit)
    }

    fn seek_undecided(&mut self) {
        if let Some(i) = self.files.iter().position(|f| f.unresolved() > 0) {
            self.file = i;
            self.unit = self.files[i]
                .decide
                .iter()
                .position(|d| *d == Decide::Undecided)
                .unwrap_or(0);
            self.vscroll = 0;
        }
    }

    fn set(&mut self, d: Decide) {
        let unit = self.unit;
        if let Some(slot) = self.files[self.file].decide.get_mut(unit) {
            *slot = d;
            self.message = None;
            self.advance();
        } else {
            self.message = Some("nothing to decide here; E opens the editor".to_string());
        }
    }

    fn undo(&mut self) {
        let unit = self.unit;
        if let Some(slot) = self.files[self.file].decide.get_mut(unit) {
            *slot = Decide::Undecided;
        }
        self.message = None;
    }

    // Step to the next undecided block, wrapping across files; stays put when all are decided.
    fn advance(&mut self) {
        let n = self.files.len();
        for step in 0..=n {
            let f = (self.file + step) % n;
            let start = if step == 0 { self.unit + 1 } else { 0 };
            let next = self.files[f]
                .decide
                .iter()
                .enumerate()
                .skip(start)
                .find(|(_, d)| **d == Decide::Undecided)
                .map(|(i, _)| i);
            if let Some(u) = next {
                self.file = f;
                self.unit = u;
                self.vscroll = 0;
                return;
            }
            if step > 0 && self.files[f].editor.is_some() && self.files[f].unresolved() > 0 {
                self.file = f;
                self.unit = 0;
                self.vscroll = 0;
                return;
            }
        }
    }

    fn move_unit(&mut self, delta: isize) {
        let n = self.current().units();
        if n == 0 {
            return;
        }
        self.unit = (self.unit as isize + delta).clamp(0, n as isize - 1) as usize;
        self.vscroll = 0;
        self.message = None;
    }

    fn move_file(&mut self, delta: isize) {
        let n = self.files.len() as isize;
        let next = (self.file as isize + delta).clamp(0, n - 1) as usize;
        if next != self.file {
            self.file = next;
            self.unit = 0;
            self.vscroll = 0;
            self.message = None;
        }
    }

    fn begin_place(&mut self) {
        let unit = self.unit;
        let Some(&pos) = self.current().block_pos.get(unit) else {
            self.message = Some("nothing to graft here".to_string());
            return;
        };
        self.place_unit = unit;
        self.place_at = match self.current().decide[unit] {
            Decide::Graft { at } => at,
            _ => pos,
        };
        self.mode = Mode::Place;
        self.vscroll = 0;
        self.message = None;
    }

    fn begin_trim(&mut self) {
        let f = self.current();
        if f.editor.is_some() {
            self.message = Some("nothing to trim here; E opens the editor".to_string());
            return;
        }
        // Cursor on the first row of the selected block, else where the block would be.
        let rows = f.layout(true).unwrap_or_default();
        let unit = self.unit;
        self.trim_at = rows
            .iter()
            .position(|r| r.block == Some(unit))
            .or_else(|| {
                let pos = f.block_pos.get(unit).copied()?;
                rows.iter()
                    .position(|r| matches!(r.id, LineId::A(n) if n >= pos))
            })
            .unwrap_or(0);
        self.mode = Mode::Trim;
        self.vscroll = 0;
        self.message = None;
    }

    fn move_caret(&mut self, delta: isize) {
        let n = self.current().a_len() as isize;
        self.place_at = (self.place_at as isize + delta).clamp(0, n) as usize;
        self.vscroll = 0;
    }

    fn trim_rows(&self) -> Vec<Row> {
        self.current().layout(true).unwrap_or_default()
    }

    fn move_trim(&mut self, delta: isize) {
        let n = self.trim_rows().len() as isize;
        if n == 0 {
            return;
        }
        self.trim_at = (self.trim_at as isize + delta).clamp(0, n - 1) as usize;
        self.vscroll = 0;
    }

    fn page(&self) -> usize {
        self.view_h.max(2)
    }

    // The right pane's own scroll keys, the same in every mode but the search prompt: J/K and
    // Shift-Up/Down a line, Shift-PgUp/PgDn a page, Ctrl-d/u half a page, Shift-Home/End far.
    fn scroll_key(&mut self, key: &KeyEvent) -> bool {
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let page = self.page() as isize;
        let by = match key.code {
            KeyCode::Char('J') => 1,
            KeyCode::Char('K') => -1,
            KeyCode::Down if shift => 1,
            KeyCode::Up if shift => -1,
            KeyCode::PageDown if shift => page,
            KeyCode::PageUp if shift => -page,
            KeyCode::Char('d') if ctrl => page / 2,
            KeyCode::Char('u') if ctrl => -(page / 2),
            KeyCode::End if shift => 1_000_000,
            KeyCode::Home if shift => -1_000_000,
            _ => return false,
        };
        self.vscroll = self.vscroll.saturating_add(by).clamp(-1_000_000, 1_000_000);
        true
    }

    /// Handle one key.
    pub fn key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if key.code == KeyCode::Char('c') && ctrl {
            self.exit = Exit::Abandoned;
            return;
        }
        let mode = self.mode;
        match mode {
            Mode::Search(back) => self.key_search(key, back, ctrl),
            Mode::Help => self.mode = Mode::Hunks,
            _ if self.scroll_key(&key) => {}
            Mode::Hunks => self.key_hunks(key),
            Mode::Place => self.key_place(key),
            Mode::Trim => self.key_trim(key),
        }
    }

    fn key_hunks(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.exit = Exit::Abandoned,
            KeyCode::Char('a') => self.set(Decide::A),
            KeyCode::Char('b') => self.set(Decide::B),
            KeyCode::Char('m') => self.begin_place(),
            KeyCode::Char('d') => self.begin_trim(),
            KeyCode::Char('D') => {
                let n = self.files[self.file].trim_duplicates();
                self.message = Some(format!("{n} doubled line(s) struck; d to review"));
            }
            KeyCode::Char('u') => self.undo(),
            KeyCode::Char('=') => self.show_base = !self.show_base,
            KeyCode::Char('E') => self.editor_request = true,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('/') => self.begin_search(Back::Hunks),
            KeyCode::Char('n') => self.repeat_search(true),
            KeyCode::Char('N') => self.repeat_search(false),
            KeyCode::Char('j') | KeyCode::Down => self.move_unit(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_unit(-1),
            KeyCode::Char(']') | KeyCode::Tab => self.move_file(1),
            KeyCode::Char('[') | KeyCode::BackTab => self.move_file(-1),
            KeyCode::Enter => {
                if self.remaining() == 0 {
                    self.exit = Exit::Submitted;
                } else {
                    self.message =
                        Some(format!("{} conflict(s) still undecided", self.remaining()));
                }
            }
            _ => {}
        }
    }

    fn key_place(&mut self, key: KeyEvent) {
        let page = self.page() as isize;
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Hunks;
                self.vscroll = 0;
                self.message = None;
            }
            KeyCode::Enter => {
                let at = self.place_at;
                self.unit = self.place_unit;
                self.mode = Mode::Hunks;
                self.set(Decide::Graft { at });
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_caret(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_caret(-1),
            KeyCode::PageDown => self.move_caret(page),
            KeyCode::PageUp => self.move_caret(-page),
            KeyCode::Char('g') | KeyCode::Home => {
                self.move_caret(-(self.current().a_len() as isize))
            }
            KeyCode::Char('G') | KeyCode::End => self.move_caret(self.current().a_len() as isize),
            KeyCode::Char('/') => self.begin_search(Back::Place),
            KeyCode::Char('n') => self.repeat_search(true),
            KeyCode::Char('N') => self.repeat_search(false),
            _ => {}
        }
    }

    fn key_trim(&mut self, key: KeyEvent) {
        let page = self.page() as isize;
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                self.mode = Mode::Hunks;
                self.vscroll = 0;
            }
            KeyCode::Char(' ') | KeyCode::Char('x') => {
                if let Some(r) = self.trim_rows().get(self.trim_at) {
                    let id = r.id;
                    self.files[self.file].toggle_strike(id);
                }
                self.move_trim(1);
            }
            KeyCode::Char('D') => {
                let n = self.files[self.file].trim_duplicates();
                self.message = Some(format!("{n} doubled line(s) struck"));
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_trim(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_trim(-1),
            KeyCode::PageDown => self.move_trim(page),
            KeyCode::PageUp => self.move_trim(-page),
            KeyCode::Char('g') | KeyCode::Home => self.move_trim(-1_000_000),
            KeyCode::Char('G') | KeyCode::End => self.move_trim(1_000_000),
            KeyCode::Char('/') => self.begin_search(Back::Trim),
            KeyCode::Char('n') => self.repeat_search(true),
            KeyCode::Char('N') => self.repeat_search(false),
            _ => {}
        }
    }

    fn begin_search(&mut self, back: Back) {
        self.query_input.clear();
        self.history_pos = None;
        self.mode = Mode::Search(back);
        self.message = None;
    }

    fn key_search(&mut self, key: KeyEvent, back: Back, ctrl: bool) {
        let to = |b: Back| match b {
            Back::Hunks => Mode::Hunks,
            Back::Place => Mode::Place,
            Back::Trim => Mode::Trim,
        };
        match key.code {
            KeyCode::Esc => {
                self.query_input.clear();
                self.mode = to(back);
            }
            KeyCode::Enter => {
                self.mode = to(back);
                let q = std::mem::take(&mut self.query_input);
                if q.is_empty() {
                    return;
                }
                self.history.retain(|h| *h != q);
                self.history.push(q.clone());
                self.query = q;
                self.search_from_here(true, false);
            }
            KeyCode::Backspace => {
                self.query_input.pop();
            }
            KeyCode::Up => {
                if self.history.is_empty() {
                    return;
                }
                let i = match self.history_pos {
                    None => self.history.len() - 1,
                    Some(i) => i.saturating_sub(1),
                };
                self.history_pos = Some(i);
                self.query_input = self.history[i].clone();
            }
            KeyCode::Down => match self.history_pos {
                Some(i) if i + 1 < self.history.len() => {
                    self.history_pos = Some(i + 1);
                    self.query_input = self.history[i + 1].clone();
                }
                _ => {
                    self.history_pos = None;
                    self.query_input.clear();
                }
            },
            KeyCode::Char(c) if !ctrl => self.query_input.push(c),
            _ => {}
        }
    }

    fn repeat_search(&mut self, forward: bool) {
        if self.query.is_empty() {
            self.message = Some("no active search; / starts one".to_string());
            return;
        }
        self.search_from_here(forward, true);
    }

    // Matching is smartcase: case-insensitive unless the query holds a capital.
    fn matcher(&self) -> impl Fn(&[u8]) -> bool + '_ {
        let sensitive = self.query.chars().any(char::is_uppercase);
        let q = if sensitive {
            self.query.clone()
        } else {
            self.query.to_lowercase()
        };
        move |line: &[u8]| {
            let s = String::from_utf8_lossy(line);
            if sensitive {
                s.contains(q.as_str())
            } else {
                s.to_lowercase().contains(q.as_str())
            }
        }
    }

    // Jump to the next (or previous) match in the current mode's space, wrapping once. `step`
    // starts strictly past the current position so a repeat moves on.
    fn search_from_here(&mut self, forward: bool, step: bool) {
        let hit = self.matcher();
        let found = match self.mode {
            Mode::Place => {
                let lines: Vec<&[u8]> = self.current().alines.iter().map(|(l, _)| &l[..]).collect();
                let from = if forward && step {
                    self.place_at + 1
                } else {
                    self.place_at
                };
                find(lines.len(), from, forward, |i| hit(lines[i])).map(|i| {
                    // The caret is a boundary: before the matching line.
                    (0, i)
                })
            }
            Mode::Trim => {
                let rows = self.trim_rows();
                let from = if forward && step {
                    self.trim_at + 1
                } else {
                    self.trim_at
                };
                find(rows.len(), from, forward, |i| hit(&rows[i].text)).map(|i| (0, i))
            }
            _ => {
                // Blocks across all files, in order; a block matches on any of its three sides.
                let mut all = Vec::new();
                for (fi, f) in self.files.iter().enumerate() {
                    for (k, b) in f.blocks().iter().enumerate() {
                        let any = [&b.ours, &b.base, &b.theirs]
                            .iter()
                            .any(|side| side.split_inclusive(|&c| c == b'\n').any(&hit));
                        all.push(((fi, k), any));
                    }
                }
                let here = all
                    .iter()
                    .position(|(at, _)| *at == (self.file, self.unit))
                    .unwrap_or(0);
                let from = if forward && step { here + 1 } else { here };
                find(all.len(), from, forward, |i| all[i].1).map(|i| all[i].0)
            }
        };
        drop(hit);
        let Some((a, b)) = found else {
            self.message = Some(format!("no match for \"{}\"", self.query));
            return;
        };
        self.message = None;
        self.vscroll = 0;
        match self.mode {
            Mode::Place => self.place_at = b,
            Mode::Trim => self.trim_at = b,
            _ => {
                self.file = a;
                self.unit = b;
            }
        }
    }

    /// Replace the current file with what the editor left.
    pub fn reload_current(&mut self, content: &[u8]) {
        self.files[self.file].reload(content);
        self.unit = 0;
        self.vscroll = 0;
        self.mode = Mode::Hunks;
        self.message = Some(if self.current().editor.is_some() {
            if self.current().unresolved() == 0 {
                "resolved in the editor".to_string()
            } else {
                "still not decidable here; E opens the editor again".to_string()
            }
        } else {
            "reloaded from the editor; decided conflicts are now plain text".to_string()
        });
    }

    /// The current file's path.
    pub fn current_path(&self) -> &str {
        &self.current().path
    }
}

// First index in 0..n at or after `from` (forward) or before `from` (backward) where `hit` holds,
// wrapping once.
fn find(n: usize, from: usize, forward: bool, hit: impl Fn(usize) -> bool) -> Option<usize> {
    if n == 0 {
        return None;
    }
    let from = from.min(n);
    if forward {
        (from..n).chain(0..from).find(|&i| hit(i))
    } else {
        (0..from).rev().chain((from..n).rev()).find(|&i| hit(i))
    }
}

// Scroll offset that keeps row `caret` near the middle of an `h`-row pane over `total` rows,
// shifted by the pane's own `offset`, within bounds.
fn scroll_for(caret: usize, total: usize, h: usize, offset: isize) -> usize {
    let max = total.saturating_sub(h);
    let centred = caret.saturating_sub(h / 2) as isize;
    (centred + offset).clamp(0, max as isize) as usize
}

const A_STYLE: Style = Style::new().fg(Color::Cyan);
const B_STYLE: Style = Style::new().fg(Color::Magenta);
const DIM: Style = Style::new().fg(Color::DarkGray);

fn struck_style() -> Style {
    Style::new()
        .fg(Color::Red)
        .add_modifier(Modifier::CROSSED_OUT)
}

fn decision_text(f: &File, k: usize) -> String {
    let state = match f.decide[k] {
        Decide::Undecided => "undecided".to_string(),
        Decide::A => "A: keep the tree's lines".to_string(),
        Decide::B => "B: take the commit's lines in place".to_string(),
        Decide::Graft { at } => format!(
            "graft: keep the tree's lines, insert the commit's before line {}",
            at + 1
        ),
    };
    match f.struck_in(k) {
        0 => state,
        n => format!("{state}  ({n} line(s) struck)"),
    }
}

// Lines of shared text just before (or after) block `k`.
fn context(f: &File, k: usize, before: bool) -> Vec<String> {
    let mut seen = 0;
    let mut idx = None;
    for (i, s) in f.segs.iter().enumerate() {
        if matches!(s, Segment::Block(_)) {
            if seen == k {
                idx = Some(i);
                break;
            }
            seen += 1;
        }
    }
    let Some(i) = idx else {
        return Vec::new();
    };
    let neighbour = if before {
        i.checked_sub(1).and_then(|j| f.segs.get(j))
    } else {
        f.segs.get(i + 1)
    };
    let Some(Segment::Text(t)) = neighbour else {
        return Vec::new();
    };
    let lines: Vec<String> = split_lines(t).iter().map(|l| lossy(l)).collect();
    if before {
        lines[lines.len().saturating_sub(CONTEXT)..].to_vec()
    } else {
        lines.into_iter().take(CONTEXT).collect()
    }
}

fn hunk_view(app: &App) -> Vec<Line<'static>> {
    let f = app.current();
    let mut out = Vec::new();
    if let Some(why) = &f.editor {
        out.push(Line::from(f.path.clone()));
        out.push(Line::from(""));
        if f.unresolved() == 0 {
            out.push(Line::from("resolved in the editor; E opens it again"));
        } else {
            out.push(Line::from(format!("not decidable here: {why}")));
            out.push(Line::from("E opens this file in the editor."));
        }
        return out;
    }
    let blocks = f.blocks();
    let Some(b) = blocks.get(app.unit) else {
        out.push(Line::from("(no conflict in this file)"));
        return out;
    };
    out.push(Line::from(vec![
        Span::styled(
            format!("conflict {}/{}", app.unit + 1, blocks.len()),
            Style::new().add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "   git block {}, tree line {}",
                b.group + 1,
                f.block_pos[app.unit] + 1
            ),
            DIM,
        ),
    ]));
    out.push(Line::from(""));
    for l in context(f, app.unit, true) {
        out.push(Line::from(format!("  {l}")));
    }
    let side = |out: &mut Vec<Line<'static>>, tag: &str, label: &str, bytes: &[u8], st: Style| {
        out.push(Line::from(Span::styled(
            format!("{tag}  {label}"),
            st.add_modifier(Modifier::BOLD),
        )));
        if bytes.is_empty() {
            out.push(Line::from(Span::styled(format!("{tag}  (no lines)"), st)));
        }
        for l in split_lines(bytes) {
            out.push(Line::from(Span::styled(format!("{tag} {}", lossy(&l)), st)));
        }
    };
    let a_label = app.a_label.clone();
    let b_label = app.b_label.clone();
    // A lines and B lines show their strikes.
    out.push(Line::from(Span::styled(
        format!("A  {a_label}"),
        A_STYLE.add_modifier(Modifier::BOLD),
    )));
    let pos = f.block_pos[app.unit];
    let a_lines = split_lines(&b.ours);
    if a_lines.is_empty() {
        out.push(Line::from(Span::styled("A  (no lines)", A_STYLE)));
    }
    for (i, l) in a_lines.iter().enumerate() {
        let st = if f.is_struck(LineId::A(pos + i)) {
            struck_style()
        } else {
            A_STYLE
        };
        out.push(Line::from(Span::styled(format!("A {}", lossy(l)), st)));
    }
    if app.show_base {
        side(&mut out, "|", "common ancestor (= hides)", &b.base, DIM);
    }
    out.push(Line::from(Span::styled(
        format!("B  {b_label}"),
        B_STYLE.add_modifier(Modifier::BOLD),
    )));
    let b_lines = split_lines(&b.theirs);
    if b_lines.is_empty() {
        out.push(Line::from(Span::styled("B  (no lines)", B_STYLE)));
    }
    for (i, l) in b_lines.iter().enumerate() {
        let st = if f.is_struck(LineId::B(app.unit, i)) {
            struck_style()
        } else {
            B_STYLE
        };
        out.push(Line::from(Span::styled(format!("B {}", lossy(l)), st)));
    }
    for l in context(f, app.unit, false) {
        out.push(Line::from(format!("  {l}")));
    }
    out.push(Line::from(""));
    out.push(Line::from(Span::styled(
        decision_text(f, app.unit),
        Style::new().add_modifier(Modifier::BOLD),
    )));
    out
}

// Place mode: the tree's copy with the caret gap and the B lines previewed there. Returns the lines
// and the row of the caret.
fn place_view(app: &App) -> (Vec<Line<'static>>, usize) {
    let f = app.current();
    let width = (f.a_len() + 1).to_string().len();
    let incoming = f
        .blocks()
        .get(app.place_unit)
        .map(|b| split_lines(&b.theirs))
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut caret_row = 0;
    let hit = (!app.query.is_empty()).then(|| app.matcher());
    for p in 0..=f.a_len() {
        if p == app.place_at {
            caret_row = out.len();
            out.push(Line::from(Span::styled(
                format!("{:>width$} ┤ insert here ├", ""),
                Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )));
            for l in &incoming {
                out.push(Line::from(Span::styled(
                    format!("{:>width$} + {}", "", lossy(l)),
                    B_STYLE,
                )));
            }
        }
        if let Some((l, owner)) = f.alines.get(p) {
            let mut st = if owner == &Some(app.place_unit) {
                A_STYLE
            } else {
                Style::new()
            };
            if hit.as_ref().is_some_and(|h| h(l)) {
                st = st.add_modifier(Modifier::UNDERLINED);
            }
            out.push(Line::from(Span::styled(
                format!("{:>width$}   {}", p + 1, lossy(l)),
                st,
            )));
        }
    }
    (out, caret_row)
}

// Trim mode: the assembled file, each line tagged by origin, struck lines crossed out.
fn trim_view(app: &App) -> (Vec<Line<'static>>, usize) {
    let f = app.current();
    let rows = f.layout(true).unwrap_or_default();
    let width = rows.len().to_string().len();
    let mut out = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        let (tag, mut st) = match (r.id, r.undecided) {
            (_, true) => ("?", DIM),
            (LineId::B(..), _) => ("B", B_STYLE),
            (LineId::A(_), _) if r.block.is_some() => ("A", A_STYLE),
            _ => (" ", Style::new()),
        };
        if f.is_struck(r.id) {
            st = struck_style();
        }
        if i == app.trim_at {
            st = st.add_modifier(Modifier::REVERSED);
        }
        out.push(Line::from(Span::styled(
            format!("{:>width$} {tag} {}", i + 1, lossy(&r.text)),
            st,
        )));
    }
    (out, app.trim_at)
}

fn help_lines() -> Vec<Line<'static>> {
    [
        "Resolve: decide each conflict; Enter writes the files and records the resolution.",
        "",
        "  a            keep A, the tree's lines",
        "  b            take B, the commit's lines, in place",
        "  m            graft: keep A and insert B at a line picked by hand",
        "  d            trim: strike lines of the result (Space strikes / unstrikes)",
        "  D            strike B lines that only repeat the line next to them",
        "  u            undo the decision (strikes are kept)",
        "  j/k          next / previous conflict      Tab ] / Shift-Tab [  next / previous file",
        "  / n N        search the conflicts (smartcase; Up/Down recall earlier searches)",
        "  =            show / hide the common ancestor",
        "  E            open the current file in the editor, decisions so far applied",
        "  J/K Shift-Up/Down   scroll the right pane a line",
        "  Shift-PgUp/PgDn     a page    Ctrl-d/u  half a page    Shift-Home/End  top / bottom",
        "  Enter        write and record (once nothing is undecided)",
        "  q Esc        leave; nothing is written or recorded",
        "",
        "Graft: j/k PgUp/PgDn g/G move the caret, / n N search, Enter places, Esc cancels.",
        "Trim:  j/k PgUp/PgDn g/G move, Space strikes, D strikes doubled lines, / n N, Esc back.",
        "",
        "any key closes this help",
    ]
    .into_iter()
    .map(Line::from)
    .collect()
}

fn footer(app: &App) -> String {
    match app.mode {
        Mode::Hunks => "a keep A  b take B  m graft  d trim  D trim doubles  u undo  / search  \
                        = ancestor  E editor  J/K scroll  Enter record  q leave  ? help"
            .to_string(),
        Mode::Place => "j/k move caret  PgUp/PgDn  g/G  / search  n/N  J/K scroll  Enter place  \
                        Esc cancel"
            .to_string(),
        Mode::Trim => "j/k move  Space strike  D trim doubles  / search  n/N  J/K scroll  \
                       Esc back"
            .to_string(),
        Mode::Search(_) => format!(
            "/{}▏  Enter search  Up/Down history  Esc cancel",
            app.query_input
        ),
        Mode::Help => "any key closes the help".to_string(),
    }
}

fn draw(f: &mut Frame, app: &mut App) {
    let [body, msg, foot] = Layout::vertical([
        Constraint::Min(3),
        Constraint::Length(1),
        Constraint::Length(2),
    ])
    .areas(f.area());
    let [left, right] =
        Layout::horizontal([Constraint::Length(32), Constraint::Min(20)]).areas(body);
    draw_files(f, app, left);
    draw_right(f, app, right);
    let text = app
        .message
        .clone()
        .unwrap_or_else(|| format!("{} conflict(s) left", app.remaining()));
    f.render_widget(
        Paragraph::new(text).style(Style::new().fg(Color::Yellow)),
        msg,
    );
    f.render_widget(
        Paragraph::new(footer(app))
            .wrap(Wrap { trim: true })
            .style(DIM),
        foot,
    );
}

fn draw_files(f: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .files
        .iter()
        .map(|file| {
            let name = file
                .path
                .rsplit('/')
                .next()
                .unwrap_or(&file.path)
                .to_string();
            let state = match (file.editor.is_some(), file.unresolved()) {
                (true, 0) => "edited".to_string(),
                (true, _) => "editor".to_string(),
                (false, 0) => "done".to_string(),
                (false, n) => format!("{n} left"),
            };
            let st = if file.unresolved() == 0 {
                DIM
            } else {
                Style::new()
            };
            ListItem::new(format!("{name:<20} {state}")).style(st)
        })
        .collect();
    let mut state = ListState::default().with_selected(Some(app.file));
    f.render_stateful_widget(
        List::new(items)
            .block(Pane::bordered().title(" files "))
            .highlight_symbol("▶ ")
            .highlight_style(Style::new().add_modifier(Modifier::BOLD)),
        area,
        &mut state,
    );
}

fn draw_right(f: &mut Frame, app: &mut App, area: Rect) {
    let h = area.height.saturating_sub(2) as usize;
    app.view_h = h;
    let title = match app.mode {
        Mode::Place => format!(" {}   graft: pick where B goes ", app.current().path),
        Mode::Trim => format!(" {}   trim ", app.current().path),
        _ => format!(" {} ", app.current().path),
    };
    let (lines, scroll) = match app.mode {
        Mode::Help => (help_lines(), 0),
        Mode::Place | Mode::Search(Back::Place) => {
            let (lines, caret) = place_view(app);
            let s = scroll_for(caret, lines.len(), h, app.vscroll);
            (lines, s)
        }
        Mode::Trim | Mode::Search(Back::Trim) => {
            let (lines, caret) = trim_view(app);
            let s = scroll_for(caret, lines.len(), h, app.vscroll);
            (lines, s)
        }
        _ => {
            let lines = hunk_view(app);
            let max = lines.len().saturating_sub(h) as isize;
            (lines, app.vscroll.clamp(0, max.max(0)) as usize)
        }
    };
    let scroll = u16::try_from(scroll).unwrap_or(u16::MAX);
    f.render_widget(
        Paragraph::new(lines)
            .block(Pane::bordered().title(title))
            .scroll((scroll, 0)),
        area,
    );
}

/// Run the screen on a terminal it opens and closes itself. `edit(path, content)` writes `content`
/// (the file with the decisions so far applied, `File::partial`) to the file, runs the editor on
/// it with the terminal released, and returns the file's content afterwards. Returns the
/// resolved (path, content) of every file, or None when the screen was left without recording.
pub fn run(
    mut app: App,
    edit: &mut dyn FnMut(&str, &[u8]) -> Result<Vec<u8>>,
) -> Result<Option<Vec<(String, Vec<u8>)>>> {
    let mut terminal = ratatui::try_init()?;
    let result = (|| -> Result<()> {
        while app.exit == Exit::Running {
            terminal.draw(|f| draw(f, &mut app))?;
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                app.key(key);
            }
            if std::mem::take(&mut app.editor_request) {
                ratatui::restore();
                let path = app.current_path().to_string();
                let content = app.files[app.file].partial();
                let edited = edit(&path, &content);
                terminal = ratatui::try_init()?;
                match edited {
                    Ok(bytes) => app.reload_current(&bytes),
                    Err(e) => app.message = Some(format!("editor: {e:#}")),
                }
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result?;
    if app.exit != Exit::Submitted {
        return Ok(None);
    }
    let mut out = Vec::new();
    for file in &app.files {
        if let Some(bytes) = file.render() {
            out.push((file.path.clone(), bytes));
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A conflicted file: `top`, one marker block, `bottom`.
    fn marked(ours: &str, base: &str, theirs: &str) -> String {
        format!(
            "top\n<<<<<<< HEAD\n{ours}||||||| parent\n{base}=======\n{theirs}>>>>>>> fix\nbottom\n"
        )
    }

    fn file(ours: &str, base: &str, theirs: &str) -> File {
        File::new("f.c".to_string(), marked(ours, base, theirs).as_bytes())
    }

    fn press(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
    }

    fn code(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn app(files: Vec<File>) -> App {
        App::new(files, "tree".into(), "fix".into())
    }

    fn typ(app: &mut App, q: &str) {
        for c in q.chars() {
            app.key(press(c));
        }
    }

    #[test]
    fn a_and_b_render_each_side() {
        let mut f = file("x\n", "o\n", "y\n");
        assert_eq!(f.units(), 1);
        f.decide[0] = Decide::A;
        assert_eq!(f.render().unwrap(), b"top\nx\nbottom\n");
        f.decide[0] = Decide::B;
        assert_eq!(f.render().unwrap(), b"top\ny\nbottom\n");
    }

    #[test]
    fn graft_keeps_a_and_inserts_b_at_the_boundary() {
        let mut f = file("x\n", "o\n", "y\n");
        f.decide[0] = Decide::Graft { at: 0 };
        assert_eq!(f.render().unwrap(), b"y\ntop\nx\nbottom\n");
        f.decide[0] = Decide::Graft { at: 3 };
        assert_eq!(f.render().unwrap(), b"top\nx\nbottom\ny\n");
    }

    #[test]
    fn render_waits_for_every_decision() {
        assert!(file("x\n", "o\n", "y\n").render().is_none());
    }

    #[test]
    fn a_file_without_an_ancestor_goes_to_the_editor() {
        let f = File::new("f".into(), b"<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x\n");
        assert!(f.editor.is_some());
        assert_eq!(f.unresolved(), 1);
    }

    #[test]
    fn strikes_drop_lines_and_survive_a_change_of_decision() {
        // Grafting B after `}` doubles the closing brace: strike B's own copy.
        let mut f = File::new(
            "f".into(),
            b"fn a() {\n<<<<<<< HEAD\n    old();\n||||||| p\n=======\n    new();\n}\n\
              >>>>>>> x\n}\n",
        );
        // Graft before the tree's closing brace (line 3): B's own `}` lands beside it.
        f.decide[0] = Decide::Graft { at: 2 };
        let rows = f.layout(false).unwrap();
        let brace = rows
            .iter()
            .find(|r| matches!(r.id, LineId::B(..)) && r.text == b"}\n")
            .unwrap()
            .id;
        f.toggle_strike(brace);
        assert_eq!(
            f.render().unwrap(),
            b"fn a() {\n    old();\n    new();\n}\n"
        );
        f.decide[0] = Decide::B;
        assert!(!String::from_utf8_lossy(&f.render().unwrap()).contains("old"));
        assert_eq!(f.render().unwrap(), b"fn a() {\n    new();\n}\n");
    }

    #[test]
    fn trim_duplicates_strikes_only_repeated_edges() {
        // B carries a blank line and `}` the tree already has right where B lands.
        let mut f = File::new(
            "f".into(),
            b"a\n}\n<<<<<<< HEAD\n||||||| p\n=======\n}\nb\n\n>>>>>>> x\n\nz\n",
        );
        f.decide[0] = Decide::B;
        let n = f.trim_duplicates();
        assert_eq!(n, 2, "{:?}", f.struck);
        assert_eq!(f.render().unwrap(), b"a\n}\nb\n\nz\n");
    }

    #[test]
    fn deciding_advances_and_enter_submits() {
        let mut a = app(vec![file("x\ns\nx2\n", "o\n", "y\ns\ny2\n")]);
        assert_eq!(a.remaining(), 2);
        a.key(press('a'));
        assert_eq!(a.at(), (0, 1));
        a.key(code(KeyCode::Enter));
        assert_eq!(a.exit, Exit::Running);
        a.key(press('b'));
        a.key(code(KeyCode::Enter));
        assert_eq!(a.exit, Exit::Submitted);
        assert_eq!(a.files[0].render().unwrap(), b"top\nx\ns\ny2\nbottom\n");
    }

    #[test]
    fn m_then_enter_records_a_graft_at_the_caret() {
        let mut a = app(vec![file("x\n", "o\n", "y\n")]);
        a.key(press('m'));
        assert_eq!(a.mode, Mode::Place);
        a.key(press('g'));
        a.key(code(KeyCode::Enter));
        assert_eq!(a.mode, Mode::Hunks);
        assert_eq!(a.files[0].decide[0], Decide::Graft { at: 0 });
    }

    #[test]
    fn esc_in_placement_leaves_the_block_undecided() {
        let mut a = app(vec![file("x\n", "o\n", "y\n")]);
        a.key(press('m'));
        a.key(code(KeyCode::Esc));
        assert_eq!(a.files[0].decide[0], Decide::Undecided);
    }

    #[test]
    fn placement_search_is_smartcase_and_wraps() {
        let mut a = app(vec![file("Foo\n", "o\n", "y\n")]);
        a.key(press('m'));
        a.key(press('/'));
        typ(&mut a, "foo");
        a.key(code(KeyCode::Enter));
        assert_eq!(a.place_at, 1); // before `Foo`, case-insensitive
        a.key(press('/'));
        typ(&mut a, "Top");
        a.key(code(KeyCode::Enter));
        assert!(a.message.is_some()); // capital: case-sensitive, `top` misses
        assert_eq!(a.place_at, 1);
        a.key(press('/'));
        typ(&mut a, "o");
        a.key(code(KeyCode::Enter));
        let first = a.place_at;
        a.key(press('n'));
        a.key(press('n'));
        a.key(press('n'));
        assert_eq!(a.place_at, first); // three lines hold `o`: wrapped round
    }

    #[test]
    fn search_history_recalls_with_up() {
        let mut a = app(vec![file("x\n", "o\n", "y\n")]);
        a.key(press('/'));
        typ(&mut a, "first");
        a.key(code(KeyCode::Enter));
        a.key(press('/'));
        a.key(code(KeyCode::Up));
        assert_eq!(a.query_input, "first");
    }

    #[test]
    fn hunk_search_jumps_across_files() {
        let f1 = file("x\n", "o\n", "y\n");
        let f2 = File::new("g.c".into(), marked("p\n", "o\n", "needle\n").as_bytes());
        let mut a = app(vec![f1, f2]);
        a.key(press('/'));
        typ(&mut a, "needle");
        a.key(code(KeyCode::Enter));
        assert_eq!(a.at(), (1, 0));
    }

    #[test]
    fn shift_keys_scroll_the_right_pane_and_j_k_do_not() {
        let mut a = app(vec![file("x\n", "o\n", "y\n")]);
        a.key(KeyEvent::new(KeyCode::Char('J'), KeyModifiers::SHIFT));
        a.key(KeyEvent::new(KeyCode::Down, KeyModifiers::SHIFT));
        assert_eq!(a.vscroll, 2);
        a.key(KeyEvent::new(KeyCode::Char('K'), KeyModifiers::SHIFT));
        assert_eq!(a.vscroll, 1);
        a.key(KeyEvent::new(KeyCode::PageDown, KeyModifiers::SHIFT));
        assert_eq!(a.vscroll, 1 + a.page() as isize);
        // In placement the shift keys move the view, not the caret.
        a.key(press('m'));
        let caret = a.place_at;
        a.key(KeyEvent::new(KeyCode::Char('J'), KeyModifiers::SHIFT));
        assert_eq!(a.place_at, caret);
        assert_eq!(a.vscroll, 1);
    }

    #[test]
    fn trim_mode_strikes_the_line_under_the_cursor() {
        let mut a = app(vec![file("x\n", "o\n", "y\n")]);
        a.key(press('b'));
        a.key(press('d'));
        assert_eq!(a.mode, Mode::Trim);
        a.key(press(' '));
        a.key(code(KeyCode::Esc));
        assert_eq!(a.files[0].render().unwrap(), b"top\nbottom\n");
    }

    #[test]
    fn editor_reload_without_markers_resolves_the_file() {
        let mut a = app(vec![File::new(
            "f".into(),
            b"<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x\n",
        )]);
        assert_eq!(a.remaining(), 1);
        a.key(press('E'));
        assert!(a.editor_request);
        a.reload_current(b"a\nb\n");
        assert_eq!(a.remaining(), 0);
        assert_eq!(a.files[0].render().unwrap(), b"a\nb\n");
        assert_eq!(a.files[0].path, "f");
    }

    #[test]
    fn the_editor_gets_the_decisions_so_far_and_the_rest_as_markers() {
        let mut f = file("x\ns\nx2\n", "o\n", "y\ns\ny2\n");
        assert_eq!(f.units(), 2);
        f.decide[0] = Decide::B;
        let partial = f.partial();
        let text = String::from_utf8_lossy(&partial);
        assert!(text.starts_with("top\ny\ns\n<<<<<<< tree\nx2\n||||||| common ancestor\no\n"));
        // Read back: the decided block is text, the undecided one is offered again with its
        // ancestor.
        let mut again = File::new("f.c".into(), &partial);
        assert!(again.editor.is_none());
        assert_eq!(again.units(), 1);
        again.decide[0] = Decide::A;
        assert_eq!(again.render().unwrap(), b"top\ny\ns\nx2\nbottom\n");
    }

    #[test]
    fn q_abandons() {
        let mut a = app(vec![file("x\n", "o\n", "y\n")]);
        a.key(press('q'));
        assert_eq!(a.exit, Exit::Abandoned);
    }
}
