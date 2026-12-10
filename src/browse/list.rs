// The commit list pane: row text, the tree column and row colours.

use super::*;

impl App {
    pub(super) fn row_style(&self, idx: usize, r: &Row) -> Style {
        use crate::integrate::Outcome;
        let mut base = match self.stack.get(&r.sha).map(|s| s.outcome) {
            Some(Outcome::Built) => Style::new().fg(Color::Green),
            Some(Outcome::Breaks | Outcome::Conflict) => Style::new().fg(Color::LightRed),
            _ => state_style(self.cat.state(idx)),
        };
        if self.sweeping().is_some_and(|s| r.sha.starts_with(s)) {
            base = base
                .bg(Color::Yellow)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD);
        }
        if idx == self.cat.base_index || Some(idx) == self.cat.high_water() {
            base.add_modifier(Modifier::UNDERLINED)
        } else {
            base
        }
    }

    pub(super) fn render_list(&mut self, frame: &mut Frame, area: Rect) {
        self.list_h = area.height.saturating_sub(2).max(1) as usize;
        self.clamp_offset();
        let end = (self.offset + self.list_h).min(self.visible.len());
        let width = area.width.saturating_sub(2) as usize;
        let selected = self.visible.get(self.cursor).copied();
        // While a sweep runs, the cursor row shows its progress; otherwise the row is padded to
        // the full width so the highlight covers the whole row evenly.
        let bar = self
            .sweep
            .as_ref()
            .filter(|j| j.status.is_none())
            .map(|j| j.progress.map_or((0, 1), |(i, n)| (i.saturating_sub(1), n)));
        // Rows on screen have their relevance settled before they are drawn, so a row's state does
        // not change when the cursor reaches it (history rows are not covered by the background
        // read of the upstream side).
        let shown: Vec<usize> = self.visible[self.offset..end].to_vec();
        self.cat.resolve_relevance_many(&shown);
        let hw = self.cat.high_water();
        let items: Vec<ListItem> = self.visible[self.offset..end]
            .iter()
            .map(|&i| {
                let r = &self.cat.rows[i];
                let status = self.cat.state(i).label();
                let mut tags = String::new();
                // A commit not in the tree that would introduce a CVE if picked.
                if r.introduces_cve() && !r.present() {
                    tags.push_str(" INTRO");
                }
                if r.is_revert() {
                    tags.push_str(" REVERT");
                }
                if self.cat.fix_is_moot(i) {
                    tags.push_str(" moot");
                }
                let base_mark = if i == self.cat.base_index {
                    "▶"
                } else if Some(i) == hw {
                    "◆"
                } else {
                    " "
                };
                use crate::integrate::Outcome;
                let stack = self.stack.get(&r.sha).map(|s| s.outcome);
                match stack {
                    Some(Outcome::Built) => tags.push_str(" stack ok"),
                    Some(Outcome::Breaks) => tags.push_str(" stack BREAKS"),
                    Some(Outcome::Conflict) => tags.push_str(" stack CONFLICT"),
                    _ => {}
                }
                // What a conflicting pick turned out to be (`verdict::examine`), from the stack
                // record when there is one, else from the sweep record.
                let exam = self
                    .stack
                    .get(&r.sha)
                    .and_then(|s| s.verdict.as_ref())
                    .or_else(|| r.record.as_ref().and_then(|rec| rec.verdict.as_ref()));
                if let Some(tag) = exam.and_then(verdict_tag) {
                    tags.push(' ');
                    tags.push_str(&tag);
                }
                if let Some((tag, _)) = self.stack.get(&r.sha).and_then(|s| s.applied.as_ref()) {
                    tags.push(' ');
                    tags.push_str(tag);
                }
                if self
                    .stack
                    .get(&r.sha)
                    .is_some_and(|s| s.remembered.is_some())
                {
                    tags.push_str(" known");
                }
                // A break or conflict in an integrate shows in the tree column (`tree_cell`).
                let mark = match self.marks.get(&r.sha) {
                    Some(Direction::Pick) => "+",
                    Some(Direction::Revert) => "-",
                    None => " ",
                };
                // One column for the mark: a pick, revert or report mark replaces the base or
                // high-water glyph (the row's underline still tells those rows apart). The column
                // after it stays blank, so a glyph a terminal draws two cells wide does not cover
                // the first character of the sha.
                let mark = if mark == " " { base_mark } else { mark };
                // The tree column says whether the change is in the tree, whatever the state: a
                // swept upstream commit the tree also carries is filled in like history.
                let text = format!(
                    "{mark} {} {}  {}  {:<8} {}{}",
                    self.tree_cell(r),
                    r.short(),
                    format_date(r.when),
                    status,
                    r.subject,
                    if tags.is_empty() {
                        String::new()
                    } else {
                        format!("  [{}]", tags.trim())
                    }
                );
                let style = self.row_style(i, r);
                match bar {
                    Some((done, total)) if Some(i) == selected => {
                        ListItem::new(bar_line(&text, width, done, total, style))
                    }
                    _ if Some(i) == selected => {
                        ListItem::new(Line::from(Span::styled(format!("{text:<width$}"), style)))
                    }
                    _ => ListItem::new(Line::from(Span::styled(text, style))),
                }
            })
            .collect();
        let focused = self.focus == Focus::List;
        let border = if focused {
            Style::new().fg(Color::Cyan)
        } else {
            Style::new().fg(Color::DarkGray)
        };
        // `+` only when unread history could still add rows to this filter.
        let more = if self.cat.history_can_match(&self.filter) {
            "+"
        } else {
            ""
        };
        let filt = self.filter_label();
        // Which side of the base the cursor is on: upstream above it (not in the tree unless a row
        // says otherwise), the tree's own history below it.
        let side = match selected.map(|i| i.cmp(&self.cat.base_index)) {
            Some(std::cmp::Ordering::Less) => "▲ above ",
            Some(std::cmp::Ordering::Equal) => "▶ at ",
            Some(std::cmp::Ordering::Greater) => "▼ below ",
            None => "",
        };
        let title = format!(
            " {}{}  {}/{}{more}  {side}base {}  upstream {}{} ",
            self.run_label,
            if filt.is_empty() {
                String::new()
            } else {
                format!(" [{filt}]")
            },
            if self.visible.is_empty() {
                0
            } else {
                self.cursor + 1
            },
            self.visible.len(),
            crate::git::short(&self.cat.base),
            self.cat.upstream_name,
            if self.marks.is_empty() {
                String::new()
            } else {
                format!("  marked {}", self.marks.len())
            },
        ) + &match &self.chain {
            Some((_, n)) if *n > 0 => format!("chain +{n} unmerged (M) "),
            _ => String::new(),
        };
        let cursor_style = if bar.is_some() {
            Style::new()
        } else if focused {
            Style::new().add_modifier(Modifier::REVERSED)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        };
        let mut state = ListState::default();
        if !self.visible.is_empty() {
            state.select(Some(self.cursor - self.offset));
        }
        let list = List::new(items)
            .block(Block::bordered().title(title).border_style(border))
            .highlight_style(cursor_style);
        frame.render_stateful_widget(list, area, &mut state);
    }
}

impl App {
    /// The tree column of row `r`: `▲` when an integrate found that the commit breaks the build or
    /// conflicts and that change is in play now (`break_in_play`), `△` when such a change is not
    /// in play, otherwise `tree_glyph`. Every place that draws the tree column takes it from here.
    pub(super) fn tree_cell(&self, r: &Row) -> &'static str {
        match self.break_in_play(r) {
            Some(true) => "▲",
            Some(false) => "△",
            None => tree_glyph(r.present()),
        }
    }

    /// For a commit whose newest integrate outcome is a break or a conflict: whether the change
    /// that failed is in play, that is, marked for the next integrate in the same direction, or
    /// (for a pick) already in the tree. `None` for any other commit. A record from before the
    /// direction was kept counts as a revert when the commit is in the tree, else as a pick.
    pub(super) fn break_in_play(&self, r: &Row) -> Option<bool> {
        use crate::integrate::Outcome;
        let rec = self.stack.get(&r.sha)?;
        if !matches!(rec.outcome, Outcome::Breaks | Outcome::Conflict) {
            return None;
        }
        let dir = rec.direction.unwrap_or(if r.present() {
            Direction::Revert
        } else {
            Direction::Pick
        });
        let marked = self.marks.get(&r.sha) == Some(&dir);
        Some(marked || (dir == Direction::Pick && r.present()))
    }
}

/// The list's tree column: `●` for a commit the tree carries, `○` for one it does not.
pub fn tree_glyph(present: bool) -> &'static str {
    if present {
        "●"
    } else {
        "○"
    }
}
