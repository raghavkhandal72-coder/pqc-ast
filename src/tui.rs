//! Codex-style 2-pane interactive TUI: `pqc-ast tui [PATH]`.
//!
//! Left pane: scrollable findings list + red/green diff (vulnerable line
//! vs. the `--suggest-fix` migration snippet). Right pane: severity
//! summary table, rule/language metadata, migration steps. The scan
//! itself is the ordinary [`crate::scanner::scan`] with
//! `suggest_fix: true` — no scanner logic is duplicated here.

use std::io::{self, IsTerminal, Stdout};
use std::path::Path;

use anyhow::{bail, Result};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Row, Table, Wrap};
use ratatui::{Frame, Terminal};

use crate::rules::{Classification, Severity};
use crate::scanner::{self, Finding, ScanOptions, ScanResult};

const BG: Color = Color::Rgb(13, 17, 23);
const PANEL: Color = Color::Rgb(22, 27, 34);
const FG: Color = Color::Rgb(230, 237, 243);
const MUTED: Color = Color::Rgb(139, 148, 158);
const ACCENT: Color = Color::Rgb(88, 166, 255);
const RED: Color = Color::Rgb(248, 81, 73);
const RED_BG: Color = Color::Rgb(60, 20, 20);
const GREEN: Color = Color::Rgb(63, 185, 80);
const GREEN_BG: Color = Color::Rgb(15, 45, 25);
const YELLOW: Color = Color::Rgb(210, 153, 34);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pane {
    Left,
    Right,
}

/// Pure TUI state — headless-testable without a terminal.
pub struct App {
    result: ScanResult,
    /// Indices into `result.findings` passing the current filter.
    visible: Vec<usize>,
    /// Index into `visible`.
    selected: usize,
    filter: String,
    filter_mode: bool,
    focus: Pane,
    right_scroll: u16,
    pub should_quit: bool,
}

impl App {
    pub fn new(result: ScanResult) -> Self {
        let visible = (0..result.findings.len()).collect();
        Self {
            result,
            visible,
            selected: 0,
            filter: String::new(),
            filter_mode: false,
            focus: Pane::Left,
            right_scroll: 0,
            should_quit: false,
        }
    }

    fn refilter(&mut self) {
        let needle = self.filter.to_lowercase();
        self.visible = self
            .result
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| needle.is_empty() || matches_filter(f, &needle))
            .map(|(i, _)| i)
            .collect();
        self.selected = self.selected.min(self.visible.len().saturating_sub(1));
        self.right_scroll = 0;
    }

    pub fn selected_finding(&self) -> Option<&Finding> {
        self.visible
            .get(self.selected)
            .map(|&i| &self.result.findings[i])
    }

    fn move_down(&mut self) {
        match self.focus {
            Pane::Left => {
                if self.selected + 1 < self.visible.len() {
                    self.selected += 1;
                    self.right_scroll = 0;
                }
            }
            Pane::Right => self.right_scroll = self.right_scroll.saturating_add(1),
        }
    }

    fn move_up(&mut self) {
        match self.focus {
            Pane::Left => {
                if self.selected > 0 {
                    self.selected -= 1;
                    self.right_scroll = 0;
                }
            }
            Pane::Right => self.right_scroll = self.right_scroll.saturating_sub(1),
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }
        if self.filter_mode {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => self.filter_mode = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                    self.refilter();
                }
                KeyCode::Down => self.move_down(),
                KeyCode::Up => self.move_up(),
                KeyCode::Char(c) => {
                    self.filter.push(c);
                    self.refilter();
                }
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Char('/') => self.filter_mode = true,
            KeyCode::Tab | KeyCode::BackTab => {
                self.focus = match self.focus {
                    Pane::Left => Pane::Right,
                    Pane::Right => Pane::Left,
                };
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_down(),
            KeyCode::Up | KeyCode::Char('k') => self.move_up(),
            KeyCode::Char('g') => {
                self.selected = 0;
                self.right_scroll = 0;
            }
            KeyCode::Char('G') => {
                self.selected = self.visible.len().saturating_sub(1);
                self.right_scroll = 0;
            }
            _ => {}
        }
    }
}

/// NO_COLOR (https://no-color.org): any value disables TUI colors.
fn no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some()
}
fn style_fg(c: Color) -> Style {
    if no_color() {
        Style::default()
    } else {
        Style::default().fg(c)
    }
}
fn style_bg(c: Color) -> Style {
    if no_color() {
        Style::default()
    } else {
        Style::default().bg(c)
    }
}
fn style_fg_bg(fg: Color, bg: Color) -> Style {
    if no_color() {
        Style::default()
    } else {
        Style::default().fg(fg).bg(bg)
    }
}

fn matches_filter(f: &Finding, needle_lower: &str) -> bool {
    [
        f.algorithm,
        f.rule_id,
        f.language,
        f.severity.as_str(),
        f.classification.as_str(),
        f.file.as_str(),
        f.matched_text.as_str(),
    ]
    .iter()
    .any(|s| s.to_lowercase().contains(needle_lower))
}

fn severity_color(sev: Severity) -> Color {
    match sev {
        Severity::Critical => RED,
        Severity::High => Color::Rgb(255, 140, 66),
        Severity::Medium => YELLOW,
        Severity::Low => ACCENT,
        Severity::Info => MUTED,
    }
}

fn pane_block(title: String, focused: bool) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(title)
        .border_style(style_fg(if focused { ACCENT } else { MUTED }))
        .style(style_fg_bg(FG, PANEL))
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    frame.render_widget(Block::default().style(style_bg(BG)), area);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(area);

    let s = &app.result.summary;
    let header = Line::from(vec![
        Span::styled(
            " pqc-ast tui ",
            Style::default()
                .fg(BG)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                " {} · {} findings ({} quantum-vulnerable, {} weak) · {} files · readiness {}%",
                app.result.root,
                s.total,
                s.quantum_vulnerable,
                s.weak,
                app.result.files_scanned,
                s.quantum_readiness_percent
            ),
            style_fg_bg(FG, BG),
        ),
    ]);
    frame.render_widget(Paragraph::new(header).style(style_bg(BG)), rows[0]);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows[1]);
    draw_left(frame, app, cols[0]);
    draw_right(frame, app, cols[1]);

    let bar = if app.filter_mode {
        Line::from(vec![
            Span::styled(" / ", style_fg(ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled(format!("{}▌", app.filter), style_fg(FG)),
            Span::styled(
                format!(
                    "  {} match(es) · Enter/Esc done · ↑/↓ navigate",
                    app.visible.len()
                ),
                style_fg(MUTED),
            ),
        ])
    } else {
        let filter_note = if app.filter.is_empty() {
            String::new()
        } else {
            format!(" · filter: {} ({} shown)", app.filter, app.visible.len())
        };
        Line::from(Span::styled(
            format!(" ↑/↓ navigate · / filter · Tab switch pane · q quit{filter_note}"),
            style_fg_bg(MUTED, BG),
        ))
    };
    frame.render_widget(Paragraph::new(bar).style(style_bg(BG)), rows[2]);
}

fn draw_left(frame: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let items: Vec<ListItem> = app
        .visible
        .iter()
        .map(|&i| {
            let f = &app.result.findings[i];
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<8}", f.severity.as_str().to_uppercase()),
                    Style::default()
                        .fg(severity_color(f.severity))
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{:<22}", f.algorithm), style_fg(FG)),
                Span::styled(format!("{}:{}", f.file, f.line), style_fg(MUTED)),
            ]))
        })
        .collect();
    let title = format!(
        " Findings ({}/{}) ",
        app.visible.len(),
        app.result.findings.len()
    );
    let list = List::new(items)
        .block(pane_block(title, app.focus == Pane::Left))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(31, 45, 70))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    let mut state = ListState::default();
    if !app.visible.is_empty() {
        state.select(Some(app.selected));
    }
    frame.render_stateful_widget(list, chunks[0], &mut state);

    // Red/green diff for the selected finding.
    let mut lines: Vec<Line> = Vec::new();
    match app.selected_finding() {
        Some(f) => {
            lines.push(Line::from(Span::styled(
                format!("- {}:{}  {}", f.file, f.line, f.snippet.trim()),
                style_fg_bg(RED, RED_BG),
            )));
            match &f.suggested_fix {
                Some(fix) => {
                    for fix_line in fix.lines() {
                        lines.push(Line::from(Span::styled(
                            format!("+ {fix_line}"),
                            style_fg_bg(GREEN, GREEN_BG),
                        )));
                    }
                }
                None => lines.push(Line::from(Span::styled(
                    "+ no migration needed (post-quantum / strong classical)",
                    style_fg_bg(GREEN, GREEN_BG),
                ))),
            }
        }
        None => lines.push(Line::from(Span::styled(
            "No findings match — clean scan or empty filter.",
            style_fg(MUTED),
        ))),
    }
    let diff = Paragraph::new(lines)
        .block(pane_block(
            " Diff — vulnerable vs migration ".to_string(),
            app.focus == Pane::Left,
        ))
        .wrap(Wrap { trim: false });
    frame.render_widget(diff, chunks[1]);
}

fn draw_right(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(9), Constraint::Min(0)])
        .split(area);
    let s = &app.result.summary;

    let sev_rows: Vec<Row> = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ]
    .iter()
    .map(|sev| {
        Row::new(vec![
            Span::styled(sev.as_str().to_uppercase(), style_fg(severity_color(*sev))),
            Span::raw(
                s.by_severity
                    .get(sev.as_str())
                    .copied()
                    .unwrap_or(0)
                    .to_string(),
            ),
        ])
    })
    .collect();
    let class_line = format!(
        "quantum-vulnerable {} · weak {} · post-quantum {} · strong {}",
        s.quantum_vulnerable, s.weak, s.post_quantum, s.strong
    );
    let table = Table::new(
        sev_rows,
        [Constraint::Percentage(70), Constraint::Percentage(30)],
    )
    .header(Row::new(vec!["Severity", "Count"]).style(style_fg(MUTED)))
    .block(pane_block(
        format!(" Severity summary — {class_line} "),
        app.focus == Pane::Right,
    ));
    frame.render_widget(table, chunks[0]);

    let mut lines: Vec<Line> = Vec::new();
    match app.selected_finding() {
        Some(f) => {
            let meta = [
                ("Rule", format!("{} ({})", f.rule_id, f.rule.primitive)),
                ("Algorithm", f.algorithm.to_string()),
                (
                    "Parameter",
                    f.parameter.clone().unwrap_or_else(|| "—".to_string()),
                ),
                ("Classification", f.classification.as_str().to_string()),
                ("Severity", f.severity.as_str().to_string()),
                ("Language", f.language.to_string()),
                ("Location", format!("{}:{}:{}", f.file, f.line, f.column)),
                ("Matched", f.matched_text.clone()),
                ("OID", f.rule.oid.unwrap_or("—").to_string()),
            ];
            for (k, v) in meta {
                lines.push(Line::from(vec![
                    Span::styled(format!("{k:<15}"), style_fg(MUTED)),
                    Span::styled(v, style_fg(FG)),
                ]));
            }
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                "Migration steps",
                style_fg(ACCENT).add_modifier(Modifier::BOLD),
            )));
            let steps: Vec<String> = match f.classification {
                Classification::QuantumVulnerable | Classification::Weak => vec![
                    format!("1. Inventory every {} use (this finding: {}:{}).", f.algorithm, f.file, f.line),
                    format!("2. {}", f.guidance),
                    "3. Apply the green snippet on the left (guidance pseudocode — adapt to your library's API).".to_string(),
                    "4. Negotiate hybrid during transition; re-scan and baseline the rest.".to_string(),
                ],
                _ => vec![
                    format!("1. {} needs no migration.", f.algorithm),
                    format!("2. {}", f.guidance),
                ],
            };
            for step in steps {
                lines.push(Line::from(Span::styled(step, style_fg(FG))));
            }
            if !s.migration_priority.is_empty() {
                lines.push(Line::raw(""));
                lines.push(Line::from(Span::styled(
                    "Migration priority (severity-weighted)",
                    style_fg(ACCENT).add_modifier(Modifier::BOLD),
                )));
                for p in s.migration_priority.iter().take(5) {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "  {:<22} {} finding(s), score {}",
                            p.algorithm, p.findings, p.score
                        ),
                        style_fg(MUTED),
                    )));
                }
            }
        }
        None => lines.push(Line::from(Span::styled(
            "Nothing selected.",
            style_fg(MUTED),
        ))),
    }
    let report = Paragraph::new(lines)
        .block(pane_block(
            " Report — metadata & migration guide ".to_string(),
            app.focus == Pane::Right,
        ))
        .wrap(Wrap { trim: false })
        .scroll((app.right_scroll, 0));
    frame.render_widget(report, chunks[1]);
}

fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<Stdout>>) {
    let _ = disable_raw_mode();
    let _ = terminal.backend_mut().execute(LeaveAlternateScreen);
    let _ = terminal.show_cursor();
}

/// Entry point for `pqc-ast tui [PATH]`.
pub fn run(path: &Path, include_tests: bool) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "pqc-ast tui needs an interactive terminal (stdin/stdout is not a TTY); \
             use `pqc-ast scan {}` for piped/CI output",
            path.display()
        );
    }
    let result = scanner::scan(
        path,
        ScanOptions {
            include_tests,
            excludes: Vec::new(),
            suggest_fix: true,
        },
    )?;
    let mut app = App::new(result);

    // Restore the terminal even if rendering panics.
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = io::stdout().execute(LeaveAlternateScreen);
        original_hook(info);
    }));

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    stdout.execute(EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;

    let outcome = (|| -> Result<()> {
        loop {
            terminal.draw(|frame| draw(frame, &mut app))?;
            if let Event::Key(key) = event::read()? {
                app.on_key(key);
            }
            if app.should_quit {
                break;
            }
        }
        Ok(())
    })();

    restore_terminal(&mut terminal);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::rule_by_id;
    use ratatui::backend::TestBackend;

    fn fixture_app() -> App {
        let mut rsa = scanner::make_finding(
            rule_by_id("PQC001"),
            "src/crypto.rs",
            12,
            5,
            "rust",
            "RsaPrivateKey",
            "let key = RsaPrivateKey::new(&mut rng, 2048)?;".to_string(),
            Some("RSA-2048".to_string()),
        );
        rsa.suggested_fix = crate::fix::suggested_fix(rsa.algorithm, rsa.language);
        let md5 = scanner::make_finding(
            rule_by_id("PQC102"),
            "src/hash.py",
            3,
            1,
            "python",
            "md5",
            "hashlib.md5(data)".to_string(),
            None,
        );
        let findings = vec![rsa, md5];
        let summary = scanner::summarize(&findings);
        App::new(ScanResult {
            root: "fixture".to_string(),
            files_scanned: 2,
            files_skipped: 0,
            findings,
            summary,
            suppressed_by_baseline: 0,
            diff_ref: None,
            filtered_by_diff: 0,
            binary_path: None,
            binary_only_algorithms: Vec::new(),
            scanned_files: Vec::new(),
        })
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn navigation_and_quit() {
        let mut app = fixture_app();
        assert_eq!(app.selected_finding().unwrap().algorithm, "RSA");
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.selected, 1);
        app.on_key(key(KeyCode::Down)); // clamps at the end
        assert_eq!(app.selected, 1);
        app.on_key(key(KeyCode::Char('k')));
        assert_eq!(app.selected, 0);
        app.on_key(key(KeyCode::Char('G')));
        assert_eq!(app.selected, 1);
        app.on_key(key(KeyCode::Char('g')));
        assert_eq!(app.selected, 0);
        app.on_key(key(KeyCode::Char('q')));
        assert!(app.should_quit);
    }

    #[test]
    fn filter_mode_narrows_and_restores() {
        let mut app = fixture_app();
        app.on_key(key(KeyCode::Char('/')));
        assert!(app.filter_mode);
        for c in "md5".chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
        assert_eq!(app.visible.len(), 1);
        assert_eq!(app.selected_finding().unwrap().algorithm, "MD5");
        // 'q' inside filter mode types, it does not quit.
        app.on_key(key(KeyCode::Char('q')));
        assert!(!app.should_quit);
        assert_eq!(app.visible.len(), 0);
        app.on_key(key(KeyCode::Backspace));
        assert_eq!(app.visible.len(), 1);
        app.on_key(key(KeyCode::Enter));
        assert!(!app.filter_mode);
        // Ctrl+C quits from anywhere.
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit);
    }

    #[test]
    fn tab_switches_pane_and_right_scrolls() {
        let mut app = fixture_app();
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.focus, Pane::Right);
        app.on_key(key(KeyCode::Char('j')));
        assert_eq!(app.right_scroll, 1);
        assert_eq!(app.selected, 0, "right-pane j must not move selection");
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.focus, Pane::Left);
    }

    fn render_text(app: &mut App) -> (String, Vec<Color>) {
        let backend = TestBackend::new(140, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let mut text = String::new();
        let mut fgs = Vec::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                let cell = &buffer[(x, y)];
                text.push_str(cell.symbol());
                fgs.push(cell.fg);
            }
            text.push('\n');
        }
        (text, fgs)
    }

    #[test]
    fn render_shows_panes_diff_and_shortcut_bar() {
        let mut app = fixture_app();
        let (text, fgs) = render_text(&mut app);
        for needle in [
            "pqc-ast tui",
            "Findings (2/2)",
            "Diff — vulnerable vs migration",
            "Severity summary",
            "Report — metadata & migration guide",
            "Migration steps",
            "↑/↓ navigate · / filter · Tab switch pane · q quit",
            "RsaPrivateKey",
            "RSA-2048",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
        }
        // Red/green diff colours are actually present in the buffer.
        assert!(fgs.contains(&RED), "no red diff cells");
        assert!(fgs.contains(&GREEN), "no green diff cells");
    }

    #[test]
    fn render_filter_mode_shows_prompt() {
        let mut app = fixture_app();
        app.on_key(key(KeyCode::Char('/')));
        app.on_key(key(KeyCode::Char('r')));
        app.on_key(key(KeyCode::Char('s')));
        let (text, _) = render_text(&mut app);
        assert!(text.contains("/ rs"), "filter prompt missing:\n{text}");
        assert!(text.contains("1 match(es)"));
    }
}
