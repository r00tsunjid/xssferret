//! Professional colorful CLI theme: truecolor per-character gradient
//! banner, boxed info panel, themed tags/tables/progress, zero extra
//! dependencies.
//!
//! Themes (`--theme`): `neon` (default, cyan->violet->magenta),
//! `ocean` (teal->blue->indigo), `sunset` (amber->orange->pink),
//! `mono` (grayscale, no hue).
//!
//! Color rules (https://no-color.org):
//! - `NO_COLOR` set (any value, incl. empty)  -> never colorize
//! - `TERM=dumb`                              -> never colorize
//! - stream is not a TTY (pipe/file/redirect) -> no color on that stream
//! - `--color always|never` (or `FORCE_COLOR`) overrides the TTY check,
//!   but never overrides `NO_COLOR` / `--color never`.
//!
//! The startup banner goes to **stderr** so stdout stays clean for
//! JSON reports and payload piping. It is only shown when stderr is a
//! TTY (or color is forced); `--no-banner` disables it everywhere.
//! `--help` / `--version` always show the banner (plain when not a TTY).

use std::io::IsTerminal;
use std::sync::OnceLock;

pub const AUTHOR: &str = "Sunjid Ahmed";
pub const GITHUB: &str = "https://github.com/r00tsunjid";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const LOGO: &[&str] = &[
    r" __  __ ____ ____  _____ ____  ____  ____  _____ _____",
    r" \ \/ // ___/ ___||  ___| ____|  _ \|  _ \| ____|_   _|",
    r"  \  / \___ \___ \| |_  |  _| | |_) | |_) |  _|   | |",
    r"  /  \  ___) |__) |  _| | |___|  _ <|  _ <| |___  | |",
    r" /_/\_\|____/____/|_|   |_____|_| \_\_| \_\_____| |_|",
];

/// User's `--color` choice, set once from main() after CLI parsing.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

/// Selectable color theme (`--theme`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Theme {
    #[default]
    Neon,
    Ocean,
    Sunset,
    Mono,
}

impl Theme {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "neon" => Some(Self::Neon),
            "ocean" => Some(Self::Ocean),
            "sunset" => Some(Self::Sunset),
            "mono" => Some(Self::Mono),
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Self::Neon => "neon",
            Self::Ocean => "ocean",
            Self::Sunset => "sunset",
            Self::Mono => "mono",
        }
    }
    /// Gradient stops (RGB) interpolated per character across the logo.
    fn stops(&self) -> &'static [(u8, u8, u8)] {
        match self {
            Self::Neon => &[(0, 255, 213), (0, 191, 255), (124, 58, 237), (255, 0, 170)],
            Self::Ocean => &[(45, 212, 191), (34, 211, 238), (59, 130, 246), (99, 102, 241)],
            Self::Sunset => &[(251, 191, 36), (249, 115, 22), (239, 68, 68), (236, 72, 153)],
            Self::Mono => &[(245, 245, 245), (190, 190, 190), (140, 140, 140), (220, 220, 220)],
        }
    }
    /// Semantic accent colors: (primary, secondary, success, warning, danger)
    fn accents(&self) -> [(u8, u8, u8); 5] {
        match self {
            Self::Neon => [(0, 229, 255), (192, 132, 252), (74, 222, 128), (250, 204, 21), (248, 113, 113)],
            Self::Ocean => [(34, 211, 238), (96, 165, 250), (52, 211, 153), (251, 191, 36), (251, 113, 133)],
            Self::Sunset => [(251, 146, 60), (244, 114, 182), (163, 230, 53), (253, 224, 71), (239, 68, 68)],
            Self::Mono => [(240, 240, 240), (180, 180, 180), (220, 220, 220), (200, 200, 200), (255, 255, 255)],
        }
    }
}

static CHOICE: OnceLock<ColorChoice> = OnceLock::new();
static THEME: OnceLock<Theme> = OnceLock::new();

pub fn init(choice: ColorChoice) {
    let _ = CHOICE.set(choice);
}

pub fn init_theme(theme: Theme) {
    let _ = THEME.set(theme);
}

pub fn theme() -> Theme {
    THEME.get().copied().unwrap_or_default()
}

fn choice() -> ColorChoice {
    CHOICE.get().copied().unwrap_or_default()
}

fn env_forces_color() -> bool {
    match std::env::var("FORCE_COLOR") {
        Ok(v) => v != "0",
        Err(_) => std::env::var_os("CLICOLOR_FORCE")
            .map(|v| v != "0")
            .unwrap_or(false),
    }
}

fn env_blocks_color() -> bool {
    std::env::var_os("NO_COLOR").is_some()
        || std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false)
}

fn enabled(is_tty: bool) -> bool {
    if env_blocks_color() || choice() == ColorChoice::Never {
        return false;
    }
    if choice() == ColorChoice::Always || env_forces_color() {
        return true;
    }
    is_tty
}

pub fn stdout_color() -> bool {
    enabled(std::io::stdout().is_terminal())
}

pub fn stderr_color() -> bool {
    enabled(std::io::stderr().is_terminal())
}

// ---- Truecolor painting --------------------------------------------------

const RESET: &str = "\x1b[0m";

fn fg(rgb: (u8, u8, u8)) -> String {
    format!("38;2;{};{};{}", rgb.0, rgb.1, rgb.2)
}

fn lerp(a: (u8, u8, u8), b: (u8, u8, u8), t: f64) -> (u8, u8, u8) {
    let m = |x: u8, y: u8| (x as f64 + (y as f64 - x as f64) * t).round() as u8;
    (m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

/// Color at position `t` (0.0..=1.0) along the theme gradient.
fn gradient_at(theme: Theme, t: f64) -> (u8, u8, u8) {
    let stops = theme.stops();
    let t = t.clamp(0.0, 1.0) * (stops.len() - 1) as f64;
    let i = (t.floor() as usize).min(stops.len() - 2);
    lerp(stops[i], stops[i + 1], t - i as f64)
}

/// Paint `text` with a per-character truecolor gradient (diagonal:
/// horizontal position + slight vertical shift per line).
fn gradient_text(theme: Theme, text: &str, line_idx: usize, total_lines: usize) -> String {
    let width = text.chars().count().max(1) as f64;
    let mut s = String::new();
    for (i, ch) in text.chars().enumerate() {
        if ch == ' ' {
            s.push(' ');
            continue;
        }
        let t = (i as f64 / width) * 0.85
            + (line_idx as f64 / total_lines.max(1) as f64) * 0.15;
        s.push_str(&format!("\x1b[1;{}m{ch}", fg(gradient_at(theme, t))));
    }
    s.push_str(RESET);
    s
}

/// Map a legacy ANSI code string ("1;36", "31", "2", ...) onto the
/// current theme's truecolor palette, keeping bold/dim/underline.
fn themed_code(code: &str) -> String {
    let [primary, secondary, success, warning, danger] = theme().accents();
    let mut parts: Vec<String> = Vec::new();
    for part in code.split(';') {
        match part {
            "0" => parts.push("0".into()),
            "1" => parts.push("1".into()),
            "2" => parts.push("2".into()),
            "3" => parts.push("3".into()),
            "4" => parts.push("4".into()),
            // reds -> danger, greens -> success, yellows -> warning,
            // blues -> secondary, magentas -> secondary, cyans -> primary
            "31" | "91" => parts.push(fg(danger)),
            "32" | "92" => parts.push(fg(success)),
            "33" | "93" => parts.push(fg(warning)),
            "34" | "94" | "35" | "95" => parts.push(fg(secondary)),
            "36" | "96" => parts.push(fg(primary)),
            "37" | "97" => parts.push(fg((235, 240, 245))),
            "90" => parts.push(fg((140, 150, 165))),
            other => parts.push(other.to_string()),
        }
    }
    parts.join(";")
}

fn paint(on: bool, code: &str, text: &str) -> String {
    if on {
        format!("\x1b[{}m{text}{RESET}", themed_code(code))
    } else {
        text.to_string()
    }
}

// stdout-flavoured helpers (reports, crawl/blind listings)
pub fn cyan(t: &str) -> String { paint(stdout_color(), "1;36", t) }
pub fn bold(t: &str) -> String { paint(stdout_color(), "1", t) }
pub fn dim(t: &str) -> String { paint(stdout_color(), "2", t) }

/// Paint with an explicit on/off decision (text report built as a String:
/// colored only when it will land on a TTY stdout, never in a file).
pub fn paint_if(on: bool, code: &str, text: &str) -> String {
    paint(on, code, text)
}

// stderr-flavoured helpers (progress, warnings, notes)
pub fn e_cyan(t: &str) -> String { paint(stderr_color(), "1;36", t) }
pub fn e_bold(t: &str) -> String { paint(stderr_color(), "1", t) }
pub fn e_dim(t: &str) -> String { paint(stderr_color(), "2", t) }

fn tag_code(label: &str) -> &'static str {
    match label {
        "VULN" | "DOM-HIGH" | "DOM-CONFIRMED" | "HIT" | "!" => "1;31",
        "OK" | "+" => "1;32",
        "warn" => "1;33",
        "stored" | "crawl" => "1;35",
        _ => "1;36",
    }
}

fn tag_icon(label: &str) -> &'static str {
    match label {
        "VULN" | "DOM-HIGH" | "DOM-CONFIRMED" | "HIT" | "!" => "✖",
        "OK" | "+" => "✔",
        "warn" => "⚠",
        "stored" => "◈",
        "crawl" => "◎",
        "info" => "ℹ",
        _ => "◆",
    }
}

/// `[VULN]` red / `[OK]` green / `[info]` cyan style status tag (stdout),
/// with a unicode icon when colored (plain text stays grep-friendly).
pub fn tag(label: &str) -> String {
    let on = stdout_color();
    let text = if on {
        format!("[{} {label}]", tag_icon(label))
    } else {
        format!("[{label}]")
    };
    paint(on, tag_code(label), &text)
}

/// Same, for stderr progress lines.
pub fn e_tag(label: &str) -> String {
    let on = stderr_color();
    let text = if on {
        format!("[{} {label}]", tag_icon(label))
    } else {
        format!("[{label}]")
    };
    paint(on, tag_code(label), &text)
}

/// Progress step tag like `[1/5]` / `[scan 3/20]` (stderr, themed).
pub fn e_step(label: &str) -> String {
    paint(stderr_color(), "1;36", &format!("[{label}]"))
}

/// Gradient unicode progress bar, e.g. `██████░░░░ 60%`.
pub fn progress_bar(done: usize, total: usize, width: usize) -> String {
    if total == 0 {
        return String::new();
    }
    let done = done.min(total);
    let filled = (done * width) / total;
    let pct = (done * 100) / total;
    let on = stderr_color();
    let mut bar = String::new();
    for i in 0..width {
        if i < filled {
            if on {
                let t = if width > 1 { i as f64 / (width - 1) as f64 } else { 0.0 };
                bar.push_str(&format!("\x1b[{}m█", fg(gradient_at(theme(), t))));
            } else {
                bar.push('█');
            }
        } else if on {
            bar.push_str("\x1b[38;2;70;80;95m░");
        } else {
            bar.push('░');
        }
    }
    if on {
        bar.push_str(RESET);
    }
    format!("{bar} {pct}%")
}

/// Boxed two-column summary table (themed border when `color`).
/// Rows: (label, value, ansi-code-for-value).
pub fn summary_table(rows: &[(String, String, &str)], color: bool) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let lw = rows.iter().map(|(l, _, _)| l.chars().count()).max().unwrap_or(0);
    let vw = rows.iter().map(|(_, v, _)| v.chars().count()).max().unwrap_or(0);
    let inner = lw + vw + 5; // "│ label │ value │" padding
    let border = |s: &str| paint(color, "36", s);
    let mut out = String::new();
    out.push_str(&border(&format!("╭{}╮", "─".repeat(inner))));
    out.push('\n');
    for (label, value, code) in rows {
        out.push_str(&format!(
            "{} {:<lw$} {} {:<vw$} {}\n",
            border("│"),
            paint(color, "1;36", label),
            border("│"),
            paint(color, code, value),
            border("│"),
            lw = lw,
            vw = vw,
        ));
    }
    out.push_str(&border(&format!("╰{}╯", "─".repeat(inner))));
    out.push('\n');
    out
}

// ---- Banner --------------------------------------------------------------

const PANEL_WIDTH: usize = 60;

fn visible_width(s: &str) -> usize {
    // emoji / wide glyphs count double in terminals
    s.chars().map(|c| if (c as u32) >= 0x1F300 { 2 } else { 1 }).sum()
}

fn panel_line(color: bool, content: &str, content_visible_len: usize) -> String {
    let pad = PANEL_WIDTH.saturating_sub(content_visible_len + 2);
    format!(
        "{} {content}{}{}\n",
        paint(color, "36", "│"),
        " ".repeat(pad),
        paint(color, "36", "│"),
    )
}

/// The banner: per-character truecolor gradient logo + boxed info
/// panel. `color` decides ANSI; plain otherwise (help piped to a
/// file, NO_COLOR, dumb terminal, ...). Plain form keeps the exact
/// `Author  : Sunjid Ahmed` style lines for grep-ability.
pub fn banner(color: bool) -> String {
    banner_theme(color, theme())
}

pub fn banner_theme(color: bool, th: Theme) -> String {
    let mut s = String::new();
    for (i, line) in LOGO.iter().enumerate() {
        if color {
            s.push_str(&gradient_text(th, line, i, LOGO.len()));
        } else {
            s.push_str(line);
        }
        s.push('\n');
    }
    let top = format!("╭{}╮", "─".repeat(PANEL_WIDTH));
    let bottom = format!("╰{}╯", "─".repeat(PANEL_WIDTH));
    // top border gets the gradient too when colored
    if color {
        s.push_str(&gradient_text(th, &top, 0, 1));
    } else {
        s.push_str(&top);
    }
    s.push('\n');
    let title_plain = "🦀 xssferret — Rust XSS scanner";
    let title = format!(
        "{} {}",
        paint(color, "1;36", "🦀 xssferret"),
        paint(color, "2", "— Rust XSS scanner"),
    );
    s.push_str(&panel_line(color, &title, visible_width(title_plain)));
    let sub_plain = "authorized testing only · reflected/DOM/stored/blind";
    s.push_str(&panel_line(
        color,
        &paint(color, "2;35", sub_plain),
        visible_width(sub_plain),
    ));
    let row = |label: &str, value: &str, code: &str| {
        let plain = format!("{label:<8}: {value}");
        let content = format!(
            "{}: {}",
            paint(color, "36", &format!("{label:<8}")),
            paint(color, code, value),
        );
        panel_line(color, &content, plain.chars().count())
    };
    s.push_str(&row("Author", AUTHOR, "1"));
    s.push_str(&row("GitHub", GITHUB, "4;36"));
    s.push_str(&row("Version", VERSION, "1;32"));
    s.push_str(&row("Theme", th.name(), "1;35"));
    if color {
        s.push_str(&gradient_text(th, &bottom, 0, 1));
    } else {
        s.push_str(&bottom);
    }
    s.push('\n');
    s
}

/// Startup banner on stderr. Shown only for interactive terminals
/// (or forced color) so piped/redirected runs stay clean.
pub fn print_startup_banner(no_banner: bool) {
    if no_banner {
        return;
    }
    let tty = std::io::stderr().is_terminal();
    if tty || choice() == ColorChoice::Always || env_forces_color() {
        eprint!("{}", banner(stderr_color()));
    }
}

/// Banner for `--help` / `--version`: always shown, plain if not a TTY.
pub fn print_help_banner(no_banner: bool) {
    if no_banner {
        return;
    }
    print!("{}", banner(stdout_color()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_has_author_github_version_plain() {
        let b = banner(false);
        assert!(b.contains("Author  : Sunjid Ahmed"), "{b}");
        assert!(b.contains("GitHub  : https://github.com/r00tsunjid"), "{b}");
        assert!(b.contains(&format!("Version : {VERSION}")), "{b}");
        assert!(b.contains('╭') && b.contains('╰'), "boxed panel: {b}");
        assert!(!b.contains('\x1b'), "plain banner must have no ANSI: {b:?}");
    }

    #[test]
    fn banner_colored_truecolor_gradient() {
        for th in [Theme::Neon, Theme::Ocean, Theme::Sunset, Theme::Mono] {
            let b = banner_theme(true, th);
            assert!(b.contains("\x1b[1;38;2;"), "{th:?} truecolor: {b:?}");
            assert!(b.contains("Sunjid Ahmed"));
            assert!(b.contains("https://github.com/r00tsunjid"));
            assert!(b.contains(th.name()), "{b}");
            // per-char gradient: many distinct colors in the logo
            let colors: std::collections::BTreeSet<&str> =
                b.split("\x1b[").filter(|p| p.contains("38;2;")).collect();
            assert!(colors.len() > 20, "{th:?} gradient variety: {}", colors.len());
        }
        assert_eq!(Theme::parse("NEON"), Some(Theme::Neon));
        assert_eq!(Theme::parse("bogus"), None);
    }

    #[test]
    fn paint_if_off_is_identity_on_is_themed() {
        assert_eq!(paint_if(false, "1;31", "[VULN]"), "[VULN]");
        let on = paint_if(true, "1;31", "[VULN]");
        assert!(on.starts_with("\x1b[1;38;2;") && on.ends_with("[VULN]\x1b[0m"), "{on:?}");
    }

    #[test]
    fn progress_bar_bounds() {
        assert_eq!(progress_bar(0, 0, 10), "");
        assert!(progress_bar(5, 5, 10).contains("100%"));
        assert!(progress_bar(1, 2, 10).contains("50%"));
    }

    #[test]
    fn summary_table_boxed_plain_and_colored() {
        let rows = vec![
            ("targets".to_string(), "3".to_string(), "1"),
            ("reflected_unencoded".to_string(), "1".to_string(), "1;31"),
        ];
        let plain = summary_table(&rows, false);
        assert!(plain.contains('╭') && plain.contains("targets") && !plain.contains('\x1b'), "{plain}");
        let colored = summary_table(&rows, true);
        assert!(colored.contains("\x1b[") && colored.contains("reflected_unencoded"));
        assert_eq!(summary_table(&[], true), "");
    }
}
