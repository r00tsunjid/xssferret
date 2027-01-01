//! Professional CLI theme: banner + ANSI colors, zero extra dependencies.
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

const LOGO: &str = r" __  __ ____ ____  _____ ____  ____  ____  _____ _____
 \ \/ // ___/ ___||  ___| ____|  _ \|  _ \| ____|_   _|
  \  / \___ \___ \| |_  |  _| | |_) | |_) |  _|   | |
  /  \  ___) |__) |  _| | |___|  _ <|  _ <| |___  | |
 /_/\_\|____/____/|_|   |_____|_| \_\_| \_\_____| |_|";

/// User's `--color` choice, set once from main() after CLI parsing.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

static CHOICE: OnceLock<ColorChoice> = OnceLock::new();

pub fn init(choice: ColorChoice) {
    let _ = CHOICE.set(choice);
}

fn choice() -> ColorChoice {
    CHOICE.get().copied().unwrap_or_default()
}

fn env_forces_color() -> bool {
    // FORCE_COLOR=0 means "don't force" per the FORCE_COLOR convention.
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

/// Should ANSI colors be emitted on this stream right now?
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

// ---- ANSI painting -------------------------------------------------------

const RESET: &str = "\x1b[0m";

fn paint(on: bool, code: &str, text: &str) -> String {
    if on {
        format!("\x1b[{code}m{text}{RESET}")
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

/// `[VULN]` red / `[OK]` green / `[info]` cyan style status tag (stdout).
pub fn tag(label: &str) -> String {
    let code = match label {
        "VULN" | "DOM-HIGH" | "DOM-CONFIRMED" | "HIT" => "1;31",
        "OK" | "+" => "1;32",
        "warn" | "!" => "1;33",
        _ => "1;36",
    };
    paint(stdout_color(), code, &format!("[{label}]"))
}

/// Same, for stderr progress lines.
pub fn e_tag(label: &str) -> String {
    let code = match label {
        "VULN" | "HIT" => "1;31",
        "OK" | "+" => "1;32",
        "warn" | "!" => "1;33",
        _ => "1;36",
    };
    paint(stderr_color(), code, &format!("[{label}]"))
}

/// Progress step tag like `[1/5]` / `[scan 3/20]` (stderr, bold cyan).
pub fn e_step(label: &str) -> String {
    paint(stderr_color(), "1;36", &format!("[{label}]"))
}

/// Simple unicode progress bar, e.g. `██████░░░░ 60%`.
pub fn progress_bar(done: usize, total: usize, width: usize) -> String {
    if total == 0 {
        return String::new();
    }
    let filled = (done.min(total) * width) / total;
    let pct = (done.min(total) * 100) / total;
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(width - filled));
    format!("{} {pct}%", paint(stderr_color(), "36", &bar))
}

// ---- Banner --------------------------------------------------------------

/// The banner text. `color` decides ANSI; plain otherwise (help piped
/// to a file, NO_COLOR, dumb terminal, ...).
pub fn banner(color: bool) -> String {
    // Cyan -> blue -> magenta gradient down the logo when colored.
    let gradient = ["1;96", "1;36", "1;34", "1;35", "1;95"];
    let mut s = String::new();
    for (i, line) in LOGO.lines().enumerate() {
        s.push_str(&paint(color, gradient[i.min(gradient.len() - 1)], line));
        s.push('\n');
    }
    let rule = "─".repeat(56);
    s.push_str(&paint(color, "2;36", &rule));
    s.push('\n');
    s.push_str(&format!(
        "  {} {}\n",
        paint(color, "1;36", "xssferret"),
        paint(color, "2", "— Rust XSS scanner · authorized testing only"),
    ));
    let label = |l: &str| paint(color, "36", &format!("{l:<8}"));
    s.push_str(&format!("  {}: {}\n", label("Author"), paint(color, "1", AUTHOR)));
    s.push_str(&format!(
        "  {}: {}\n",
        label("GitHub"),
        paint(color, "4;36", GITHUB)
    ));
    s.push_str(&format!("  {}: {}\n", label("Version"), paint(color, "1;32", VERSION)));
    s.push_str(&paint(color, "2;36", &rule));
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
        assert!(!b.contains('\x1b'), "plain banner must have no ANSI: {b:?}");
    }

    #[test]
    fn banner_colored_has_ansi_and_same_text() {
        let b = banner(true);
        assert!(b.contains("\x1b["));
        assert!(b.contains("Sunjid Ahmed"));
        assert!(b.contains("https://github.com/r00tsunjid"));
    }

    #[test]
    fn paint_if_off_is_identity() {
        assert_eq!(paint_if(false, "1;31", "[VULN]"), "[VULN]");
        assert_eq!(paint_if(true, "1;31", "[VULN]"), "\x1b[1;31m[VULN]\x1b[0m");
    }

    #[test]
    fn progress_bar_bounds() {
        assert_eq!(progress_bar(0, 0, 10), "");
        let full = progress_bar(5, 5, 10);
        assert!(full.contains("100%"), "{full}");
        let half = progress_bar(1, 2, 10);
        assert!(half.contains("50%"), "{half}");
    }
}
