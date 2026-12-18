/// Lexical gate only. A DOS-looking path does not prove a local fixed volume.
pub(super) fn split(path: &str) -> Option<(&str, &str)> {
    let b = path.as_bytes();
    if b.len() < 4 || path.len() > 960 || path.encode_utf16().count() > 240
        || !b[0].is_ascii_alphabetic() || b[1..3] != *b":\\"
        || !path[3..].split('\\').all(plain_component)
    { return None; }
    let at = path.rfind('\\')?;
    Some((&path[..if at == 2 { 3 } else { at }], &path[at + 1..]))
}

fn plain_component(part: &str) -> bool {
    if part.is_empty() || part.ends_with(['.', ' ']) || part.chars().any(|ch| {
        ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '|' | '?' | '*' |
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) { return false; }
    let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "NUL" | "AUX" | "PRN" | "CLOCK$" | "CONIN$" | "CONOUT$") {
        return false;
    }
    let number = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"));
    !matches!(number, Some("0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_user_choice_and_plain_dos_paths() {
        assert_eq!(split(r"d:\report.txt"), Some(("d:\\", "report.txt")));
        assert_eq!(split(r"C:\Yrl lab\Отчёт 日本語.txt"), Some((r"C:\Yrl lab", "Отчёт 日本語.txt")));
        assert!(split(&format!(r"C:\{}", "Ж".repeat(237))).is_some());
        assert!(split(&format!(r"C:\{}", "Ж".repeat(238))).is_none());
    }
    #[test]
    fn rejects_special_shapes_and_components() {
        for p in [r"C:file", r"\file", r"\\server\share\file", r"\\?\C:\file", r"\\.\C:\file",
            r"C:/file", r"C:\", r"C:\a\..\file", r"C:\\file", r"C:\a.\file",
            r"C:\folder\file ", r"C:\file:stream", r"C:\a:b\file", r"C:\cOn.txt",
            r"C:\NUL .txt", r"C:\Com³.TXT", r"C:\lPT9", r"C:\prn\file",
            "C:\\a\\line\nfile", "C:\\a\\invisible\u{202e}file", "C:\\file\0"] {
            assert!(split(p).is_none());
        }
    }
}
