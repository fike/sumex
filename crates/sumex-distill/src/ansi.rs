// SPDX-License-Identifier: Apache-2.0

pub fn strip_ansi(input: &str) -> String {
    const MAX_CSI_SEQ_LEN: usize = 128;
    const MAX_OSC_SEQ_LEN: usize = 512;

    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{009B}' {
            let mut lookahead = chars.clone();
            let mut terminated = false;
            for _ in 0..MAX_CSI_SEQ_LEN {
                match lookahead.next() {
                    Some('@'..='~') => {
                        terminated = true;
                        break;
                    }
                    Some(' '..='?') => {}
                    _ => break,
                }
            }
            if terminated {
                chars = lookahead;
            }
            continue;
        }
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('[') => {
                chars.next();
                let mut lookahead = chars.clone();
                let mut terminated = false;
                for _ in 0..MAX_CSI_SEQ_LEN {
                    match lookahead.next() {
                        Some('@'..='~') => {
                            terminated = true;
                            break;
                        }
                        Some(' '..='?') => {}
                        _ => break,
                    }
                }
                if terminated {
                    chars = lookahead;
                }
            }
            Some(']' | 'P' | '_' | '^' | 'X') => {
                chars.next();
                let mut lookahead = chars.clone();
                let mut terminated = false;
                for _ in 0..MAX_OSC_SEQ_LEN {
                    match lookahead.next() {
                        Some('\x07') => {
                            terminated = true;
                            break;
                        }
                        Some('\x1b') => {
                            if lookahead.next() == Some('\\') {
                                terminated = true;
                            }
                            break;
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
                if terminated {
                    chars = lookahead;
                }
            }
            Some('(' | ')' | '*' | '+' | '#' | '%') => {
                chars.next();
                if matches!(chars.peek(), Some(' '..='~')) {
                    chars.next();
                }
            }
            Some('0'..='~') => {
                chars.next();
            }
            _ => {}
        }
    }
    out
}
