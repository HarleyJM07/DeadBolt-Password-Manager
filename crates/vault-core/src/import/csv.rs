//! A small RFC 4180 CSV reader: comma-separated fields, optionally quoted
//! with `"`, `""` for a literal quote, and quoted fields may span lines.
//! LF and CRLF both end a record; blank lines are skipped.
//!
//! Each field is allocated once at its final size and wiped on drop, so
//! no partial copies of secrets are left in freed memory.

use zeroize::Zeroizing;

use super::{ImportError, Text};

pub(super) fn parse(text: &str) -> Result<Vec<Vec<Text>>, ImportError> {
    let b = text.as_bytes();
    let len = b.len();
    let mut i = 0;
    let mut line = 1;
    let mut records = Vec::new();
    let err = |line, problem| ImportError::Csv { line, problem };

    while i < len {
        let mut record: Vec<Text> = Vec::new();
        loop {
            let field = if b[i..].first() == Some(&b'"') {
                let start = i + 1;
                let start_line = line;
                let mut j = start;
                loop {
                    match b.get(j) {
                        None => return Err(err(start_line, "a quoted field is never closed")),
                        Some(b'"') if b.get(j + 1) == Some(&b'"') => j += 2,
                        Some(b'"') => break,
                        Some(b'\n') => {
                            line += 1;
                            j += 1;
                        }
                        Some(_) => j += 1,
                    }
                }
                let raw = &text[start..j];
                let mut field = Zeroizing::new(String::with_capacity(raw.len()));
                let mut rest = raw;
                while let Some(at) = rest.find("\"\"") {
                    field.push_str(&rest[..at]);
                    field.push('"');
                    rest = &rest[at + 2..];
                }
                field.push_str(rest);
                i = j + 1;
                if !matches!(b.get(i), None | Some(b',' | b'\r' | b'\n')) {
                    return Err(err(line, "text follows a closing quote"));
                }
                field
            } else {
                let start = i;
                while i < len && !matches!(b[i], b',' | b'\r' | b'\n') {
                    if b[i] == b'"' {
                        return Err(err(line, "a quote inside an unquoted field"));
                    }
                    i += 1;
                }
                Zeroizing::new(text[start..i].to_owned())
            };
            record.push(field);

            match b.get(i) {
                Some(b',') => {
                    i += 1;
                    if i == len {
                        record.push(Zeroizing::new(String::new()));
                        break;
                    }
                }
                Some(b'\r') => {
                    i += 1;
                    if b.get(i) == Some(&b'\n') {
                        i += 1;
                    }
                    line += 1;
                    break;
                }
                Some(b'\n') => {
                    i += 1;
                    line += 1;
                    break;
                }
                _ => break, // end of input
            }
        }
        let blank = record.len() == 1 && record[0].is_empty();
        if !blank {
            records.push(record);
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(text: &str) -> Vec<Vec<String>> {
        parse(text)
            .unwrap()
            .into_iter()
            .map(|r| r.iter().map(|f| f.to_string()).collect())
            .collect()
    }

    #[test]
    fn plain_and_quoted() {
        assert_eq!(rows("a,b,c\n1,2,3\n"), [["a", "b", "c"], ["1", "2", "3"]]);
        assert_eq!(
            rows("\"x, y\",\"say \"\"hi\"\"\",\"two\nlines\"\r\nlast,,\n"),
            [
                vec!["x, y", "say \"hi\"", "two\nlines"],
                vec!["last", "", ""]
            ]
        );
        assert_eq!(rows("no newline at end"), [["no newline at end"]]);
        assert_eq!(rows("trailing comma,"), [["trailing comma", ""]]);
        assert_eq!(rows("\n\na\n\n"), [["a"]]);
        assert_eq!(rows("\"\",\"é\""), [["", "é"]]);
        assert!(rows("").is_empty());
    }

    #[test]
    fn errors_give_the_line() {
        assert_eq!(
            parse("ok\n\"open\nstill open").unwrap_err(),
            ImportError::Csv {
                line: 2,
                problem: "a quoted field is never closed"
            }
        );
        assert_eq!(
            parse("a\nb\"c").unwrap_err(),
            ImportError::Csv {
                line: 2,
                problem: "a quote inside an unquoted field"
            }
        );
        assert_eq!(
            parse("\"a\"b").unwrap_err(),
            ImportError::Csv {
                line: 1,
                problem: "text follows a closing quote"
            }
        );
    }
}
