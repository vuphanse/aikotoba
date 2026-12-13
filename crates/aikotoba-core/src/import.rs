//! Importing logins exported from other password managers.
//!
//! Google Password Manager exports a CSV with the header `name,url,username,password,note`
//! (older exports have no `note` column). Column order is read from the header, so other
//! CSVs with the same column names work too.

use std::io::Read;

use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// One login read from an export.
#[derive(Clone)]
pub struct ImportedLogin {
    pub title: String,
    pub url: Option<String>,
    pub username: Option<String>,
    pub password: Zeroizing<String>,
    pub notes: Option<Zeroizing<String>>,
}

/// What to do when the vault already has a login for the same site and username but a
/// different password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    /// Keep the existing entry and add the import as a second one, marked "(imported)".
    #[default]
    KeepBoth,
    /// Keep the existing entry and drop the imported one.
    Skip,
    /// Replace the existing entry's password with the imported one.
    Replace,
}

/// The outcome of an import.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub added: usize,
    /// Rows identical to an entry already in the vault (or earlier in the file).
    pub duplicates: usize,
    /// Same site and username as an existing entry, different password: "title (username)".
    pub conflicts: Vec<String>,
    pub replaced: usize,
    /// Rows without a password.
    pub empty: usize,
}

fn header_index(headers: &csv::StringRecord, names: &[&str]) -> Option<usize> {
    headers
        .iter()
        .position(|h| names.iter().any(|n| h.trim().trim_start_matches('\u{feff}').eq_ignore_ascii_case(n)))
}

fn clean(s: Option<&str>) -> Option<String> {
    s.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
}

/// A title for a row: the export's name, else the URL's host, else the username.
fn title_for(name: Option<String>, url: Option<&str>, username: Option<&str>) -> String {
    name.or_else(|| {
        url.and_then(crate::matching::Site::parse).map(|s| s.host)
    })
    .or_else(|| username.map(str::to_owned))
    .unwrap_or_else(|| "Imported login".to_owned())
}

/// Read a Google Password Manager CSV export.
pub fn parse_google_csv(input: impl Read) -> Result<(Vec<ImportedLogin>, usize)> {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(input);
    let headers = reader
        .headers()
        .map_err(|e| Error::Invalid(format!("cannot read the CSV header: {e}")))?
        .clone();
    let password = header_index(&headers, &["password"]).ok_or_else(|| {
        Error::Invalid("this CSV has no \"password\" column; is it a Google Password Manager export?".into())
    })?;
    let name = header_index(&headers, &["name", "title"]);
    let url = header_index(&headers, &["url", "website", "origin"]);
    let username = header_index(&headers, &["username", "login", "user"]);
    let note = header_index(&headers, &["note", "notes", "comments"]);
    if name.is_none() && url.is_none() {
        return Err(Error::Invalid("this CSV has neither a \"name\" nor a \"url\" column".into()));
    }

    let mut out = Vec::new();
    let mut empty = 0;
    let mut record = csv::StringRecord::new();
    loop {
        match reader.read_record(&mut record) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                record.clear();
                return Err(Error::Invalid(format!("CSV row could not be read: {e}")));
            }
        }
        let field = |i: Option<usize>| i.and_then(|i| record.get(i));
        let pw = Zeroizing::new(field(Some(password)).unwrap_or("").to_owned());
        if pw.is_empty() {
            empty += 1;
            continue;
        }
        let url_v = clean(field(url));
        let user_v = clean(field(username));
        out.push(ImportedLogin {
            title: title_for(clean(field(name)), url_v.as_deref(), user_v.as_deref()),
            url: url_v,
            username: user_v,
            password: pw,
            notes: clean(field(note)).map(Zeroizing::new),
        });
    }
    // Note: the csv crate's internal buffers are not zeroed. The parsed passwords are.
    Ok((out, empty))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_googles_format() {
        let csv = "name,url,username,password,note\n\
                   github.com,https://github.com/login,vu,s3cret!,work account\n\
                   ,https://accounts.example.co.uk/signin,me@example.com,\"pa,ss\"\"word\",\n\
                   android app,android://hash@com.example.app/,,abc,\n\
                   no password,https://x.com,,,\n";
        let (rows, empty) = parse_google_csv(csv.as_bytes()).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(empty, 1);
        assert_eq!(rows[0].title, "github.com");
        assert_eq!(rows[0].username.as_deref(), Some("vu"));
        assert_eq!(rows[0].notes.as_deref().map(|s| s.as_str()), Some("work account"));
        assert_eq!(rows[1].title, "accounts.example.co.uk");
        assert_eq!(rows[1].password.as_str(), "pa,ss\"word");
        assert_eq!(rows[2].title, "android app");
        assert!(rows[2].username.is_none());
    }

    #[test]
    fn older_exports_without_notes_and_a_bom() {
        let csv = "\u{feff}name,url,username,password\nsite,https://site.io,u,p\n";
        let (rows, _) = parse_google_csv(csv.as_bytes()).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].notes.is_none());
    }

    #[test]
    fn rejects_files_that_are_not_exports() {
        assert!(parse_google_csv("a,b,c\n1,2,3\n".as_bytes()).is_err());
        assert!(parse_google_csv("username,password\nu,p\n".as_bytes()).is_err());
        assert!(parse_google_csv("".as_bytes()).is_err());
    }
}
