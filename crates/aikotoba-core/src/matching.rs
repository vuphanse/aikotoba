//! Which saved logins belong to a web page.
//!
//! Autofill offers an entry only when the page's registrable domain (the part a person can
//! buy, like `example.co.uk`, found with the Public Suffix List) equals the entry's. So
//! `login.github.com` matches an entry for `github.com`, while `github.com.evil.io` and
//! `githhub.com` match nothing. A page served over plain http never matches an https entry.

use url::{Host, Url};

/// The parts of an address that matching looks at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub scheme: String,
    /// Lowercase host, without a trailing dot.
    pub host: String,
    /// Registrable domain, or the whole host for IP addresses and single-label names.
    pub domain: String,
    /// `None` for the scheme's default port (443 for https, 80 for http).
    pub port: Option<u16>,
}

/// How well an entry fits a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Match {
    /// Same registrable domain, different host (`www.` vs `login.`).
    SameSite,
    /// Same host.
    SameHost,
}

impl Site {
    /// Parse an address. A bare host such as `github.com` is read as `https://github.com`.
    pub fn parse(address: &str) -> Option<Site> {
        let address = address.trim();
        if address.is_empty() {
            return None;
        }
        let url = Url::parse(address)
            .ok()
            .filter(|u| u.has_host())
            .or_else(|| Url::parse(&format!("https://{address}")).ok())?;
        if !matches!(url.scheme(), "https" | "http") {
            return None;
        }
        let host = url.host()?;
        let (host, domain) = match host {
            Host::Domain(d) => {
                let d = d.trim_end_matches('.').to_ascii_lowercase();
                let domain = psl::domain_str(&d).map(str::to_owned).unwrap_or_else(|| d.clone());
                (d, domain)
            }
            Host::Ipv4(ip) => (ip.to_string(), ip.to_string()),
            Host::Ipv6(ip) => (ip.to_string(), ip.to_string()),
        };
        Some(Site { scheme: url.scheme().to_owned(), host, domain, port: url.port() })
    }

    /// Whether a saved address may be filled on this page, and how closely it fits.
    pub fn matches(&self, saved: &Site) -> Option<Match> {
        // Never send an https login to an http page.
        if saved.scheme == "https" && self.scheme != "https" {
            return None;
        }
        // Another port is another server, which may belong to someone else.
        if saved.port != self.port {
            return None;
        }
        if self.host == saved.host {
            return Some(Match::SameHost);
        }
        let is_ip = self.host.parse::<std::net::IpAddr>().is_ok();
        if !is_ip && self.domain == saved.domain && self.domain.contains('.') {
            return Some(Match::SameSite);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(page: &str, saved: &str) -> Option<Match> {
        Site::parse(page)?.matches(&Site::parse(saved)?)
    }

    #[test]
    fn subdomains_of_the_same_site_match() {
        assert_eq!(m("https://github.com/login", "github.com"), Some(Match::SameHost));
        assert_eq!(m("https://www.github.com", "https://github.com"), Some(Match::SameSite));
        assert_eq!(m("https://accounts.google.co.uk", "https://mail.google.co.uk"), Some(Match::SameSite));
    }

    #[test]
    fn lookalikes_and_other_sites_do_not() {
        assert_eq!(m("https://github.com.evil.io/login", "github.com"), None);
        assert_eq!(m("https://githhub.com", "github.com"), None);
        assert_eq!(m("https://evil.co.uk", "https://bank.co.uk"), None);
        // Different users' sites on a shared host suffix are different sites.
        assert_eq!(m("https://alice.github.io", "https://bob.github.io"), None);
    }

    #[test]
    fn http_pages_never_get_https_logins() {
        assert_eq!(m("http://github.com", "https://github.com"), None);
        assert_eq!(m("https://router.lan", "http://router.lan"), Some(Match::SameHost));
    }

    #[test]
    fn ip_addresses_and_ports_need_exact_hosts() {
        assert_eq!(m("http://192.168.1.1/", "http://192.168.1.1"), Some(Match::SameHost));
        assert_eq!(m("http://192.168.1.2/", "http://192.168.1.1"), None);
        assert_eq!(m("https://localhost:8443", "https://localhost:9000"), None);
        assert_eq!(m("https://localhost:8443", "https://localhost:8443"), Some(Match::SameHost));
        // A login saved without a port is for the default port only.
        assert_eq!(m("https://localhost:8443", "https://localhost"), None);
        assert_eq!(m("https://example.com:8443/login", "https://example.com"), None);
        assert_eq!(m("https://www.example.com:8443/", "https://example.com"), None);
        assert_eq!(m("https://example.com:443/", "https://example.com"), Some(Match::SameHost));
    }

    #[test]
    fn junk_is_rejected() {
        assert_eq!(Site::parse(""), None);
        assert_eq!(Site::parse("javascript:alert(1)"), None);
        assert_eq!(Site::parse("ftp://example.com"), None);
        assert_eq!(Site::parse("android://abc@com.example.app/"), None);
    }
}
