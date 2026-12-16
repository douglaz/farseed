//! Address checks for browser fixtures. Never compiled into the served app.

use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) const REFUSED: &str = "Test build refused a non-local network address.";

pub(crate) fn check(url: &str) -> Result<(), &'static str> {
    if is_loopback_url(url) {
        return Ok(());
    }
    #[cfg(all(feature = "tracer", target_arch = "wasm32"))]
    if plain_url(url) && PUBLIC_FIXTURE.with(|urls| urls.get().is_some_and(|urls| urls.allows(url)))
    {
        return Ok(());
    }
    Err(REFUSED)
}

#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
struct PublicFixture {
    provider: Option<String>,
    relay_jobs: Option<String>,
}

#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
impl PublicFixture {
    fn allows(&self, url: &str) -> bool {
        self.provider.as_deref().is_some_and(|origin| {
            url.strip_prefix(origin)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        }) || self
            .relay_jobs
            .as_deref()
            .is_some_and(|prefix| url.starts_with(prefix))
    }
}

#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
thread_local! {
    static PUBLIC_FIXTURE: std::cell::OnceCell<PublicFixture> = const { std::cell::OnceCell::new() };
}

#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn test_public_fixture_endpoints(
    provider: Option<String>,
    relay: Option<String>,
) -> Result<(), wasm_bindgen::JsValue> {
    if provider.as_deref().is_some_and(|origin| {
        !crate::poc::provisioning::provider_origin(origin)
            .is_ok_and(|canonical| canonical.strip_suffix('/') == Some(origin))
    }) || relay
        .as_deref()
        .is_some_and(|url| !crate::poc::targets::valid_relay(url))
    {
        return Err("Invalid public fixture endpoint.".into());
    }
    PUBLIC_FIXTURE.with(|urls| {
        urls.set(PublicFixture {
            provider,
            relay_jobs: relay.map(|url| format!("{url}v1/tcp/")),
        })
        .map_err(|_| "Public fixture endpoints already set.".into())
    })
}

fn plain_url(url: &str) -> bool {
    !url.contains('\\') && !url.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
pub(crate) fn check_https_origin(origin: &str) -> Result<(), &'static str> {
    check(origin)?;
    if origin
        .strip_prefix("https://")
        .is_some_and(|authority| !authority.contains(['/', '?', '#']))
    {
        Ok(())
    } else {
        Err("A loopback HTTPS origin is required in this build.")
    }
}

fn is_loopback_url(url: &str) -> bool {
    // Check the spelling before the browser can repair it. In particular, a
    // backslash, whitespace or userinfo must not change which host is contacted.
    if !plain_url(url) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https" | "ws" | "wss") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (local, suffix) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        (host.parse::<Ipv6Addr>() == Ok(Ipv6Addr::LOCALHOST), suffix)
    } else {
        let (host, suffix) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        (
            host.eq_ignore_ascii_case("localhost")
                || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback()),
            suffix,
        )
    };
    local
        && (suffix.is_empty()
            || suffix.strip_prefix(':').is_some_and(|port| {
                port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
            }))
}

#[cfg(test)]
mod tests {
    use super::check;

    #[test]
    fn local_network_accepts_only_loopback_authorities() {
        for url in [
            "https://localhost/",
            "http://127.0.0.1/",
            "https://127.42.3.9:3443/v1",
            "wss://[::1]/",
            "ws://[0:0:0:0:0:0:0:1]:8111/",
        ] {
            assert_eq!(check(url), Ok(()), "{url}");
        }
        for url in [
            "https://example.invalid/",
            "http://8.8.8.8/",
            "https://[2001:4860:4860::8888]/",
            "http://192.168.0.1/",
            "https://localhost.example.invalid/",
            "https://localhost./",
            "https://127.example.invalid/",
            "http://127.0.0.1@example.invalid/",
            "http://example.invalid@127.0.0.1/",
            "http://127.0.0.1\\@example.invalid/",
            "http://127.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::1]@example.invalid/",
            "http://127.0.0.1:65536/",
            "http://local\nhost/",
            "//localhost/",
            "file://localhost/path",
        ] {
            assert!(check(url).is_err(), "{url}");
        }
    }
}
