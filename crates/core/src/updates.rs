//! Looks for a newer version once a day. It only says so: nothing is downloaded or installed by itself.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::{Result, http, proto::HttpRequest};

const LATEST: &str = "https://api.github.com/repos/DPHidalgo/agent-key-vault/releases/latest";
const PAGE: &str = "https://github.com/DPHidalgo/agent-key-vault/releases/tag";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub version: String,
    /// The page with what's new and the installers.
    pub url: String,
}

/// The three numbers of `v1.2.3`. Anything else isn't a version, and mustn't end up in a link.
fn numbers(tag: &str) -> Option<[u32; 3]> {
    let parts: Vec<u32> = tag.strip_prefix('v').unwrap_or(tag).split('.').map(|part| part.parse().ok()).collect::<Option<_>>()?;
    parts.try_into().ok()
}

fn newer(tag: &str, current: &str) -> Option<Update> {
    let latest = numbers(tag).filter(|latest| Some(*latest) > numbers(current))?;
    let version = latest.map(|n| n.to_string()).join(".");
    Some(Update { url: format!("{PAGE}/v{version}"), version })
}

/// Asks GitHub, without saying anything about this computer.
pub fn look() -> Result<Option<Update>> {
    let headers = BTreeMap::from([("User-Agent".into(), "akv".into()), ("Accept".into(), "application/vnd.github+json".into())]);
    let answer = http::send(&http::as_it_is(HttpRequest { method: "GET".into(), url: LATEST.into(), headers, ..Default::default() })?)?;
    Ok(newer(&http::pick(&answer.body, "tag_name")?, CURRENT))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_later_version_counts() {
        for (tag, is_newer) in [("v0.5.0", true), ("v0.4.10", true), ("1.0.0", true), ("v0.4.9", false), ("v0.4.2", false), ("v0.3.99", false)] {
            assert_eq!(newer(tag, "0.4.9").is_some(), is_newer, "{tag}");
        }
        assert_eq!(newer("v0.5.0", "0.4.9").unwrap().url, "https://github.com/DPHidalgo/agent-key-vault/releases/tag/v0.5.0");
        for odd in ["", "latest", "v9", "v9.9", "v9.9.9.9", "v9.9.9-beta", "v9.9.9/../../../evil", "v9.9.+9"] {
            assert_eq!(newer(odd, "0.4.9").filter(|u| u.version != "9.9.9"), None, "{odd}");
        }
        assert!(numbers(CURRENT).is_some());
    }

    #[test]
    #[ignore = "needs the internet"]
    fn github_answers() {
        look().unwrap();
    }
}
