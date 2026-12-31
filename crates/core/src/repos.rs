//! Which SSH key is for which code. A server lets in any key that belongs to someone, and only then says that they can't see
//! what they came for, so the right one has to go first.

use std::collections::BTreeMap;

use crate::{
    Error, Result, http,
    model::{Entry, Verdict},
    proto::HttpRequest,
};

/// The server and the path in any of the ways to write an address, as they're written.
pub(crate) fn parts(text: &str) -> Option<(&str, &str)> {
    let (has_scheme, rest) = text.trim().split_once("://").map_or((false, text.trim()), |(_, rest)| (true, rest));
    let rest = rest.split_once('@').filter(|(user, _)| !user.contains('/')).map_or(rest, |(_, rest)| rest);
    let is_port = |path: &str| path.split('/').next().is_some_and(|port| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()));
    let is_place = |(host, path): &(&str, &str)| !has_scheme && !host.contains('/') && !is_port(path);
    rest.split_once(':').filter(is_place).or_else(|| rest.split_once('/'))
}

/// `github.com/owner` or `github.com/owner/code`, from any of the ways to write it: `https://github.com/owner/code.git` or
/// `git@github.com:owner/code.git`.
pub fn clean(text: &str) -> Result<String> {
    let invalid = || Error(format!("“{}” doesn't say whose code it is. It should look like github.com/owner or github.com/owner/code.", text.trim()));
    let (host, path) = parts(text).ok_or_else(invalid)?;
    let host = http::clean_host(host).map_err(|_| invalid())?;
    let path = path.trim_matches('/');
    let path = path.strip_suffix("/*").unwrap_or(path);
    let is_name = |part: &str| !part.is_empty() && part != ".." && !part.contains(|c: char| c.is_whitespace() || c.is_control() || "*?#\\".contains(c));
    if host.starts_with('*') || !path.split('/').all(is_name) {
        return Err(invalid());
    }
    Ok(address(&host, path))
}

/// The address of some code. `path` is how Git asks a server for it.
pub fn address(host: &str, path: &str) -> String {
    let path = path.trim_matches('/');
    format!("{host}/{}", path.strip_suffix(".git").unwrap_or(path))
}

/// The start of an address that says whose it is. In some places that comes after a version.
pub fn owner(address: &str) -> &str {
    let parts = if address.contains("/v3/") { 3 } else { 2 };
    address.match_indices('/').nth(parts - 1).map_or(address, |(end, _)| &address[..end])
}

fn covers(rule: &str, address: &str) -> bool {
    address.get(..rule.len()).is_some_and(|start| start.eq_ignore_ascii_case(rule)) && ["", "/"].contains(&address.get(rule.len()..=rule.len()).unwrap_or(""))
}

/// The entries whose key could open some code, by their position, and whether that's all there is to know. If it isn't,
/// more than one could be it.
pub fn choose(entries: &[&Entry], address: &str) -> (Vec<usize>, bool) {
    let pick = |is_it: &dyn Fn(&Entry) -> bool| entries.iter().enumerate().filter(|(_, entry)| is_it(entry)).map(|(index, _)| index).collect::<Vec<_>>();
    // What someone said counts first, and the most precise one of those.
    let said = |entry: &Entry| entry.repos.iter().filter(|rule| covers(rule, address)).map(|rule| rule.len()).max();
    if let Some(most) = entries.iter().filter_map(|entry| said(entry)).max() {
        return (pick(&|entry| said(entry) == Some(most)), true);
    }
    // Then what the server said when the key was checked: whose it is, or which code it's for.
    let account = |entry: &Entry| entry.tested.as_ref().map(|tested| tested.account.to_lowercase()).unwrap_or_default();
    let start = address.find('/').map_or(address.len(), |slash| slash + 1);
    for whose in [address, owner(address)].map(|whose| whose[start.min(whose.len())..].to_lowercase()) {
        let found = pick(&|entry| !whose.is_empty() && account(entry) == whose);
        if !found.is_empty() {
            return (found, true);
        }
    }
    let is_useless = |entry: &Entry| account(entry).contains('/') || entry.tested.as_ref().is_some_and(|tested| tested.verdict == Verdict::Fails);
    let left = pick(&|entry| !is_useless(entry));
    if left.is_empty() { (pick(&|_| true), true) } else { (left.clone(), left.len() < 2) }
}

/// Whether anyone can get some code, so any key will do. It's asked without saying who wants it.
pub fn is_public(address: &str) -> bool {
    let request = HttpRequest {
        method: "GET".into(),
        url: format!("https://{address}.git/info/refs?service=git-upload-pack"),
        headers: BTreeMap::from([("User-Agent".into(), "git/2".into())]),
        ..Default::default()
    };
    // What it says next can be long, and nobody needs it.
    http::as_it_is(request).and_then(|ready| http::open(&ready, None)).is_ok_and(|answer| answer.status == 200)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Tested;

    #[test]
    fn reads_every_way_to_write_it() {
        for (text, expected) in [
            ("github.com/me", "github.com/me"),
            (" https://GitHub.com/me/Code.git ", "github.com/me/Code"),
            ("git@github.com:me/code.git", "github.com/me/code"),
            ("github.com:me", "github.com/me"),
            ("ssh://git@example.com:2222/team/code/", "example.com:2222/team/code"),
            ("example.com:2222/team", "example.com:2222/team"),
            ("gitlab.com/group/more/*", "gitlab.com/group/more"),
            ("https://github.com/me/a@b", "github.com/me/a@b"),
        ] {
            assert_eq!(clean(text).unwrap(), expected, "{text}");
        }
        for odd in ["", "me/code", "github.com", "github.com/", "*.example.com/me", "github.com/me/../you", "github.com/m e", "github.com/*/code"] {
            assert!(clean(odd).is_err(), "{odd}");
        }
    }

    #[test]
    fn knows_whose_code_it_is() {
        for (address, expected) in [
            ("github.com/me/code", "github.com/me"),
            ("github.com/me", "github.com/me"),
            ("gitlab.com/group/more/code", "gitlab.com/group"),
            ("ssh.dev.azure.com/v3/company/project/code", "ssh.dev.azure.com/v3/company"),
        ] {
            assert_eq!(owner(address), expected);
        }
    }

    #[test]
    fn chooses_the_key_for_some_code() {
        let entry = |name: &str, repos: &[&str], account: &str, verdict| Entry {
            repos: repos.iter().map(|repo| repo.to_string()).collect(),
            tested: (!account.is_empty() || verdict != Verdict::Unsure).then(|| Tested { account: account.into(), ..Tested::new(verdict, "") }),
            ..Entry::new(name)
        };
        let entries = [
            entry("Me", &[], "Me", Verdict::Works),
            entry("Work", &["github.com/work", "github.com/work-tools"], "me-at-work", Verdict::Works),
            entry("Only this", &["github.com/work/secret"], "", Verdict::Unsure),
            entry("Server", &[], "work/server", Verdict::Works),
            entry("Old", &[], "", Verdict::Fails),
        ];
        let found = |which: &[usize], address: &str| {
            let some: Vec<_> = which.iter().map(|index| &entries[*index]).collect();
            let (found, is_sure) = choose(&some, address);
            (found.into_iter().map(|index| some[index].name.as_str()).collect::<Vec<_>>().join(", "), is_sure)
        };
        let all = &[0, 1, 2, 3, 4][..];
        for (which, address, expected, is_sure) in [
            (all, "github.com/me/code", "Me", true),
            (all, "github.com/ME/code", "Me", true),
            (all, "github.com/Work/code", "Work", true),
            (all, "github.com/work-tools/code", "Work", true),
            (all, "github.com/work/secret", "Only this", true),
            // The most precise thing anyone has said is that it's for the whole team.
            (all, "github.com/work/server", "Work", true),
            (&[0, 3], "github.com/work/server", "Server", true),
            // The key of one place doesn't open another, and neither does one that was refused.
            (all, "github.com/work-other/code", "Me, Work, Only this", false),
            (&[0, 3, 4], "github.com/someone/code", "Me", true),
            (&[3, 4], "github.com/someone/code", "Server, Old", true),
            (&[], "github.com/someone/code", "", true),
        ] {
            assert_eq!(found(which, address), (expected.into(), is_sure), "{address} {which:?}");
        }
    }

    #[test]
    #[ignore = "needs the internet"]
    fn knows_what_anyone_can_get() {
        for (address, expected) in [
            ("github.com/octocat/Hello-World", true),
            ("gitlab.com/gitlab-org/gitlab-runner", true),
            ("codeberg.org/forgejo/forgejo", true),
            ("github.com/octocat/not-there", false),
            ("bitbucket.org/atlassian/not-there", false),
        ] {
            assert_eq!(is_public(address), expected, "{address}");
        }
    }
}
