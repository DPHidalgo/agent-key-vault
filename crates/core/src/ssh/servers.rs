//! The servers where most code lives, and the keys they publish for theirs. With them nobody has to trust one the first time,
//! and no other can pass as it.

use std::path::Path;

use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

struct Server {
    /// The first is its name. The rest are other doors to the same place, some for networks that only let the web through.
    names: &'static [&'static str],
    keys: [&'static str; 3],
    /// Where a person registers theirs, and where the ones of a repository are.
    pages: [&'static str; 2],
}

/// From what each one publishes: `api.github.com/meta`, `docs.gitlab.com/user/gitlab_com`, `bitbucket.org/site/ssh` and
/// `docs.codeberg.org/security/ssh-fingerprint`.
const SERVERS: [Server; 4] = [
    Server {
        names: &["github.com", "[ssh.github.com]:443"],
        keys: [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
        ],
        pages: ["https://github.com/settings/keys", "https://github.com/{}/settings/keys"],
    },
    Server {
        names: &["gitlab.com", "[altssh.gitlab.com]:443"],
        keys: [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf",
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFSMqzJeV9rUzU4kWitGjeR4PWSa29SPqJ1fVkhtj3Hw9xjLVXVYrU9QlYWrOLXBpQ6KWjbjTDTdDkoohFzgbEY=",
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCsj2bNKTBSpIYDEGk9KxsGh3mySTRgMtXL583qmBpzeQ+jqCMRgBqB98u3z++J1sKlXHWfM9dyhSevkMwSbhoR8XIq/U0tCNyokEi/ueaBMCvbcTHhO7FcwzY92WK4Yt0aGROY5qX2UKSeOvuP4D6TPqKF1onrSzH9bx9XUf2lEdWT/ia1NEKjunUqu1xOB/StKDHMoX4/OKyIzuS0q/T1zOATthvasJFoPrAjkohTyaDUz2LN5JoH839hViyEG82yB+MjcFV5MU3N1l1QL3cVUCh93xSaua1N85qivl+siMkPGbO5xR/En4iEY6K2XPASUEMaieWVNTRCtJ4S8H+9",
        ],
        pages: ["https://gitlab.com/-/user_settings/ssh_keys", "https://gitlab.com/{}/-/settings/repository"],
    },
    Server {
        names: &["bitbucket.org", "ssh.bitbucket.org", "[altssh.bitbucket.org]:443"],
        keys: [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa0MuJ2e2gKTKqu+UUO",
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPIQmuzMBuKdWeF4+a2sjSSpBK0iqitSQ+5BM9KhpexuGt20JpTVM7u5BDZngncgrqDMbWdxMWWOGtZ9UgbqgZE=",
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86EG2qOCsIsD1Xw0xSeiPDlCr7kq97NLmMbpKTX6Esc30NuoqEEHCuc7yWtwp8dI76EEEB1VqY9QJq6vk+aySyboD5QF61I/1WeTwu+deCbgKMGbUijeXhtfbxSxm6JwGrXrhBdofTsbKRUsrN1WoNgUa8uqN1Vx6WAJw1JHPhglEGGHea6QICwJOAr/6mrui/oB7pkaWKHj3z7d1IC4KWLtY47elvjbaTlkN04Kc/5LFEirorGYVbt15kAUlqGM65pk6ZBxtaO3+30LVlORZkxOh+LKL/BvbZ/iRNhItLqNyieoQj/uh/7Iv4uyH/cV/0b4WDSd3DptigWq84lJubb9t/DnZlrJazxyDCulTmKdOR7vs9gMTo+uoIrPSb8ScTtvw65+odKAlBj59dhnVp9zd7QUojOpXlL62Aw56U4oO+FALuevvMjiWeavKhJqlR7i5n9srYcrNV7ttmDw7kf/97P5zauIhxcjX+xHv4M=",
        ],
        pages: ["https://bitbucket.org/account/settings/ssh-keys/", "https://bitbucket.org/{}/admin/access-keys/"],
    },
    Server {
        names: &["codeberg.org"],
        keys: [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIVIC02vnjFyL+I4RHfvIGNtOgJMe769VTF1VR4EB3ZB",
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBL2pDxWr18SoiDJCGZ5LmxPygTlPu+cCKSkpqkvCyQzl5xmIMeKNdfdBpfbCGDPoZQghePzFZkKJNR/v9Win3Sc=",
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC8hZi7K1/2E2uBX8gwPRJAHvRAob+3Sn+y2hxiEhN0buv1igjYFTgFO2qQD8vLfU/HT/P/rqvEeTvaDfY1y/vcvQ8+YuUYyTwE2UaVU5aJv89y6PEZBYycaJCPdGIfZlLMmjilh/Sk8IWSEK6dQr+g686lu5cSWrFW60ixWpHpEVB26eRWin3lKYWSQGMwwKv4LwmW3ouqqs4Z4vsqRFqXJ/eCi3yhpT+nOjljXvZKiYTpYajqUC48IHAxTWugrKe1vXWOPxVXXMQEPsaIRc2hpK+v1LmfB7GnEGvF1UAKnEZbUuiD9PBEeD5a1MZQIzcoPWCrTxipEpuXQ5Tni4mN",
        ],
        pages: ["https://codeberg.org/user/settings/keys", "https://codeberg.org/{}/settings/keys"],
    },
];

fn find(host: &str) -> Option<&'static Server> {
    SERVERS.iter().find(|server| server.names[0] == host)
}

/// The place a server is a door to, if it's one of these.
pub(super) fn main_name(host: &str, port: &str) -> Option<&'static str> {
    let full = if ["", "22"].contains(&port) { host.to_string() } else { format!("[{host}]:{port}") };
    SERVERS.iter().find(|server| server.names.contains(&full.as_str())).map(|server| server.names[0])
}

/// Whether the app knows the keys of a server, whatever the door.
pub(crate) fn is_known(host: &str) -> bool {
    let is_it = |name: &&str| *name == host || name.strip_prefix('[').is_some_and(|name| name.split(']').next() == Some(host));
    SERVERS.iter().any(|server| server.names.iter().any(is_it))
}

/// The one that a name such as “SSH GitHub” is about.
pub(crate) fn named(text: &str) -> Option<&'static str> {
    let text = text.to_lowercase();
    SERVERS.iter().map(|server| server.names[0]).find(|name| name.split('.').next().is_some_and(|word| text.contains(word)))
}

/// Whether a server is the one it says, by its key. Nothing if the app doesn't know that one.
pub(super) fn is_real(host: &str, key: &[u8]) -> Option<bool> {
    let key = BASE64.encode(key);
    find(host).map(|server| server.keys.iter().any(|known| known.ends_with(&format!(" {key}"))))
}

/// Where the public half of a key is registered. `account` is whose it is, or which code it's for.
pub(crate) fn page_of(host: &str, account: &str) -> Option<String> {
    let [own, code] = find(host)?.pages;
    Some(if account.contains('/') { code.replace("{}", account) } else { own.into() })
}

/// The ones this computer has already been to.
pub(crate) fn visited(user: &Path) -> Vec<String> {
    let known = known(user);
    SERVERS.iter().filter(|server| server.names.iter().any(|name| is_in(&known, name))).map(|server| server.names[0].into()).collect()
}

/// Whether SSH already knows the key of a server, so it goes in without asking the person if they trust it.
pub(crate) fn has_visited(user: &Path, host: &str) -> bool {
    let name = host.rsplit_once(':').filter(|(_, port)| *port != "22").map_or(host.into(), |(host, port)| format!("[{host}]:{port}"));
    is_in(&known(user), &name)
}

/// The names in the lists that SSH reads by itself.
fn known(user: &Path) -> Vec<String> {
    let files = [user.join(".ssh/known_hosts"), user.join(".ssh/known_hosts2"), "/etc/ssh/ssh_known_hosts".into()];
    let texts = files.iter().filter_map(|file| std::fs::read_to_string(file).ok());
    let line = |line: &str| line.split_whitespace().next().map(String::from);
    texts.flat_map(|text| text.lines().filter_map(line).collect::<Vec<_>>()).flat_map(|names| names.split(',').map(String::from).collect::<Vec<_>>()).collect()
}

fn is_in(known: &[String], name: &str) -> bool {
    // Some systems keep the names scrambled, so nobody can read where this computer has been.
    let is_scrambled = |known: &str| {
        let parts = known.strip_prefix("|1|").and_then(|rest| rest.split_once('|'));
        let Some((salt, hash)) = parts.and_then(|(salt, hash)| Some((BASE64.decode(salt).ok()?, BASE64.decode(hash).ok()?))) else { return false };
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt), name.as_bytes()).as_ref() == hash
    };
    known.iter().any(|known| known == name || is_scrambled(known))
}

/// All of them, the way SSH keeps them.
pub(super) fn list() -> String {
    let line = |server: &Server, key: &str| format!("{} {key}\n", server.names.join(","));
    SERVERS.iter().flat_map(|server| server.keys.map(|key| line(server, key))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::{Reader, fingerprint};

    /// The short names of the keys are published too, on other pages.
    #[test]
    fn has_the_keys_they_publish() {
        for (host, published) in [
            (
                "github.com",
                ["+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", "p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM", "uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"],
            ),
            (
                "gitlab.com",
                ["eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8", "HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw", "ROQFvPThGrW4RuWLoL9tq9I9zJ42fK4XywyRtbOz/EQ"],
            ),
            (
                "bitbucket.org",
                ["ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM", "FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0", "46OSHA1Rmj8E8ERTC6xkNcmGOw9oFxYr0WF6zWW8l1E"],
            ),
            (
                "codeberg.org",
                ["mIlxA9k46MmM6qdJOdMnAQpzGxF4WIVVL+fj+wZbw0g", "T9FYDEHELhVkulEKKwge5aVhVTbqCW0MIRwAfpARs/E", "6QQmYi4ppFS4/+zSZ5S4IU+4sa6rwvQ4PbhCtPEBekQ"],
            ),
        ] {
            let found = find(host).unwrap().keys.map(|key| {
                let (kind, key) = key.split_once(' ').unwrap();
                let key = BASE64.decode(key).unwrap();
                assert_eq!(Reader(&key).text(), Some(kind.as_bytes()));
                assert_eq!((is_real(host, &key), is_real(host, &key[1..]), is_real("example.com", &key)), (Some(true), Some(false), None));
                fingerprint(&key)
            });
            assert_eq!(found, published.map(|name| format!("SHA256:{name}")), "{host}");
        }
        assert_eq!(list().lines().count(), 12);
    }

    #[test]
    fn knows_where_this_computer_has_been() {
        let folder = tempfile::tempdir().unwrap();
        std::fs::create_dir(folder.path().join(".ssh")).unwrap();
        // Some computers come with a list for everyone.
        let already = visited(folder.path());
        // `ssh-keygen -H` writes the second one.
        let text = "# Servers\nexample.com,codeberg.org ssh-ed25519 AAAA\n|1|AAECAwQFBgcICQoLDA0ODxAREhM=|/vGHEQmgsSrggHW81/s0OAW0mAs= ssh-rsa AAAA\n|1|x\n";
        std::fs::write(folder.path().join(".ssh/known_hosts"), text).unwrap();
        let mut found = visited(folder.path());
        found.retain(|name| ["github.com", "codeberg.org"].contains(&name.as_str()) || !already.contains(name));
        assert_eq!(found, ["github.com", "codeberg.org"]);
        assert_eq!(page_of("github.com", "me").as_deref(), Some("https://github.com/settings/keys"));
        assert_eq!(page_of("codeberg.org", "me/code").as_deref(), Some("https://codeberg.org/me/code/settings/keys"));
        assert_eq!(page_of("example.com", ""), None);
    }

    #[test]
    fn knows_the_other_doors() {
        for (host, port, expected) in [
            ("github.com", "22", Some("github.com")),
            ("ssh.github.com", "443", Some("github.com")),
            ("ssh.bitbucket.org", "", Some("bitbucket.org")),
            ("altssh.gitlab.com", "443", Some("gitlab.com")),
            // Anything else at that address is another thing.
            ("ssh.github.com", "22", None),
            ("github.com", "2222", None),
            ("example.com", "22", None),
        ] {
            assert_eq!(main_name(host, port), expected, "{host}:{port}");
        }
        assert_eq!(["github.com", "ssh.github.com", "altssh.bitbucket.org", "github", "example.com"].map(is_known), [true, true, true, false, false]);
    }
}
