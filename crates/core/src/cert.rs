//! What a certificate says about itself: who it's for and until when it works.

use serde::{Deserialize, Serialize};
use x509_parser::prelude::{FromDer, X509Certificate, parse_x509_pem};

use crate::model::{Entry, Field, FieldKind};

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Certificate {
    pub name: String,
    pub issuer: String,
    /// Milliseconds since 1970.
    pub expires: u64,
}

/// Reads `.cer`, `.crt`, `.pem`, `.p12`, `.pfx` and Apple's provisioning profiles. A `.p12` needs its password.
pub fn read(file: &[u8], password: &str) -> Option<Certificate> {
    if let Some(profile) = profile(file) {
        return Some(profile);
    }
    if let Ok((_, certificate)) = X509Certificate::from_der(file) {
        return Some(describe(&certificate));
    }
    if file.windows(27).any(|w| w == b"-----BEGIN CERTIFICATE-----") {
        let start = file.windows(27).position(|w| w == b"-----BEGIN CERTIFICATE-----")?;
        let (_, pem) = parse_x509_pem(&file[start..]).ok()?;
        return Some(describe(&pem.parse_x509().ok()?));
    }
    // The one that goes with the key, not the ones that vouch for it.
    let inside = p12_keystore::Pkcs12Archive::from_pkcs12(file, password).ok()?.certs;
    let own = inside.iter().find(|c| c.local_key_id.is_some()).or(inside.first())?;
    let (_, certificate) = X509Certificate::from_der(own.cert.as_der()).ok()?;
    Some(describe(&certificate))
}

fn describe(certificate: &X509Certificate) -> Certificate {
    let name = |of: &x509_parser::x509::X509Name| {
        let common = of.iter_common_name().chain(of.iter_organization()).find_map(|part| part.as_str().ok());
        common.map_or_else(|| of.to_string(), String::from)
    };
    let expires = certificate.validity().not_after.timestamp().max(0) as u64 * 1000;
    Certificate { name: name(certificate.subject()), issuer: name(certificate.issuer()), expires }
}

/// A provisioning profile is a signed list that can be read as text.
fn profile(file: &[u8]) -> Option<Certificate> {
    let text = String::from_utf8_lossy(file);
    let after = |key: &str, tag: &str| {
        let rest = text.split_once(&format!("<key>{key}</key>"))?.1.trim_start().strip_prefix(&format!("<{tag}>"))?;
        rest.split('<').next().map(String::from)
    };
    let date = after("ExpirationDate", "date")?;
    let expires = time::OffsetDateTime::parse(&date, &time::format_description::well_known::Rfc3339).ok()?.unix_timestamp().max(0) as u64 * 1000;
    Some(Certificate { name: after("Name", "string")?, issuer: after("TeamName", "string").unwrap_or_default(), expires })
}

/// The certificate in a line of an entry, opened with whatever password the entry has.
pub fn of_field(field: &Field, entry: &Entry) -> Option<Certificate> {
    if field.kind != FieldKind::File {
        return None;
    }
    let file = field.bytes();
    let passwords = entry.fields.iter().filter(|f| f.kind == FieldKind::Secret).map(|f| f.value.as_str());
    passwords.chain([""]).find_map(|password| read(&file, password))
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DnType, KeyPair};

    use super::*;

    #[test]
    fn reads_who_its_for_and_until_when() {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["example.com".into()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, "Apple Distribution: Someone");
        params.not_after = rcgen::date_time_ymd(2031, 5, 3);
        let made = params.self_signed(&key).unwrap();
        for file in [made.der().to_vec(), [made.pem(), key.serialize_pem()].concat().into_bytes(), [key.serialize_pem(), made.pem()].concat().into_bytes()] {
            let read = read(&file, "").unwrap();
            assert_eq!((read.name.as_str(), read.expires), ("Apple Distribution: Someone", 1_935_532_800_000));
        }
        assert_eq!(read(b"something else", ""), None);
        let profile = b"\x30\x80junk<key>ExpirationDate</key>\n\t<date>2027-02-03T04:05:06Z</date><key>Name</key><string>My app</string>";
        assert_eq!(read(profile, "").unwrap(), Certificate { name: "My app".into(), issuer: String::new(), expires: 1_801_627_506_000 });
    }

    /// The way macOS and Windows still make them, and the way OpenSSL does now.
    #[test]
    fn opens_a_p12_with_the_entrys_password() {
        let folder = tempfile::tempdir().unwrap();
        let path = |name: &str| folder.path().join(name);
        let openssl =
            |arguments: &[&str]| std::process::Command::new("openssl").current_dir(folder.path()).args(arguments).output().is_ok_and(|o| o.status.success());
        if !openssl(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-days", "30", "-subj", "/CN=Someone"]) {
            return eprintln!("There's no openssl here.");
        }
        for options in [&["-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"][..], &[]] {
            assert!(openssl(&[&["pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-out", "a.p12", "-passout", "pass:open"], options].concat()));
            let mut entry = Entry::new("Certificate");
            entry.fields = vec![Field::file("CERTIFICATE", "a.p12", &std::fs::read(path("a.p12")).unwrap()), Field::new("PASSWORD", "open", FieldKind::Secret)];
            let read = of_field(&entry.fields[0], &entry).unwrap();
            assert_eq!(read.name, "Someone");
            entry.clean().unwrap();
            assert_eq!((entry.expires, &entry.fields[0].certificate), (read.expires, &Some(read)));
            // What the person says about when it expires stays.
            entry.expires = 5;
            entry.clean().unwrap();
            assert_eq!(entry.expires, 5);
            entry.fields.pop();
            assert_eq!(of_field(&entry.fields[0], &entry), None);
        }
    }
}
