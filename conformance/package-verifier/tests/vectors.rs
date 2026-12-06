//! The verifier against `specification/vectors/package`: the command line
//! accepts and refuses every package as the file says, and an extension is
//! carried without becoming state.

use std::path::PathBuf;
use std::process::Command;

use ed25519_dalek::SigningKey;
use hpke::kem::X25519HkdfSha256;
use hpke::{Kem, Serializable};
use pas_package_verifier::{Anchors, verify};

/// The fixed values of the vectors' README.
fn anchors() -> Anchors {
    let (secret, _) = X25519HkdfSha256::derive_keypair(&[0x09; 32]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&secret.to_bytes());
    Anchors {
        agent: [0x42; 32],
        writer: SigningKey::from_bytes(&[0x07; 32])
            .verifying_key()
            .to_bytes(),
        epoch: 1,
        authority: None,
        signing: SigningKey::from_bytes(&[0x08; 32])
            .verifying_key()
            .to_bytes(),
        secret: s,
        known: None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hexadecimal"))
        .collect()
}

/// (name, outcome, package) of every line of the vector file.
fn vectors() -> Vec<(String, String, Vec<u8>)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../specification/vectors/package/packages.txt");
    let text = std::fs::read_to_string(path).expect("the vector file");
    text.lines()
        .map(|line| {
            let mut parts = line.split(' ');
            let name = parts.next().unwrap().to_owned();
            let outcome = parts.next().unwrap().to_owned();
            let bytes = unhex(parts.next().unwrap());
            assert!(parts.next().is_none());
            (name, outcome, bytes)
        })
        .collect()
}

#[test]
fn the_command_line_reads_every_vector_as_published() {
    let vectors = vectors();
    assert!(vectors.iter().filter(|v| v.1 == "accept").count() >= 1);
    assert!(vectors.iter().filter(|v| v.1 != "accept").count() >= 5);
    let anchors = anchors();
    let directory = std::env::temp_dir().join(format!("pas-verify-package-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    for (name, outcome, bytes) in &vectors {
        let file = directory.join(name);
        std::fs::write(&file, bytes).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_pas-verify-package"))
            .arg("--package")
            .arg(&file)
            .args(["--agent", &hex(&anchors.agent)])
            .args(["--writer", &hex(&anchors.writer)])
            .args(["--epoch", "1"])
            .args(["--signing", &hex(&anchors.signing)])
            .args(["--secret", &hex(&anchors.secret)])
            .output()
            .unwrap();
        let printed = String::from_utf8(output.stdout).unwrap();
        if outcome == "accept" {
            assert_eq!(output.status.code(), Some(0), "{name}: {printed}");
            assert!(printed.starts_with("accepted"), "{name}: {printed}");
        } else {
            let step = outcome.strip_prefix("step-").expect("step-N");
            assert_eq!(output.status.code(), Some(2), "{name}: {printed}");
            assert!(
                printed.starts_with(&format!("refused at step {step}:")),
                "{name}: expected step {step}, printed {printed}"
            );
        }
    }
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn an_extension_is_carried_and_is_not_read_as_state() {
    let vectors = vectors();
    let find = |name: &str| &vectors.iter().find(|v| v.0 == name).unwrap().2;
    let anchors = anchors();
    let plain = verify(find("valid"), &anchors).unwrap();
    let extended = verify(find("extension"), &anchors).unwrap();
    assert!(plain.extensions.is_empty());
    assert_eq!(extended.extensions.len(), 1);
    assert_eq!(extended.extensions[0].0, "db-backup.stoolap");
    // Its content is carried as it is, and the state is the same.
    assert!(
        extended.extensions[0]
            .1
            .windows(7)
            .any(|window| window == b"sk-live")
    );
    assert_eq!(extended.state, plain.state);
    assert_eq!(extended.state.to_bytes(), plain.state.to_bytes());
}

#[test]
fn a_package_behind_the_known_head_is_refused_at_step_3() {
    let vectors = vectors();
    let valid = &vectors.iter().find(|v| v.0 == "valid").unwrap().2;
    let mut anchors = anchors();
    let head = verify(valid, &anchors).unwrap().head;
    anchors.known = Some(head);
    assert!(verify(valid, &anchors).is_ok());
    anchors.known = Some(pas_package_verifier::Head {
        seq: head.seq + 1,
        ..head
    });
    assert_eq!(verify(valid, &anchors).unwrap_err().step, 3);
}

#[test]
fn a_refusal_carries_no_content_of_the_package() {
    let anchors = anchors();
    for (name, outcome, bytes) in vectors() {
        if outcome == "accept" {
            continue;
        }
        let refusal = verify(&bytes, &anchors).unwrap_err().to_string();
        for marker in ["PR-1042", "CC-204", "finance-approver", "sk-live", "PDF"] {
            assert!(!refusal.contains(marker), "{name}: {refusal}");
        }
    }
}
