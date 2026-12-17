use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bincore_config::generate_secret_file;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let unique = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "bincore-cli-{label}-{}-{unique}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_config(directory: &TestDirectory) {
    generate_secret_file(&directory.0.join("identity.key")).unwrap();
    generate_secret_file(&directory.0.join("network.key")).unwrap();
    fs::write(
        directory.0.join("client.conf"),
        "[bincore]\nformat = 1\n\
         [interface]\nidentity-file = identity.key\n\
         network-file = network.key\n\
         virtual-ip = 10.144.0.9\n\
         listen = 127.0.0.1:0\n",
    )
    .unwrap();
}

#[test]
fn check_and_windows_service_preflight_reject_invalid_secret_files() {
    let directory = TestDirectory::new("preflight");
    write_config(&directory);

    let valid = Command::new(env!("CARGO_BIN_EXE_bincore"))
        .args(["check", "--config", "client.conf"])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(
        valid.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&valid.stderr)
    );
    assert!(String::from_utf8_lossy(&valid.stdout).contains("config: ok"));

    fs::write(directory.0.join("network.key"), b"invalid").unwrap();
    let invalid = Command::new(env!("CARGO_BIN_EXE_bincore"))
        .args(["check", "--config", "client.conf"])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    assert!(
        String::from_utf8_lossy(&invalid.stderr).contains("network.key"),
        "unexpected error: {}",
        String::from_utf8_lossy(&invalid.stderr)
    );

    #[cfg(windows)]
    {
        let install = Command::new(env!("CARGO_BIN_EXE_bincore"))
            .args([
                "service-install",
                "--replace",
                "--config",
                "client.conf",
                "--name",
                "BinCorePreflightTest",
            ])
            .current_dir(&directory.0)
            .output()
            .unwrap();
        assert!(!install.status.success());
        let stderr = String::from_utf8_lossy(&install.stderr);
        assert!(
            stderr.contains("network.key"),
            "service preflight did not reject invalid config: {stderr}"
        );
        assert!(!stderr.contains("administrator privileges"));
    }
}

#[test]
fn wireguard_key_commands_and_check_report_gateway_configuration() {
    let directory = TestDirectory::new("wireguard-cli");
    write_config(&directory);
    let server_key = directory.0.join("wireguard.key");
    let client_key = directory.0.join("client.key");

    let generated = Command::new(env!("CARGO_BIN_EXE_bincore"))
        .args([
            "wireguard-keygen",
            "--output",
            server_key.to_str().unwrap(),
        ])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "wireguard-keygen failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let generated_text = String::from_utf8_lossy(&generated.stdout);
    let public_key = generated_text
        .lines()
        .find_map(|line| line.strip_prefix("public-key: "))
        .expect("wireguard-keygen did not print a public key")
        .to_string();
    assert_eq!(public_key.len(), 44);
    assert!(public_key.ends_with('='));

    let duplicate = Command::new(env!("CARGO_BIN_EXE_bincore"))
        .args([
            "wireguard-keygen",
            "--output",
            server_key.to_str().unwrap(),
        ])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(!duplicate.status.success());

    let derived = Command::new(env!("CARGO_BIN_EXE_bincore"))
        .args([
            "wireguard-pubkey",
            "--private-key",
            server_key.to_str().unwrap(),
        ])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(derived.status.success());
    assert_eq!(
        String::from_utf8_lossy(&derived.stdout).trim(),
        public_key
    );

    let generated_client = Command::new(env!("CARGO_BIN_EXE_bincore"))
        .args([
            "wireguard-keygen",
            "--output",
            client_key.to_str().unwrap(),
        ])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(generated_client.status.success());
    let client_public = String::from_utf8_lossy(&generated_client.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("public-key: "))
        .expect("client public key is missing")
        .to_string();
    let config = format!(
        "[bincore]\nformat = 1\n\
         [interface]\nidentity-file = identity.key\n\
         network-file = network.key\n\
         virtual-ip = 10.144.0.9\n\
         listen = 127.0.0.1:0\n\
         [wireguard]\nlisten = 127.0.0.1:51821\n\
         private-key-file = wireguard.key\n\
         [wireguard.peer.laptop]\npublic-key = {client_public}\n\
         allowed-ips = 10.200.0.2/32\n"
    );
    fs::write(directory.0.join("wireguard.conf"), &config).unwrap();
    let checked = Command::new(env!("CARGO_BIN_EXE_bincore"))
        .args(["check", "--config", "wireguard.conf"])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let checked_text = String::from_utf8_lossy(&checked.stdout);
    assert!(checked_text.contains("wireguard-listen: 127.0.0.1:51821"));
    assert!(checked_text.contains(&format!(
        "wireguard-public-key: {public_key}"
    )));
    assert!(checked_text.contains("wireguard-peers: 1"));

    let service = config.replacen(
        "identity-file = identity.key",
        "mode = service\nidentity-file = identity.key",
        1,
    );
    fs::write(directory.0.join("service.conf"), service).unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_bincore"))
        .args(["check", "--config", "service.conf"])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr)
        .contains("cannot accept WireGuard peers"));
}
