use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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
            "bincore-server-cli-{label}-{}-{unique}-{nanos}",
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

fn run(directory: &TestDirectory, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bincored"))
        .args(arguments)
        .current_dir(&directory.0)
        .output()
        .unwrap()
}

#[test]
fn version_help_and_deep_config_preflight_are_available() {
    let directory = TestDirectory::new("preflight");
    let version = run(&directory, &["--version"]);
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout)
        .contains(bincore_proto::VERSION));
    let help = run(&directory, &["--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("bincored check"));

    fs::write(
        directory.0.join("server.conf"),
        "[bincore]\nformat = 1\n\
         [server]\nlisten = 127.0.0.1:0\n",
    )
    .unwrap();
    let checked = run(&directory, &["check", "--config", "server.conf"]);
    assert!(
        checked.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert!(String::from_utf8_lossy(&checked.stdout).contains("config: ok"));

    fs::write(
        directory.0.join("bad-state.conf"),
        "[bincore]\nformat = 1\n\
         [server]\nlisten = 127.0.0.1:0\n\
         state-file = registry.state\n",
    )
    .unwrap();
    fs::write(directory.0.join("registry.state"), b"corrupt").unwrap();
    let rejected = run(&directory, &["check", "--config", "bad-state.conf"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr)
        .contains("cannot load registry state"));

    fs::write(
        directory.0.join("bad-tls.conf"),
        "[bincore]\nformat = 1\n\
         [server]\nlisten = 127.0.0.1:0\n\
         tls-listen = 127.0.0.1:8443\n\
         tls-cert-file = missing-cert.pem\n\
         tls-key-file = missing-key.pem\n",
    )
    .unwrap();
    let tls_rejected = run(&directory, &["check", "--config", "bad-tls.conf"]);
    assert!(!tls_rejected.status.success());
    assert!(String::from_utf8_lossy(&tls_rejected.stderr)
        .contains("cannot load TLS identity"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../bincore-client/tests/fixtures");
        fs::copy(fixtures.join("tls-test-cert.pem"), directory.0.join("cert.pem"))
            .unwrap();
        fs::copy(fixtures.join("tls-test-key.pem"), directory.0.join("key.pem"))
            .unwrap();
        fs::set_permissions(
            directory.0.join("key.pem"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        fs::write(
            directory.0.join("unsafe-tls-key.conf"),
            "[bincore]\nformat = 1\n\
             [server]\nlisten = 127.0.0.1:0\n\
             tls-listen = 127.0.0.1:8443\n\
             tls-cert-file = cert.pem\n\
             tls-key-file = key.pem\n",
        )
        .unwrap();
        let insecure = run(&directory, &["check", "--config", "unsafe-tls-key.conf"]);
        assert!(!insecure.status.success());
        let stderr = String::from_utf8_lossy(&insecure.stderr);
        assert!(stderr.contains("unsafe TLS private key"), "{stderr}");
        assert!(stderr.contains("insecure permissions"), "{stderr}");

        fs::set_permissions(
            directory.0.join("key.pem"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let hardened = run(&directory, &["check", "--config", "unsafe-tls-key.conf"]);
        assert!(
            hardened.status.success(),
            "hardened TLS key was rejected: {}",
            String::from_utf8_lossy(&hardened.stderr)
        );
    }

    #[cfg(windows)]
    {
        let install = run(
            &directory,
            &[
                "service-install",
                "--replace",
                "--config",
                "bad-state.conf",
                "--name",
                "BinCorePreflightTest",
            ],
        );
        assert!(!install.status.success());
        let stderr = String::from_utf8_lossy(&install.stderr);
        assert!(
            stderr.contains("cannot load registry state"),
            "service preflight did not reject corrupt state: {stderr}"
        );
        assert!(!stderr.contains("administrator privileges"));
    }
}
