//! Helpers shared by the unit tests.

use std::{os::unix::fs::PermissionsExt, path::PathBuf};

use tempfile::{tempdir, TempDir};
use tokio::{fs, process::Command};

use crate::pass::PasswordStore;

const RECIPIENT: &str = "pass-secret-service-test@example.invalid";

pub(crate) struct MockGpgHome {
    temp_dir: TempDir,
    path: PathBuf,
}

impl MockGpgHome {
    pub(crate) async fn new() -> Self {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("gnupg");
        fs::create_dir(&path).await.unwrap();
        fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .await
            .unwrap();

        let output = Command::new("gpg")
            .arg("--batch")
            .arg("--homedir")
            .arg(&path)
            .args([
                "--passphrase",
                "",
                "--quick-generate-key",
                RECIPIENT,
                "rsa2048",
                "encr",
                "0",
            ])
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "failed to create test GPG key: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        Self { temp_dir, path }
    }

    /// A password store in a temporary directory, encrypting to the test key.
    pub(crate) async fn password_store(&self) -> PasswordStore {
        let directory = self.temp_dir.path().join("password-store");
        fs::create_dir(&directory).await.unwrap();
        fs::write(directory.join(".gpg-id"), RECIPIENT)
            .await
            .unwrap();

        PasswordStore::for_test(directory, &self.path)
    }
}

impl Drop for MockGpgHome {
    fn drop(&mut self) {
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(&self.path)
            .args(["--kill", "gpg-agent"])
            .status();
    }
}
