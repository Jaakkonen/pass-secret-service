use std::{
    collections::{HashMap, HashSet},
    env, fmt,
    fs::{FileType, Metadata},
    io::{self, ErrorKind},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::{
    fs::{
        metadata, read_dir, read_to_string, remove_dir_all, remove_file, DirBuilder, File,
        OpenOptions,
    },
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

#[cfg(test)]
thread_local! {
    /// gpg decryptions started on this thread, so tests can count them.
    static GPG_DECRYPTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Added to `boottime()`, so tests can pretend time passed while suspended.
    static CLOCK_OFFSET: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
}

/// How often an expiry timer checks the clock. Timers do not run while the
/// machine is suspended, so after a resume an expired secret is dropped
/// within this time.
const EXPIRY_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Time since boot, including time spent suspended (unlike `Instant`), so a
/// cache TTL also runs out while the machine sleeps.
fn boottime() -> Duration {
    #[cfg(target_os = "linux")]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    #[cfg(not(target_os = "linux"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid timespec to write to.
    let result = unsafe { libc::clock_gettime(CLOCK, &mut now) };
    assert_eq!(result, 0, "clock_gettime failed");
    let now = Duration::new(now.tv_sec as u64, now.tv_nsec as u32);

    #[cfg(test)]
    let now = now + CLOCK_OFFSET.with(|offset| offset.get());
    now
}

/// Identifies the contents of a secret file, to notice when it is replaced or
/// edited, including by `pass` or `git` outside this service.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl From<&Metadata> for FileIdentity {
    fn from(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

struct CachedSecret {
    /// Tells this entry apart from a later one for the same item.
    id: u64,
    /// Overwritten with zeros when the entry is dropped
    secret: Zeroizing<Vec<u8>>,
    file: FileIdentity,
    /// `boottime()` when it was decrypted
    decrypted_at: Duration,
}

/// Decrypted secrets kept in memory for `--secret-cache-ttl`.
struct SecretCache {
    ttl: Duration,
    /// Bumped whenever entries are dropped, so a decryption that started
    /// before then does not add the old value back. One counter for all
    /// items keeps this simple; a change to one item only costs other
    /// in-flight reads their cache entry, not correctness.
    generation: u64,
    entries: HashMap<PathBuf, CachedSecret>,
    next_id: u64,
}

impl SecretCache {
    /// The live entry for `path` with the given `id`, if any.
    fn entry(&self, path: &Path, id: u64) -> Option<&CachedSecret> {
        self.entries.get(path).filter(|entry| entry.id == id)
    }

    /// How long `entry` may still be served.
    fn time_left(&self, entry: &CachedSecret) -> Duration {
        let age = boottime().saturating_sub(entry.decrypted_at);
        self.ttl.saturating_sub(age)
    }

    fn forget(&mut self, mut is_affected: impl FnMut(&Path) -> bool) {
        self.generation += 1;
        self.entries.retain(|path, _| !is_affected(path));
    }
}

pub struct PasswordStore {
    pub directory: PathBuf,
    gpg_opts: Option<String>,
    file_mode: u32,
    dir_mode: u32,
    secret_cache: Option<Arc<Mutex<SecretCache>>>,
}

// Not derived: the cache holds plaintext secrets.
impl fmt::Debug for PasswordStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordStore")
            .field("directory", &self.directory)
            .field("gpg_opts", &self.gpg_opts)
            .field("file_mode", &self.file_mode)
            .field("dir_mode", &self.dir_mode)
            .finish_non_exhaustive()
    }
}

impl PasswordStore {
    #[cfg(test)]
    pub(crate) fn for_test(directory: PathBuf, gpg_home: &Path) -> Self {
        Self {
            directory,
            gpg_opts: Some(format!("--homedir={}", gpg_home.display())),
            file_mode: 0o600,
            dir_mode: 0o700,
            secret_cache: None,
        }
    }

    /// Initialize this PasswordStore instance from env vars
    pub fn from_env(password_store_dir: Option<PathBuf>) -> Result<Self> {
        let mut env: HashMap<String, String> = env::vars().collect();

        // Either ~/.password-store or $PASSWORD_STORE_DIR
        let directory = password_store_dir.unwrap_or_else(|| {
            env.get("PASSWORD_STORE_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    let home = Path::new(env.get("HOME").expect("$HOME must be set"));
                    home.join(".password-store")
                })
        });

        let gpg_opts = env.remove("PASSWORD_STORE_GPG_OPTS");

        let umask = env
            .get("PASSWORD_STORE_UMASK")
            .and_then(|s| u32::from_str_radix(s, 8).ok())
            .unwrap_or(0o077);

        // lower 3 octal digits
        let dir_mode = !umask & 0o777;
        // lower 3 digits without execute bit
        let file_mode = !(umask | 0o111) & 0o777;

        Ok(Self {
            directory,
            gpg_opts,
            dir_mode,
            file_mode,
            secret_cache: None,
        })
    }

    /// Keep decrypted secrets in memory for `ttl` after decrypting them, so
    /// repeated reads of the same item skip gpg.
    pub fn cache_secrets_for(&mut self, ttl: Duration) {
        self.secret_cache = Some(Arc::new(Mutex::new(SecretCache {
            ttl,
            generation: 0,
            entries: HashMap::new(),
            next_id: 0,
        })));
    }

    fn lock_cache(cache: &Mutex<SecretCache>) -> MutexGuard<'_, SecretCache> {
        // Never held across an await, and every change leaves the cache
        // consistent, so ignore poisoning.
        cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drop the cached secrets for which `is_affected` returns true.
    fn forget_cached(&self, is_affected: impl FnMut(&Path) -> bool) {
        if let Some(cache) = &self.secret_cache {
            Self::lock_cache(cache).forget(is_affected);
        }
    }

    /// Drop every cached secret.
    pub fn clear_secret_cache(&self) {
        self.forget_cached(|_| true);
    }

    fn get_full_secret_path(&self, path: impl AsRef<Path>) -> PathBuf {
        let mut path = self.directory.join(path);

        // add .gpg to the end if necessary
        if !path.ends_with(".gpg") {
            let os_str = path.as_mut_os_string();
            os_str.push(".gpg");
        };

        path
    }

    fn make_gpg_process(&self) -> Command {
        let mut command = Command::new("gpg");

        // apply the gpg opts
        if let Some(opts) = &self.gpg_opts {
            command.args(opts.split_ascii_whitespace());
        }

        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        command
    }

    /// Read a single password at the given path
    pub async fn read_password(&self, path: impl AsRef<Path>, can_prompt: bool) -> Result<Vec<u8>> {
        let full_path = self.get_full_secret_path(path);
        let Some(cache) = &self.secret_cache else {
            return Ok(self.decrypt_password(&full_path, can_prompt).await?.0);
        };

        let (cached, generation) = {
            let cache = Self::lock_cache(cache);
            let cached = cache
                .entries
                .get(&full_path)
                .filter(|entry| !cache.time_left(entry).is_zero())
                .map(|entry| (entry.secret.clone(), entry.file, entry.id));
            (cached, cache.generation)
        };
        if let Some((secret, file, id)) = cached {
            match metadata(&full_path).await {
                // Dropped meanwhile, for example by a Lock call: decrypt again.
                Ok(m)
                    if FileIdentity::from(&m) == file
                        && Self::lock_cache(cache).entry(&full_path, id).is_some() =>
                {
                    return Ok(secret.to_vec())
                }
                // Changed or removed since it was decrypted. The identity
                // check already keeps the old value from being served, so
                // drop just this entry and let the decryption below be
                // cached.
                _ => {
                    let mut cache = Self::lock_cache(cache);
                    if cache.entry(&full_path, id).is_some() {
                        cache.entries.remove(&full_path);
                    }
                }
            }
        }

        let (secret, file) = self.decrypt_password(&full_path, can_prompt).await?;

        let decrypted_at = boottime();
        let mut locked = Self::lock_cache(cache);
        // Something may have dropped entries while gpg ran, so this
        // value may already be outdated.
        if locked.generation == generation {
            let id = locked.next_id;
            locked.next_id += 1;
            locked.entries.insert(
                full_path.clone(),
                CachedSecret {
                    id,
                    secret: Zeroizing::new(secret.clone()),
                    file,
                    decrypted_at,
                },
            );
            let cache = Arc::clone(cache);
            tokio::spawn(async move {
                loop {
                    let time_left = {
                        let mut cache = Self::lock_cache(&cache);
                        // replaced or dropped already
                        let Some(entry) = cache.entry(&full_path, id) else {
                            return;
                        };
                        let time_left = cache.time_left(entry);
                        if time_left.is_zero() {
                            cache.entries.remove(&full_path);
                            return;
                        }
                        time_left
                    };
                    tokio::time::sleep(time_left.min(EXPIRY_CHECK_INTERVAL)).await;
                }
            });
        }
        Ok(secret)
    }

    /// Decrypt the secret file at `full_path`, also returning the identity of
    /// the file the bytes were read from.
    async fn decrypt_password(
        &self,
        full_path: &Path,
        can_prompt: bool,
    ) -> Result<(Vec<u8>, FileIdentity)> {
        #[cfg(test)]
        GPG_DECRYPTIONS.with(|count| count.set(count.get() + 1));

        let mut file = File::open(full_path).await?;
        let identity = FileIdentity::from(&file.metadata().await?);
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).await?;

        let mut command = self.make_gpg_process();

        if !can_prompt {
            // don't activate pinentry if we can't prompt
            command.arg("--pinentry-mode=error");
        }

        command.arg("--decrypt").arg("-");

        let mut process = command.spawn()?;

        let mut stdin = process.stdin.take().expect("child has stdin");

        tokio::task::spawn(async move { stdin.write_all(&contents).await });

        let output = process.wait_with_output().await?;
        if output.status.success() {
            // gpg decrypted successfully
            Ok((output.stdout, identity))
        } else {
            Err(Error::GpgError(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ))
        }
    }

    /// Look for a `.gpg-id` file starting from `dir` up to `self.directory`.
    ///
    /// Some tools, like `gopass` may encrypt a file for multiple recipients and thus contain
    /// multiple IDs in the `.gpg-id` file.
    async fn get_gpg_ids(&self, dir: impl AsRef<Path>) -> Result<Vec<String>> {
        for component in dir.as_ref().ancestors() {
            let gpg_id_path = component.join(".gpg-id");
            match read_to_string(gpg_id_path).await {
                Ok(value) => return Ok(value.trim().lines().map(String::from).collect()),
                // not found, continue
                Err(ref e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => Err(e)?,
            }

            // at the root pass dir
            if component == self.directory {
                break;
            }
        }
        // we couldn't find a gpg key
        return Err(Error::NotInitialized);
    }

    async fn ensure_dirs(&self, dir: impl AsRef<Path>) -> Result {
        // create this dir
        Ok(DirBuilder::new()
            .recursive(true)
            .mode(self.dir_mode)
            .create(dir)
            .await?)
    }

    /// write a single password
    pub async fn write_password(&self, path: impl AsRef<Path>, value: Vec<u8>) -> Result {
        let full_path = self.get_full_secret_path(path);
        // Drop the old value now, and again once the file is replaced, so a
        // read that started in between does not cache the old value.
        self.forget_cached(|path| path == full_path);
        let result = self.encrypt_password(&full_path, value).await;
        self.forget_cached(|path| path == full_path);
        result
    }

    async fn encrypt_password(&self, full_path: &Path, value: Vec<u8>) -> Result {
        let dir = full_path.parent().expect("path is a file");

        self.ensure_dirs(dir).await?;

        let gpg_ids = self.get_gpg_ids(dir).await?;

        let mut process = self
            .make_gpg_process()
            .arg("--encrypt")
            .args(
                gpg_ids
                    .into_iter()
                    .map(|recipient| format!("--recipient={recipient}")),
            )
            .arg("-")
            .spawn()?;

        let mut stdin = process.stdin.take().expect("child has stdin");

        tokio::task::spawn(async move { stdin.write_all(&value).await });

        let output = process.wait_with_output().await?;
        if output.status.success() {
            // encryption successful

            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(self.file_mode)
                .open(full_path)
                .await?;

            file.write_all(&output.stdout).await?;
            // tokio finishes the write in the background; wait for it so a
            // read right after this returns sees the whole file.
            file.flush().await?;

            Ok(())
        } else {
            Err(Error::GpgError(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ))
        }
    }

    pub async fn delete_password(&self, path: impl AsRef<Path>) -> Result {
        let full_path = self.get_full_secret_path(path);
        // As in write_password: before, and again once the file is gone.
        self.forget_cached(|path| path == full_path);
        let result = remove_file(&full_path).await;
        self.forget_cached(|path| path == full_path);
        match result {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /****** Some useful FS utilities ******/

    /// list the file and directories inside a parent directory
    pub async fn list_items(&self, dir: impl AsRef<Path>) -> Result<Vec<(FileType, String)>> {
        let dir = self.directory.join(dir);
        self.ensure_dirs(&dir).await?;

        let mut dir_items = read_dir(dir).await?;

        let mut items = vec![];

        while let Some(item) = dir_items.next_entry().await? {
            let file_type = item.file_type().await?;
            let name = item.file_name().to_string_lossy().into_owned();
            items.push((file_type, name));
        }

        Ok(items)
    }

    /// open a file for writing
    pub async fn open_file(&self, file_path: impl AsRef<Path>) -> Result<File> {
        let path = self.directory.join(file_path);
        self.ensure_dirs(path.parent().expect("path is not a file"))
            .await?;

        Ok(OpenOptions::new()
            .write(true)
            .create(true)
            .read(true)
            .mode(self.file_mode)
            .open(path)
            .await?)
    }

    /// get metadata on a file
    pub async fn stat_file(&self, file_path: impl AsRef<Path>) -> Result<Metadata> {
        let path = self.directory.join(file_path);
        self.ensure_dirs(path.parent().expect("path is not a file"))
            .await?;

        Ok(metadata(path).await?)
    }

    /// make a dir and all its parents
    pub async fn make_dir(&self, dir: impl AsRef<Path>) -> Result {
        self.ensure_dirs(self.directory.join(dir)).await
    }

    /// recursively remove a dir
    pub async fn remove_dir(&self, dir: impl AsRef<Path>) -> Result {
        let dir = self.directory.join(dir);
        // As in delete_password, for every item under the directory.
        self.forget_cached(|path| path.starts_with(&dir));
        let result = remove_dir_all(&dir).await;
        self.forget_cached(|path| path.starts_with(&dir));
        Ok(result?)
    }

    /// make gpg-agent forget the cached password for the keys associated with the given collections
    pub async fn gpg_forget_cached_password(
        &self,
        collection_dirs: HashSet<impl AsRef<Path>>,
    ) -> Result {
        let result = self.forget_cached_password(collection_dirs).await;
        // A read that ran while gpg-agent still had the password must not
        // stay cached. The caller clears the cache before, too.
        self.clear_secret_cache();
        result
    }

    async fn forget_cached_password(&self, collection_dirs: HashSet<impl AsRef<Path>>) -> Result {
        // all unique GPG key ids to clear cache for
        let mut gpg_ids = HashSet::new();

        for dir in collection_dirs {
            gpg_ids.extend(self.get_gpg_ids(self.directory.join(dir)).await?);
        }

        // get the keygrip for each key
        let gpg_result = self
            .make_gpg_process()
            .arg("--batch")
            .arg("--with-colons")
            .arg("--with-keygrip")
            .arg("--list-key")
            .args(gpg_ids)
            .output()
            .await?;

        // return any errors that occurred
        if !gpg_result.status.success() {
            return Err(Error::GpgError(
                String::from_utf8_lossy(&gpg_result.stderr).into_owned(),
            ));
        }

        let gpg_out =
            String::from_utf8(gpg_result.stdout).expect("gpg colon output is valid UTF-8");

        let mut gpg_line_iter = gpg_out.trim().lines().map(|line| line.split(':'));

        loop {
            // find the (sub)key for encryption
            if gpg_line_iter
                .position(|mut line| {
                    // Field 1: type (index 0)
                    let Some(key_type) = line.nth(0) else {
                        return false;
                    };

                    // public key or subkey
                    if key_type != "pub" && key_type != "sub" {
                        return false;
                    }

                    // Field 12: capabilities (index 11, 10 after type is consumed)
                    let Some(caps) = line.nth(10) else {
                        return false;
                    };

                    // pubkey or subkey that has the 'e' (encryption) capability
                    caps.contains('e')
                })
                .is_none()
            {
                // no more keys with encryption capability found - break
                break;
            }

            // look for the following keygrip
            let Some(keygrip) = gpg_line_iter.find_map(|mut line| {
                let Some(item_type) = line.nth(0) else {
                    return None;
                };

                // keygrip
                if item_type != "grp" {
                    return None;
                }

                // Field 10: keygrip (user id) (index 9, 8 after type is consumed)
                let Some(keygrip) = line.nth(8) else {
                    return None;
                };

                Some(keygrip)
            }) else {
                return Err(Error::GpgError("no keygrip found".into()));
            };

            // make gpg agent forget the passphrase for this key
            let gpg_agent_command = format!("clear_passphrase --mode=normal {}", keygrip);
            let gpg_agent_result = Command::new("gpg-connect-agent")
                .arg(gpg_agent_command)
                .arg("/bye")
                .output()
                .await?;

            if !gpg_agent_result.status.success() {
                return Err(Error::GpgError(
                    String::from_utf8_lossy(&gpg_agent_result.stderr).into_owned(),
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;

    use super::*;
    use crate::test_utils::MockGpgHome;

    const TTL: Duration = Duration::from_secs(60);

    /// A password store holding `item` with the value `secret value`.
    async fn store_with_item(gpg_home: &MockGpgHome, cache: bool) -> PasswordStore {
        let mut pass = gpg_home.password_store().await;
        if cache {
            pass.cache_secrets_for(TTL);
        }
        pass.write_password("item", b"secret value".to_vec())
            .await
            .unwrap();
        pass
    }

    /// gpg decryptions started by this test so far.
    fn gpg_decryptions() -> usize {
        GPG_DECRYPTIONS.with(|count| count.get())
    }

    fn cached_count(pass: &PasswordStore) -> usize {
        PasswordStore::lock_cache(pass.secret_cache.as_ref().unwrap())
            .entries
            .len()
    }

    async fn read(pass: &PasswordStore, name: &str) -> Result<Vec<u8>> {
        pass.read_password(name, false).await
    }

    #[tokio::test]
    async fn reads_decrypt_every_time_by_default() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, false).await;

        for _ in 0..2 {
            assert_eq!(read(&pass, "item").await.unwrap(), b"secret value");
        }
        assert_eq!(gpg_decryptions(), 2);
    }

    #[tokio::test]
    async fn cached_reads_skip_gpg() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;

        for _ in 0..3 {
            assert_eq!(read(&pass, "item").await.unwrap(), b"secret value");
        }
        assert_eq!(gpg_decryptions(), 1);
    }

    /// Let `duration` pass on the boot clock only, as during a suspend.
    fn suspend_for(duration: Duration) {
        CLOCK_OFFSET.with(|offset| offset.set(offset.get() + duration));
    }

    #[tokio::test]
    async fn expired_secret_is_decrypted_again() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;

        read(&pass, "item").await.unwrap();
        suspend_for(TTL / 2);
        read(&pass, "item").await.unwrap();
        assert_eq!(gpg_decryptions(), 1);

        // Reading did not extend the time.
        suspend_for(TTL / 2);
        read(&pass, "item").await.unwrap();
        assert_eq!(gpg_decryptions(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_secret_is_dropped_without_a_read() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;

        read(&pass, "item").await.unwrap();
        suspend_for(TTL);
        assert_eq!(cached_count(&pass), 1);

        // The timer notices at its next check.
        tokio::time::advance(EXPIRY_CHECK_INTERVAL).await;
        tokio::task::yield_now().await;
        assert_eq!(cached_count(&pass), 0);
    }

    #[tokio::test]
    async fn huge_ttl_never_expires() {
        let gpg_home = MockGpgHome::new().await;
        let mut pass = store_with_item(&gpg_home, false).await;
        pass.cache_secrets_for(Duration::MAX);

        for _ in 0..2 {
            assert_eq!(read(&pass, "item").await.unwrap(), b"secret value");
        }
        assert_eq!(gpg_decryptions(), 1);
    }

    #[tokio::test]
    async fn write_replaces_the_cached_secret() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;

        read(&pass, "item").await.unwrap();
        pass.write_password("item", b"new value".to_vec())
            .await
            .unwrap();
        assert_eq!(read(&pass, "item").await.unwrap(), b"new value");
    }

    #[tokio::test]
    async fn delete_drops_the_cached_secret() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;

        read(&pass, "item").await.unwrap();
        pass.delete_password("item").await.unwrap();
        assert_eq!(cached_count(&pass), 0);
        assert!(read(&pass, "item").await.is_err());
    }

    #[tokio::test]
    async fn removing_a_directory_drops_its_cached_secrets() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;
        pass.write_password("collection/item", b"in collection".to_vec())
            .await
            .unwrap();

        read(&pass, "item").await.unwrap();
        read(&pass, "collection/item").await.unwrap();
        pass.remove_dir("collection").await.unwrap();
        assert_eq!(cached_count(&pass), 1);
        assert!(read(&pass, "collection/item").await.is_err());
    }

    #[tokio::test]
    async fn clearing_drops_every_cached_secret() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;

        read(&pass, "item").await.unwrap();
        pass.clear_secret_cache();
        read(&pass, "item").await.unwrap();
        assert_eq!(gpg_decryptions(), 2);
    }

    #[tokio::test]
    async fn notices_files_changed_outside_the_service() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;
        pass.write_password("other", b"other value".to_vec())
            .await
            .unwrap();

        read(&pass, "item").await.unwrap();
        // like `pass edit` or `git pull`
        std::fs::copy(
            pass.get_full_secret_path("other"),
            pass.get_full_secret_path("item"),
        )
        .unwrap();
        assert_eq!(read(&pass, "item").await.unwrap(), b"other value");
        // and the new value is cached
        assert_eq!(read(&pass, "item").await.unwrap(), b"other value");
        assert_eq!(gpg_decryptions(), 2);

        // like `pass rm`
        std::fs::remove_file(pass.get_full_secret_path("item")).unwrap();
        assert!(read(&pass, "item").await.is_err());
        assert!(
            !PasswordStore::lock_cache(pass.secret_cache.as_ref().unwrap())
                .entries
                .contains_key(&pass.get_full_secret_path("item"))
        );
    }

    #[tokio::test]
    async fn failed_decryptions_are_not_cached() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;
        std::fs::write(pass.get_full_secret_path("broken"), b"not gpg").unwrap();

        assert!(read(&pass, "broken").await.is_err());
        assert_eq!(cached_count(&pass), 0);
    }

    #[tokio::test]
    async fn decryption_started_before_a_change_is_not_cached() {
        let gpg_home = MockGpgHome::new().await;
        let pass = store_with_item(&gpg_home, true).await;

        let mut reading = Box::pin(read(&pass, "item"));
        assert!((&mut reading).now_or_never().is_none());
        // what write_password does while this read runs gpg on the old file
        let path = pass.get_full_secret_path("item");
        pass.forget_cached(|p| p == path);

        assert_eq!(reading.await.unwrap(), b"secret value");
        assert_eq!(cached_count(&pass), 0);
    }
}
