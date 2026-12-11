//! Local-first persistence for `sacx` in a SQLCipher (AES-256) vault.
//!
//! The schema is deliberately minimal. A message is
//! `(id, peer_fingerprint, sender, body)` and a contact is
//! `(fingerprint, alias, verified)`. There are no timestamps, addresses or logs.
//!
//! All public methods are `async` and run SQLite on Tokio's blocking pool.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("could not unlock the vault: wrong key, or the file is not a sacx vault")]
    Unlock,
    #[error("this build lacks SQLCipher; refusing to write an unencrypted database")]
    NotEncrypted,
    #[error("vault file I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("the database lock was poisoned")]
    Poisoned,
    #[error("a background database task failed")]
    Task,
}

/// Who wrote a stored message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    Me,
    Peer,
}

impl Sender {
    fn to_sql(self) -> i64 {
        match self {
            Self::Me => 0,
            Self::Peer => 1,
        }
    }

    fn from_sql(value: i64) -> Self {
        // The column has a CHECK constraint, so anything but 0 is a peer.
        if value == 0 { Self::Me } else { Self::Peer }
    }
}

/// One persisted chat message. The body is wiped from memory on drop.
pub struct StoredMessage {
    pub id: i64,
    pub peer_fingerprint: String,
    pub sender: Sender,
    pub body: Zeroizing<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub fingerprint: String,
    pub alias: String,
    pub verified: bool,
}

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS messages (
        id               INTEGER PRIMARY KEY,
        peer_fingerprint TEXT    NOT NULL,
        sender           INTEGER NOT NULL CHECK (sender IN (0, 1)),
        body             TEXT    NOT NULL
    );
    CREATE INDEX IF NOT EXISTS messages_by_peer ON messages (peer_fingerprint, id);
    CREATE TABLE IF NOT EXISTS contacts (
        fingerprint TEXT    PRIMARY KEY,
        alias       TEXT    NOT NULL,
        verified    INTEGER NOT NULL CHECK (verified IN (0, 1))
    );
";

/// Handle to the encrypted database. Cheap to clone.
#[derive(Clone)]
pub struct Vault {
    connection: Arc<Mutex<Connection>>,
}

impl Vault {
    /// Opens or creates the vault at `path` with a 256-bit raw key.
    pub async fn open(path: &Path, key: Zeroizing<[u8; 32]>) -> Result<Self, StorageError> {
        let path = path.to_path_buf();
        let connection = tokio::task::spawn_blocking(move || open_connection(&path, &key))
            .await
            .map_err(|_| StorageError::Task)??;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    async fn run<T, F>(&self, operation: F) -> Result<T, StorageError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, StorageError> + Send + 'static,
    {
        let connection = Arc::clone(&self.connection);
        tokio::task::spawn_blocking(move || {
            let guard = connection.lock().map_err(|_| StorageError::Poisoned)?;
            operation(&guard)
        })
        .await
        .map_err(|_| StorageError::Task)?
    }

    /// Stores a message and returns its id.
    pub async fn save_message(
        &self,
        peer_fingerprint: &str,
        sender: Sender,
        body: &str,
    ) -> Result<i64, StorageError> {
        let peer = peer_fingerprint.to_owned();
        let body = Zeroizing::new(body.to_owned());
        self.run(move |db| {
            db.execute(
                "INSERT INTO messages (peer_fingerprint, sender, body) VALUES (?1, ?2, ?3)",
                params![peer, sender.to_sql(), body.as_str()],
            )?;
            Ok(db.last_insert_rowid())
        })
        .await
    }

    /// Returns the newest `limit` messages for a peer, oldest first.
    pub async fn load_history(
        &self,
        peer_fingerprint: &str,
        limit: u32,
    ) -> Result<Vec<StoredMessage>, StorageError> {
        let peer = peer_fingerprint.to_owned();
        self.run(move |db| {
            let mut statement = db.prepare(
                "SELECT id, peer_fingerprint, sender, body FROM messages
                 WHERE peer_fingerprint = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let mut messages = statement
                .query_map(params![peer, limit], read_message)?
                .collect::<Result<Vec<_>, _>>()?;
            messages.reverse();
            Ok(messages)
        })
        .await
    }

    /// Deletes every message for every peer and compacts the file.
    /// Contacts are kept. Returns the number of messages removed.
    pub async fn wipe_all_messages(&self) -> Result<usize, StorageError> {
        self.run(|db| {
            let removed = db.execute("DELETE FROM messages", [])?;
            // `secure_delete` has already zeroed the rows; VACUUM drops the
            // freed pages so the file no longer reflects how much there was.
            db.execute_batch("VACUUM")?;
            Ok(removed)
        })
        .await
    }

    /// Inserts or updates a contact.
    pub async fn save_contact(
        &self,
        fingerprint: &str,
        alias: &str,
        verified: bool,
    ) -> Result<(), StorageError> {
        let fingerprint = fingerprint.to_owned();
        let alias = alias.to_owned();
        self.run(move |db| {
            db.execute(
                "INSERT INTO contacts (fingerprint, alias, verified) VALUES (?1, ?2, ?3)
                 ON CONFLICT (fingerprint) DO UPDATE SET alias = ?2, verified = ?3",
                params![fingerprint, alias, verified],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn get_contact(&self, fingerprint: &str) -> Result<Option<Contact>, StorageError> {
        let fingerprint = fingerprint.to_owned();
        self.run(move |db| {
            Ok(db
                .query_row(
                    "SELECT fingerprint, alias, verified FROM contacts WHERE fingerprint = ?1",
                    params![fingerprint],
                    |row| {
                        Ok(Contact {
                            fingerprint: row.get(0)?,
                            alias: row.get(1)?,
                            verified: row.get(2)?,
                        })
                    },
                )
                .optional()?)
        })
        .await
    }

    pub async fn get_contact_alias(
        &self,
        fingerprint: &str,
    ) -> Result<Option<String>, StorageError> {
        Ok(self.get_contact(fingerprint).await?.map(|c| c.alias))
    }

    /// Fingerprints already saved under `alias`. Used to warn when a familiar
    /// name turns up with a different key.
    pub async fn fingerprints_for_alias(&self, alias: &str) -> Result<Vec<String>, StorageError> {
        let alias = alias.to_owned();
        self.run(move |db| {
            let mut statement = db.prepare("SELECT fingerprint FROM contacts WHERE alias = ?1")?;
            let found = statement
                .query_map(params![alias], |row| row.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(found)
        })
        .await
    }
}

fn read_message(row: &Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        id: row.get(0)?,
        peer_fingerprint: row.get(1)?,
        sender: Sender::from_sql(row.get(2)?),
        body: Zeroizing::new(row.get(3)?),
    })
}

fn open_connection(path: &Path, key: &[u8; 32]) -> Result<Connection, StorageError> {
    create_private(path)?;
    let connection = Connection::open(path)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    // SQLCipher logs to stderr by default, which would corrupt a terminal UI.
    connection.execute_batch("PRAGMA cipher_log_level = NONE;")?;

    // A raw key skips SQLCipher's passphrase KDF; the caller's key is already
    // uniformly random.
    let mut pragma = Zeroizing::new(String::with_capacity(96));
    pragma.push_str("PRAGMA key = \"x'");
    for byte in key {
        write!(pragma, "{byte:02x}").map_err(|_| StorageError::Unlock)?;
    }
    pragma.push_str("'\";");
    connection.execute_batch(&pragma)?;

    // Plain SQLite silently ignores `PRAGMA key`, so prove SQLCipher is there.
    let cipher: Option<String> = connection
        .query_row("PRAGMA cipher_version", [], |row| row.get(0))
        .optional()?;
    if cipher.is_none_or(|version| version.is_empty()) {
        return Err(StorageError::NotEncrypted);
    }
    connection.execute_batch("PRAGMA cipher_memory_security = ON;")?;

    // The first read is where a wrong key shows up.
    connection
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|error| match error.sqlite_error_code() {
            Some(ErrorCode::NotADatabase) => StorageError::Unlock,
            _ => StorageError::Sqlite(error),
        })?;

    connection.execute_batch(
        "PRAGMA secure_delete = ON;
         PRAGMA journal_mode = DELETE;
         PRAGMA temp_store = MEMORY;
         PRAGMA synchronous = FULL;",
    )?;
    connection.execute_batch(SCHEMA)?;
    Ok(connection)
}

/// Makes sure the file exists with owner-only permissions before SQLite
/// opens it. SQLite gives its journal the same mode as the database.
#[cfg(unix)]
fn create_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn create_private(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "a11ce";
    const BOB: &str = "b0b";

    fn key(byte: u8) -> Zeroizing<[u8; 32]> {
        Zeroizing::new([byte; 32])
    }

    async fn new_vault() -> (tempfile::TempDir, std::path::PathBuf, Vault) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let vault = Vault::open(&path, key(1)).await.unwrap();
        (dir, path, vault)
    }

    fn bodies(messages: &[StoredMessage]) -> Vec<&str> {
        messages.iter().map(|m| m.body.as_str()).collect()
    }

    #[tokio::test]
    async fn messages_survive_reopening() {
        let (_dir, path, vault) = new_vault().await;
        vault.save_message(ALICE, Sender::Me, "hi").await.unwrap();
        vault.save_message(ALICE, Sender::Peer, "yo").await.unwrap();
        vault
            .save_message(BOB, Sender::Peer, "other")
            .await
            .unwrap();
        drop(vault);

        let vault = Vault::open(&path, key(1)).await.unwrap();
        let history = vault.load_history(ALICE, 100).await.unwrap();
        assert_eq!(bodies(&history), ["hi", "yo"]);
        assert_eq!(history[0].sender, Sender::Me);
        assert_eq!(history[1].sender, Sender::Peer);
        assert_eq!(history[0].peer_fingerprint, ALICE);
        assert!(history[0].id < history[1].id);
    }

    #[tokio::test]
    async fn history_limit_keeps_the_newest_messages_in_order() {
        let (_dir, _path, vault) = new_vault().await;
        for i in 0..5 {
            vault
                .save_message(ALICE, Sender::Me, &i.to_string())
                .await
                .unwrap();
        }
        let history = vault.load_history(ALICE, 2).await.unwrap();
        assert_eq!(bodies(&history), ["3", "4"]);
    }

    #[tokio::test]
    async fn file_on_disk_is_encrypted() {
        let (_dir, path, vault) = new_vault().await;
        let secret = "a very distinctive secret sentence";
        vault.save_message(ALICE, Sender::Me, secret).await.unwrap();
        drop(vault);

        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.is_empty());
        assert!(!bytes.starts_with(b"SQLite format 3"));
        for needle in [secret.as_bytes(), ALICE.as_bytes(), b"CREATE TABLE"] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        }
        // Without the key it is not a database at all.
        let plain = Connection::open(&path).unwrap();
        assert!(
            plain
                .query_row("SELECT count(*) FROM messages", [], |r| r.get::<_, i64>(0))
                .is_err()
        );
    }

    #[tokio::test]
    async fn wrong_key_is_rejected() {
        let (_dir, path, vault) = new_vault().await;
        drop(vault);
        assert!(matches!(
            Vault::open(&path, key(2)).await,
            Err(StorageError::Unlock)
        ));
    }

    #[tokio::test]
    async fn wipe_removes_all_messages_but_keeps_contacts() {
        let (_dir, path, vault) = new_vault().await;
        vault.save_message(ALICE, Sender::Me, "one").await.unwrap();
        vault.save_message(BOB, Sender::Peer, "two").await.unwrap();
        vault.save_contact(ALICE, "alice", true).await.unwrap();

        assert_eq!(vault.wipe_all_messages().await.unwrap(), 2);
        drop(vault);

        let vault = Vault::open(&path, key(1)).await.unwrap();
        assert!(vault.load_history(ALICE, 100).await.unwrap().is_empty());
        assert!(vault.load_history(BOB, 100).await.unwrap().is_empty());
        assert_eq!(
            vault.get_contact_alias(ALICE).await.unwrap().as_deref(),
            Some("alice")
        );
    }

    #[tokio::test]
    async fn contacts_can_be_saved_and_updated() {
        let (_dir, _path, vault) = new_vault().await;
        assert_eq!(vault.get_contact_alias(ALICE).await.unwrap(), None);
        vault.save_contact(ALICE, "al", false).await.unwrap();
        vault.save_contact(ALICE, "alice", true).await.unwrap();
        assert_eq!(
            vault.get_contact(ALICE).await.unwrap(),
            Some(Contact {
                fingerprint: ALICE.into(),
                alias: "alice".into(),
                verified: true
            })
        );
        assert_eq!(
            vault.fingerprints_for_alias("alice").await.unwrap(),
            [ALICE]
        );
        assert!(vault.fingerprints_for_alias("al").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn schema_holds_only_the_documented_columns() {
        let (_dir, _path, vault) = new_vault().await;
        let columns = vault
            .run(|db| {
                let mut statement = db.prepare(
                    "SELECT m.name || '.' || p.name
                     FROM sqlite_master m, pragma_table_info(m.name) p
                     WHERE m.type = 'table' ORDER BY m.name, p.cid",
                )?;
                let names = statement
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<Vec<String>, _>>()?;
                Ok(names)
            })
            .await
            .unwrap();
        assert_eq!(
            columns,
            [
                "contacts.fingerprint",
                "contacts.alias",
                "contacts.verified",
                "messages.id",
                "messages.peer_fingerprint",
                "messages.sender",
                "messages.body",
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vault_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, path, _vault) = new_vault().await;
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
