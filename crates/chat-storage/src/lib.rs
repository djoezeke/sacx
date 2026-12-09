// crates/chat-storage/src/lib.rs
use rusqlite::{params, Connection};
use std::sync::{Arc, Mutex};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("database task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error("database lock was poisoned")]
    Lock,
}

pub type Result<T> = std::result::Result<T, Error>;

pub struct Vault {
    conn: Arc<Mutex<Connection>>,
}

impl Vault {
    /// Opens the SQLCipher vault using the user's startup passphrase.
    pub fn open(path: &std::path::Path, passphrase: &str) -> crate::Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "key", passphrase)?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.pragma_update(None, "journal_mode", "DELETE")?;

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS messages (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                peer_fingerprint TEXT NOT NULL,
                sender          TEXT NOT NULL,
                body            TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS contacts (
                fingerprint TEXT PRIMARY KEY,
                alias       TEXT NOT NULL,
                verified    INTEGER NOT NULL DEFAULT 0
            );
            "#,
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub async fn save_message(&self, fp: &str, sender: &str, body: &str) -> crate::Result<i64> {
        let conn = self.conn.clone();
        let fp = fp.to_owned();
        let sender = sender.to_owned();
        let body = body.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().map_err(|_| crate::Error::Lock)?;
            conn.execute(
                "INSERT INTO messages (peer_fingerprint, sender, body) VALUES (?1, ?2, ?3)",
                params![fp, sender, body],
            )?;
            Ok(conn.last_insert_rowid())
        })
        .await?
    }

    pub async fn load_history(&self, fp: &str) -> crate::Result<Vec<(String, String)>> {
        let conn = self.conn.clone();
        let fp = fp.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().map_err(|_| crate::Error::Lock)?;
            let mut stmt = conn.prepare(
                "SELECT sender, body FROM messages WHERE peer_fingerprint = ?1 ORDER BY id",
            )?;
            let rows = stmt
                .query_map([fp], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?
    }

    pub async fn wipe_all_messages(&self) -> crate::Result<()> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().map_err(|_| crate::Error::Lock)?;
            conn.execute("DELETE FROM messages", [])?;
            Ok(())
        })
        .await?
    }

    pub async fn save_contact(&self, fp: &str, alias: &str, verified: bool) -> crate::Result<()> {
        let conn = self.conn.clone();
        let fp = fp.to_owned();
        let alias = alias.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().map_err(|_| crate::Error::Lock)?;
            conn.execute(
                "INSERT INTO contacts (fingerprint, alias, verified)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(fingerprint) DO UPDATE SET alias = excluded.alias,
                                                       verified = excluded.verified",
                params![fp, alias, verified as i32],
            )?;
            Ok(())
        })
        .await?
    }

    pub async fn get_contact_alias(&self, fp: &str) -> crate::Result<Option<String>> {
        let conn = self.conn.clone();
        let fp = fp.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().map_err(|_| crate::Error::Lock)?;
            let alias = conn
                .query_row(
                    "SELECT alias FROM contacts WHERE fingerprint = ?1",
                    [fp],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(alias)
        })
        .await?
    }

    pub async fn get_contact(&self, fp: &str) -> crate::Result<Option<(String, bool)>> {
        let conn = self.conn.clone();
        let fp = fp.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().map_err(|_| crate::Error::Lock)?;
            let contact = conn
                .query_row(
                    "SELECT alias, verified FROM contacts WHERE fingerprint = ?1",
                    [fp],
                    |row| Ok((row.get(0)?, row.get::<_, i32>(1)? != 0)),
                )
                .optional()?;
            Ok(contact)
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn encrypted_vault_persists_messages_contacts_and_wipes_messages() {
        let path = std::path::Path::new(":memory:");
        let vault = Vault::open(path, "a-32-byte-test-key-in-hex-format").expect("open vault");
        vault
            .save_message("peer-fingerprint", "You", "hello")
            .await
            .expect("save message");
        vault
            .save_contact("peer-fingerprint", "Mina", true)
            .await
            .expect("save contact");

        assert_eq!(
            vault
                .load_history("peer-fingerprint")
                .await
                .expect("load history"),
            vec![("You".to_owned(), "hello".to_owned())]
        );
        assert_eq!(
            vault
                .get_contact_alias("peer-fingerprint")
                .await
                .expect("load alias"),
            Some("Mina".to_owned())
        );

        vault.wipe_all_messages().await.expect("wipe messages");
        assert!(vault
            .load_history("peer-fingerprint")
            .await
            .expect("load wiped history")
            .is_empty());
        assert_eq!(
            vault
                .get_contact_alias("peer-fingerprint")
                .await
                .expect("contact remains"),
            Some("Mina".to_owned())
        );
    }
}
