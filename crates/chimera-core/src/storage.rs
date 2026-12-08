use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::analysis::{AnalysisResult, Function, Xref};
use crate::annotations::{Annotations, ProjectMutation};
use crate::error::{ChimeraError, Result};
use crate::memory::BinaryImage;
use crate::strings::ExtractedString;
use crate::types::{Addr, Arch, BinaryFormat, Endianness};

/// Current on-disk `.chimera` database schema version.
pub const SCHEMA_VERSION: u32 = 1;

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const FUNCTIONS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("functions");
const RENAMES_TABLE: TableDefinition<u64, &str> = TableDefinition::new("renames");
const COMMENTS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("comments");
const COLORS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("colors");
const BOOKMARKS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("bookmarks");

const KEY_PROJECT_META: &str = "project_meta";
const KEY_XREFS: &str = "xrefs";
const KEY_STRINGS: &str = "strings";
const KEY_HAS_ANALYSIS: &str = "has_analysis";

/// Metadata stored inside a `.chimera` project database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMeta {
    pub schema_version: u32,
    pub binary_path: Option<PathBuf>,
    pub binary_sha256: String,
    pub binary_size: u64,
    pub format: BinaryFormat,
    pub arch: Arch,
    pub endianness: Endianness,
    pub image_base: Addr,
    pub entry_point: Option<Addr>,
    pub created_unix: u64,
    pub updated_unix: u64,
}

impl ProjectMeta {
    pub fn from_image(image: &BinaryImage) -> Self {
        let now = unix_now();
        let raw = image.address_space.raw_bytes();
        Self {
            schema_version: SCHEMA_VERSION,
            binary_path: image.path.clone(),
            binary_sha256: compute_sha256(raw),
            binary_size: raw.len() as u64,
            format: image.format,
            arch: image.arch,
            endianness: image.endianness,
            image_base: image.image_base,
            entry_point: image.entry_point,
            created_unix: now,
            updated_unix: now,
        }
    }
}

/// Computes the lowercase hex SHA-256 digest of a byte slice.
pub fn compute_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Returns true if `path` has a `.chimera` extension.
pub fn is_chimera_project_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("chimera"))
        .unwrap_or(false)
}

/// Embedded transactional storage backed by `redb` for `.chimera` project databases.
pub struct ProjectStore {
    path: PathBuf,
    db: Database,
}

impl std::fmt::Debug for ProjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectStore")
            .field("path", &self.path)
            .finish()
    }
}

impl ProjectStore {
    /// Opens an existing `.chimera` database or creates a new one at `path`.
    pub fn create_or_open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let db = Database::create(&path).map_err(storage_err)?;
        let store = Self { path, db };
        store.ensure_tables()?;
        Ok(store)
    }

    /// Opens an existing `.chimera` database (fails if it does not exist).
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let db = Database::open(&path).map_err(storage_err)?;
        Ok(Self { path, db })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn ensure_tables(&self) -> Result<()> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let _ = write_txn.open_table(META_TABLE).map_err(storage_err)?;
            let _ = write_txn.open_table(FUNCTIONS_TABLE).map_err(storage_err)?;
            let _ = write_txn.open_table(RENAMES_TABLE).map_err(storage_err)?;
            let _ = write_txn.open_table(COMMENTS_TABLE).map_err(storage_err)?;
            let _ = write_txn.open_table(COLORS_TABLE).map_err(storage_err)?;
            let _ = write_txn.open_table(BOOKMARKS_TABLE).map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Atomically persists project metadata, optional full analysis snapshot, and all annotations.
    pub fn save_snapshot(
        &self,
        meta: &ProjectMeta,
        analysis: Option<&AnalysisResult>,
        annotations: &Annotations,
    ) -> Result<()> {
        let mut updated_meta = meta.clone();
        updated_meta.updated_unix = unix_now();
        let meta_bytes = encode_msgpack(&updated_meta)?;

        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut meta_tbl = write_txn.open_table(META_TABLE).map_err(storage_err)?;
            meta_tbl
                .insert(KEY_PROJECT_META, meta_bytes.as_slice())
                .map_err(storage_err)?;

            let mut funcs_tbl = write_txn.open_table(FUNCTIONS_TABLE).map_err(storage_err)?;
            clear_u64_bytes_table(&mut funcs_tbl)?;

            if let Some(analysis) = analysis {
                for func in &analysis.functions {
                    let bytes = encode_msgpack(func)?;
                    funcs_tbl
                        .insert(func.entry, bytes.as_slice())
                        .map_err(storage_err)?;
                }
                let xrefs_bytes = encode_msgpack(&analysis.xrefs)?;
                let strings_bytes = encode_msgpack(&analysis.strings)?;
                meta_tbl
                    .insert(KEY_XREFS, xrefs_bytes.as_slice())
                    .map_err(storage_err)?;
                meta_tbl
                    .insert(KEY_STRINGS, strings_bytes.as_slice())
                    .map_err(storage_err)?;
                meta_tbl
                    .insert(KEY_HAS_ANALYSIS, &[1u8][..])
                    .map_err(storage_err)?;
            } else {
                meta_tbl
                    .insert(KEY_HAS_ANALYSIS, &[0u8][..])
                    .map_err(storage_err)?;
            }

            write_str_map(&write_txn, RENAMES_TABLE, &annotations.renames)?;
            write_str_map(&write_txn, COMMENTS_TABLE, &annotations.comments)?;
            write_str_map(&write_txn, COLORS_TABLE, &annotations.colors)?;
            write_str_map(&write_txn, BOOKMARKS_TABLE, &annotations.bookmarks)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Loads stored [`ProjectMeta`], if present.
    pub fn load_meta(&self) -> Result<Option<ProjectMeta>> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let table = read_txn.open_table(META_TABLE).map_err(storage_err)?;
        let Some(guard) = table.get(KEY_PROJECT_META).map_err(storage_err)? else {
            return Ok(None);
        };
        let meta: ProjectMeta = decode_msgpack(guard.value())?;
        if meta.schema_version > SCHEMA_VERSION {
            return Err(ChimeraError::Storage(format!(
                "project schema version {} is newer than supported version {}",
                meta.schema_version, SCHEMA_VERSION
            )));
        }
        Ok(Some(meta))
    }

    /// Loads the cached [`AnalysisResult`], if analysis has been saved.
    pub fn load_analysis(&self) -> Result<Option<AnalysisResult>> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let meta_tbl = read_txn.open_table(META_TABLE).map_err(storage_err)?;

        let has_analysis = meta_tbl
            .get(KEY_HAS_ANALYSIS)
            .map_err(storage_err)?
            .map(|g| g.value() == [1u8])
            .unwrap_or(false);
        if !has_analysis {
            return Ok(None);
        }

        let funcs_tbl = read_txn.open_table(FUNCTIONS_TABLE).map_err(storage_err)?;
        let mut functions = Vec::new();
        for item in funcs_tbl.iter().map_err(storage_err)? {
            let (_, val_guard) = item.map_err(storage_err)?;
            let func: Function = decode_msgpack(val_guard.value())?;
            functions.push(func);
        }

        let xrefs: Vec<Xref> = match meta_tbl.get(KEY_XREFS).map_err(storage_err)? {
            Some(g) => decode_msgpack(g.value())?,
            None => Vec::new(),
        };
        let strings: Vec<ExtractedString> = match meta_tbl.get(KEY_STRINGS).map_err(storage_err)? {
            Some(g) => decode_msgpack(g.value())?,
            None => Vec::new(),
        };

        Ok(Some(AnalysisResult::from_parts(functions, xrefs, strings)))
    }

    /// Loads all persisted user/plugin annotations.
    pub fn load_annotations(&self) -> Result<Annotations> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        Ok(Annotations {
            renames: read_str_map(&read_txn, RENAMES_TABLE)?,
            comments: read_str_map(&read_txn, COMMENTS_TABLE)?,
            colors: read_str_map(&read_txn, COLORS_TABLE)?,
            bookmarks: read_str_map(&read_txn, BOOKMARKS_TABLE)?,
        })
    }

    /// Incrementally persists a single annotation mutation (and optionally its updated function
    /// record) in one ACID transaction without rewriting the whole database.
    pub fn persist_mutation(
        &self,
        mutation: &ProjectMutation,
        updated_func: Option<&Function>,
    ) -> Result<()> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            match mutation {
                ProjectMutation::Rename { addr, name } => {
                    update_str_entry(&write_txn, RENAMES_TABLE, *addr, name.as_deref())?;
                }
                ProjectMutation::SetComment { addr, comment } => {
                    update_str_entry(&write_txn, COMMENTS_TABLE, *addr, comment.as_deref())?;
                }
                ProjectMutation::SetColor { addr, color } => {
                    update_str_entry(&write_txn, COLORS_TABLE, *addr, color.as_deref())?;
                }
                ProjectMutation::SetBookmark { addr, label } => {
                    update_str_entry(&write_txn, BOOKMARKS_TABLE, *addr, label.as_deref())?;
                }
            }

            if let Some(func) = updated_func {
                let mut funcs_tbl = write_txn.open_table(FUNCTIONS_TABLE).map_err(storage_err)?;
                let bytes = encode_msgpack(func)?;
                funcs_tbl
                    .insert(func.entry, bytes.as_slice())
                    .map_err(storage_err)?;
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }
}

fn clear_u64_bytes_table(table: &mut redb::Table<'_, u64, &[u8]>) -> Result<()> {
    let keys: Vec<u64> = {
        let mut out = Vec::new();
        for item in table.iter().map_err(storage_err)? {
            let (k, _) = item.map_err(storage_err)?;
            out.push(k.value());
        }
        out
    };
    for k in keys {
        table.remove(k).map_err(storage_err)?;
    }
    Ok(())
}

fn write_str_map(
    txn: &redb::WriteTransaction,
    def: TableDefinition<'_, u64, &str>,
    map: &BTreeMap<Addr, String>,
) -> Result<()> {
    let mut table = txn.open_table(def).map_err(storage_err)?;
    let existing_keys: Vec<u64> = {
        let mut out = Vec::new();
        for item in table.iter().map_err(storage_err)? {
            let (k, _) = item.map_err(storage_err)?;
            out.push(k.value());
        }
        out
    };
    for k in existing_keys {
        table.remove(k).map_err(storage_err)?;
    }
    for (&addr, val) in map {
        table.insert(addr, val.as_str()).map_err(storage_err)?;
    }
    Ok(())
}

fn read_str_map(
    txn: &redb::ReadTransaction,
    def: TableDefinition<'_, u64, &str>,
) -> Result<BTreeMap<Addr, String>> {
    let table = txn.open_table(def).map_err(storage_err)?;
    let mut out = BTreeMap::new();
    for item in table.iter().map_err(storage_err)? {
        let (k, v) = item.map_err(storage_err)?;
        out.insert(k.value(), v.value().to_string());
    }
    Ok(out)
}

fn update_str_entry(
    txn: &redb::WriteTransaction,
    def: TableDefinition<'_, u64, &str>,
    addr: Addr,
    value: Option<&str>,
) -> Result<()> {
    let mut table = txn.open_table(def).map_err(storage_err)?;
    match value {
        Some(v) if !v.is_empty() => {
            table.insert(addr, v).map_err(storage_err)?;
        }
        _ => {
            table.remove(addr).map_err(storage_err)?;
        }
    }
    Ok(())
}

fn encode_msgpack<T: Serialize>(val: &T) -> Result<Vec<u8>> {
    rmp_serde::to_vec_named(val).map_err(|e| ChimeraError::Storage(format!("serialize error: {e}")))
}

fn decode_msgpack<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    rmp_serde::from_slice(bytes)
        .map_err(|e| ChimeraError::Storage(format!("deserialize error: {e}")))
}

fn storage_err<E: std::fmt::Display>(err: E) -> ChimeraError {
    ChimeraError::Storage(err.to_string())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{analyze_image, AnalysisOptions};
    use crate::loader::{load_bytes, LoadOptions};

    #[test]
    fn redb_roundtrip_snapshot_and_incremental_mutation() {
        let db_path = std::env::temp_dir().join(format!(
            "chimera_store_test_{}_{}.chimera",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_file(&db_path);

        let code = vec![0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
        let img = load_bytes(
            code,
            None,
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();
        let analysis = analyze_image(&img, &AnalysisOptions::default()).unwrap();
        let meta = ProjectMeta::from_image(&img);

        let mut ann = Annotations::default();
        ann.renames.insert(0x1000, "zero_ret".into());
        ann.comments.insert(0x1004, "clear eax".into());

        let store = ProjectStore::create_or_open(&db_path).unwrap();
        store.save_snapshot(&meta, Some(&analysis), &ann).unwrap();

        // Incremental mutation on color.
        let color_mut = ProjectMutation::SetColor {
            addr: 0x1000,
            color: Some("#e06c75".into()),
        };
        store.persist_mutation(&color_mut, None).unwrap();
        drop(store);

        // Reopen and verify full fidelity.
        let reopened = ProjectStore::open_existing(&db_path).unwrap();
        let loaded_meta = reopened.load_meta().unwrap().unwrap();
        assert_eq!(loaded_meta.binary_sha256, meta.binary_sha256);
        assert_eq!(loaded_meta.arch, Arch::X86_64);

        let loaded_analysis = reopened.load_analysis().unwrap().unwrap();
        assert_eq!(loaded_analysis.functions.len(), 1);
        assert_eq!(loaded_analysis.function_at(0x1000).unwrap().instruction_count(), 5);

        let loaded_ann = reopened.load_annotations().unwrap();
        assert_eq!(loaded_ann.rename_at(0x1000), Some("zero_ret"));
        assert_eq!(loaded_ann.comment_at(0x1004), Some("clear eax"));
        assert_eq!(loaded_ann.color_at(0x1000), Some("#e06c75"));

        let _ = std::fs::remove_file(&db_path);
    }
}
