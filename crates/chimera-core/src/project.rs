use std::path::Path;
use std::sync::Arc;

use crate::analysis::{analyze_image, resolve_function_name, AnalysisOptions, AnalysisResult};
use crate::annotations::{Annotations, ProjectEvent, ProjectMutation, UndoStack};
use crate::error::{ChimeraError, Result};
use crate::loader::{load_bytes, load_file, LoadOptions};
use crate::memory::BinaryImage;
use crate::storage::{compute_sha256, is_chimera_project_path, ProjectMeta, ProjectStore};
use crate::types::{Addr, BinaryFormat};

/// Top-level workspace handle combining an immutable [`BinaryImage`], cached static analysis,
/// user/plugin [`Annotations`], undo/redo history, event log, and optional `redb` persistence.
#[derive(Debug)]
pub struct Project {
    pub image: Arc<BinaryImage>,
    pub analysis: Option<AnalysisResult>,
    pub annotations: Annotations,
    pub meta: ProjectMeta,
    store: Option<ProjectStore>,
    undo_stack: UndoStack,
    events: Vec<ProjectEvent>,
}

impl Project {
    /// Opens a raw or container binary from disk without attaching a `.chimera` store yet.
    pub fn open(path: impl AsRef<Path>, opts: &LoadOptions) -> Result<Self> {
        let image = Arc::new(load_file(path, opts)?);
        let meta = ProjectMeta::from_image(&image);
        Ok(Self {
            image,
            analysis: None,
            annotations: Annotations::default(),
            meta,
            store: None,
            undo_stack: UndoStack::default(),
            events: Vec::new(),
        })
    }

    /// Creates an in-memory project from owned bytes.
    pub fn from_bytes(bytes: Vec<u8>, opts: &LoadOptions) -> Result<Self> {
        let image = Arc::new(load_bytes(bytes, None, opts)?);
        let meta = ProjectMeta::from_image(&image);
        Ok(Self {
            image,
            analysis: None,
            annotations: Annotations::default(),
            meta,
            store: None,
            undo_stack: UndoStack::default(),
            events: Vec::new(),
        })
    }

    /// Opens a saved `.chimera` project database, verifies the backing binary's SHA-256 fingerprint,
    /// reloads cached analysis and annotations, and keeps the store attached for incremental writes.
    pub fn open_saved(
        db_path: impl AsRef<Path>,
        binary_override: Option<&Path>,
    ) -> Result<Self> {
        let store = ProjectStore::open_existing(db_path)?;
        let meta = store.load_meta()?.ok_or_else(|| {
            ChimeraError::Storage("project database is missing project_meta".into())
        })?;

        let binary_path = binary_override
            .map(Path::to_path_buf)
            .or_else(|| meta.binary_path.clone())
            .ok_or_else(|| {
                ChimeraError::InvalidArgument(
                    "saved project has no recorded binary path; supply --binary <PATH>".into(),
                )
            })?;

        let load_opts = LoadOptions {
            arch_hint: Some(meta.arch),
            base_addr: meta.image_base,
            force_raw: meta.format == BinaryFormat::Raw,
        };
        let image = Arc::new(load_file(&binary_path, &load_opts)?);

        let actual_sha = compute_sha256(image.address_space.raw_bytes());
        if actual_sha != meta.binary_sha256 {
            return Err(ChimeraError::BinaryMismatch {
                expected: meta.binary_sha256,
                actual: actual_sha,
            });
        }

        let mut analysis = store.load_analysis()?;
        let annotations = store.load_annotations()?;

        // Ensure custom function renames are reflected in loaded Function structs.
        if let Some(ref mut res) = analysis {
            for (&addr, name) in &annotations.renames {
                if let Some(func) = res.function_at_mut(addr) {
                    func.name = name.clone();
                }
            }
        }

        Ok(Self {
            image,
            analysis,
            annotations,
            meta,
            store: Some(store),
            undo_stack: UndoStack::default(),
            events: Vec::new(),
        })
    }

    /// Opens either a `.chimera` project database or a raw/container binary automatically.
    pub fn open_auto(
        path: impl AsRef<Path>,
        opts: &LoadOptions,
        binary_override: Option<&Path>,
    ) -> Result<Self> {
        let path = path.as_ref();
        if is_chimera_project_path(path) {
            Self::open_saved(path, binary_override)
        } else {
            Self::open(path, opts)
        }
    }

    /// Runs static analysis (disassembly, CFG, xrefs, strings), preserves existing renames,
    /// and updates the attached `.chimera` store if one is open.
    pub fn analyze(&mut self, opts: &AnalysisOptions) -> Result<&AnalysisResult> {
        let mut result = analyze_image(&self.image, opts)?;
        for (&addr, name) in &self.annotations.renames {
            if let Some(func) = result.function_at_mut(addr) {
                func.name = name.clone();
            }
        }

        self.events.push(ProjectEvent::AnalysisCompleted {
            function_count: result.functions.len(),
            xref_count: result.xrefs.len(),
            string_count: result.strings.len(),
        });
        self.analysis = Some(result);

        if let Some(ref store) = self.store {
            store.save_snapshot(&self.meta, self.analysis.as_ref(), &self.annotations)?;
        }

        Ok(self.analysis.as_ref().expect("just set"))
    }

    /// Saves the full project snapshot to a `.chimera` database at `db_path` and attaches it
    /// for subsequent incremental mutations.
    pub fn save_as(&mut self, db_path: impl AsRef<Path>) -> Result<()> {
        let store = ProjectStore::create_or_open(&db_path)?;
        store.save_snapshot(&self.meta, self.analysis.as_ref(), &self.annotations)?;
        let saved_path = store.path().to_path_buf();
        self.store = Some(store);
        self.events.push(ProjectEvent::ProjectSaved { path: saved_path });
        Ok(())
    }

    /// Saves a full snapshot to the currently attached `.chimera` store.
    pub fn save(&mut self) -> Result<()> {
        let store = self.store.as_ref().ok_or_else(|| {
            ChimeraError::InvalidArgument("project has no attached store; call save_as first".into())
        })?;
        store.save_snapshot(&self.meta, self.analysis.as_ref(), &self.annotations)?;
        self.events.push(ProjectEvent::ProjectSaved {
            path: store.path().to_path_buf(),
        });
        Ok(())
    }

    /// Path to the currently attached `.chimera` database, if any.
    pub fn store_path(&self) -> Option<&Path> {
        self.store.as_ref().map(ProjectStore::path)
    }

    /// Detaches and closes the underlying `redb` store handle, releasing its file lock.
    pub fn detach_store(&mut self) {
        self.store = None;
    }

    /// Applies an annotation mutation, records undo history, incrementally persists to `redb`
    /// (if attached), and emits a [`ProjectEvent::AnnotationChanged`].
    pub fn apply(&mut self, mutation: ProjectMutation) -> Result<()> {
        let inverse = self.apply_inner(&mutation)?;
        self.undo_stack.record(mutation.clone(), inverse);
        self.events.push(ProjectEvent::AnnotationChanged { mutation });
        Ok(())
    }

    pub fn rename(&mut self, addr: Addr, name: impl Into<String>) -> Result<()> {
        self.apply(ProjectMutation::Rename {
            addr,
            name: Some(name.into()),
        })
    }

    pub fn clear_rename(&mut self, addr: Addr) -> Result<()> {
        self.apply(ProjectMutation::Rename { addr, name: None })
    }

    pub fn set_comment(&mut self, addr: Addr, comment: impl Into<String>) -> Result<()> {
        self.apply(ProjectMutation::SetComment {
            addr,
            comment: Some(comment.into()),
        })
    }

    pub fn clear_comment(&mut self, addr: Addr) -> Result<()> {
        self.apply(ProjectMutation::SetComment {
            addr,
            comment: None,
        })
    }

    pub fn set_color(&mut self, addr: Addr, color: impl Into<String>) -> Result<()> {
        self.apply(ProjectMutation::SetColor {
            addr,
            color: Some(color.into()),
        })
    }

    pub fn clear_color(&mut self, addr: Addr) -> Result<()> {
        self.apply(ProjectMutation::SetColor { addr, color: None })
    }

    pub fn set_bookmark(&mut self, addr: Addr, label: impl Into<String>) -> Result<()> {
        self.apply(ProjectMutation::SetBookmark {
            addr,
            label: Some(label.into()),
        })
    }

    pub fn clear_bookmark(&mut self, addr: Addr) -> Result<()> {
        self.apply(ProjectMutation::SetBookmark { addr, label: None })
    }

    pub fn can_undo(&self) -> bool {
        self.undo_stack.can_undo()
    }

    pub fn can_redo(&self) -> bool {
        self.undo_stack.can_redo()
    }

    /// Undoes the most recent annotation mutation. Returns `Ok(false)` if nothing to undo.
    pub fn undo(&mut self) -> Result<bool> {
        let Some(entry) = self.undo_stack.pop_undo() else {
            return Ok(false);
        };
        self.apply_inner(&entry.inverse)?;
        self.events.push(ProjectEvent::UndoApplied {
            mutation: entry.inverse,
        });
        Ok(true)
    }

    /// Redoes the most recently undone mutation. Returns `Ok(false)` if nothing to redo.
    pub fn redo(&mut self) -> Result<bool> {
        let Some(entry) = self.undo_stack.pop_redo() else {
            return Ok(false);
        };
        self.apply_inner(&entry.forward)?;
        self.events.push(ProjectEvent::RedoApplied {
            mutation: entry.forward,
        });
        Ok(true)
    }

    /// Drains all pending [`ProjectEvent`]s emitted since the last call.
    pub fn drain_events(&mut self) -> Vec<ProjectEvent> {
        std::mem::take(&mut self.events)
    }

    /// Resolves the best display name for `addr` (user rename -> function name -> demangled binary symbol).
    pub fn display_name(&self, addr: Addr) -> Option<String> {
        if let Some(name) = self.annotations.rename_at(addr) {
            return Some(name.to_string());
        }
        if let Some(func) = self.analysis.as_ref().and_then(|a| a.function_at(addr)) {
            return Some(func.name.clone());
        }
        self.image
            .symbol_at(addr)
            .map(|s| crate::demangle::demangle_symbol(&s.name))
    }

    /// Searches readable segments for a masked hex byte pattern (e.g., `"48 8b ?? 00"`).
    pub fn search_pattern(
        &self,
        spec: &str,
        max_results: usize,
    ) -> Result<Vec<crate::search::PatternMatch>> {
        let pat = crate::search::BytePattern::parse(spec)?;
        Ok(crate::search::search_pattern(&self.image, &pat, max_results))
    }

    pub fn comment_at(&self, addr: Addr) -> Option<&str> {
        self.annotations.comment_at(addr)
    }

    pub fn color_at(&self, addr: Addr) -> Option<&str> {
        self.annotations.color_at(addr)
    }

    pub fn bookmark_at(&self, addr: Addr) -> Option<&str> {
        self.annotations.bookmark_at(addr)
    }

    fn apply_inner(&mut self, mutation: &ProjectMutation) -> Result<ProjectMutation> {
        let inverse = self.annotations.apply(mutation);

        let mut updated_func = None;
        if let ProjectMutation::Rename { addr, name } = mutation {
            if let Some(ref mut res) = self.analysis {
                if let Some(func) = res.function_at_mut(*addr) {
                    func.name = match name {
                        Some(n) if !n.is_empty() => n.clone(),
                        _ => resolve_function_name(&self.image, *addr),
                    };
                    updated_func = Some(func.clone());
                }
            }
        }

        if let Some(ref store) = self.store {
            store.persist_mutation(mutation, updated_func.as_ref())?;
        }

        Ok(inverse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Arch;

    #[test]
    fn project_save_reload_annotations_and_undo_redo() {
        let tmp = std::env::temp_dir().join(format!("chimera_proj_test_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let bin_path = tmp.join("tiny.bin");
        let db_path = tmp.join("tiny.chimera");
        let _ = std::fs::remove_file(&db_path);

        // x86_64: xor eax, eax; ret
        std::fs::write(&bin_path, [0x31u8, 0xc0, 0xc3]).unwrap();

        let mut proj = Project::open(
            &bin_path,
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1000,
                force_raw: true,
            },
        )
        .unwrap();
        proj.analyze(&AnalysisOptions::default()).unwrap();
        proj.save_as(&db_path).unwrap();

        // Apply mutations (should persist incrementally to redb).
        proj.rename(0x1000, "return_zero").unwrap();
        proj.set_comment(0x1000, "clears return register").unwrap();
        proj.set_color(0x1000, "#98c379").unwrap();
        assert_eq!(
            proj.analysis.as_ref().unwrap().function_at(0x1000).unwrap().name,
            "return_zero"
        );

        // Undo color, verify, then redo.
        assert!(proj.undo().unwrap());
        assert_eq!(proj.color_at(0x1000), None);
        assert!(proj.redo().unwrap());
        assert_eq!(proj.color_at(0x1000), Some("#98c379"));

        let events = proj.drain_events();
        assert!(events.len() >= 6);
        drop(proj);

        // Reopen saved .chimera project without re-analyzing.
        let mut reopened = Project::open_saved(&db_path, None).unwrap();
        assert!(reopened.analysis.is_some());
        assert_eq!(reopened.display_name(0x1000).as_deref(), Some("return_zero"));
        assert_eq!(reopened.comment_at(0x1000), Some("clears return register"));
        assert_eq!(reopened.color_at(0x1000), Some("#98c379"));

        // Clear rename and confirm default name returns.
        reopened.clear_rename(0x1000).unwrap();
        assert_eq!(
            reopened.analysis.as_ref().unwrap().function_at(0x1000).unwrap().name,
            "_entry"
        );

        // Modify binary bytes on disk and confirm BinaryMismatch detection.
        drop(reopened);
        std::fs::write(&bin_path, [0x90u8, 0x90, 0xc3]).unwrap();
        let err = Project::open_saved(&db_path, None).unwrap_err();
        assert!(matches!(err, ChimeraError::BinaryMismatch { .. }));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
