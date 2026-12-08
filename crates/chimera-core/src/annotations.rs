use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::types::Addr;

/// User- and plugin-authored annotations layered over immutable binary analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotations {
    pub renames: BTreeMap<Addr, String>,
    pub comments: BTreeMap<Addr, String>,
    pub colors: BTreeMap<Addr, String>,
    pub bookmarks: BTreeMap<Addr, String>,
}

impl Annotations {
    pub fn is_empty(&self) -> bool {
        self.renames.is_empty()
            && self.comments.is_empty()
            && self.colors.is_empty()
            && self.bookmarks.is_empty()
    }

    pub fn rename_at(&self, addr: Addr) -> Option<&str> {
        self.renames.get(&addr).map(String::as_str)
    }

    pub fn comment_at(&self, addr: Addr) -> Option<&str> {
        self.comments.get(&addr).map(String::as_str)
    }

    pub fn color_at(&self, addr: Addr) -> Option<&str> {
        self.colors.get(&addr).map(String::as_str)
    }

    pub fn bookmark_at(&self, addr: Addr) -> Option<&str> {
        self.bookmarks.get(&addr).map(String::as_str)
    }

    /// Applies `mutation` to this annotation set and returns its exact inverse mutation
    /// (for undo/redo).
    pub fn apply(&mut self, mutation: &ProjectMutation) -> ProjectMutation {
        match mutation {
            ProjectMutation::Rename { addr, name } => {
                let prev = apply_opt(&mut self.renames, *addr, name.clone());
                ProjectMutation::Rename {
                    addr: *addr,
                    name: prev,
                }
            }
            ProjectMutation::SetComment { addr, comment } => {
                let prev = apply_opt(&mut self.comments, *addr, comment.clone());
                ProjectMutation::SetComment {
                    addr: *addr,
                    comment: prev,
                }
            }
            ProjectMutation::SetColor { addr, color } => {
                let prev = apply_opt(&mut self.colors, *addr, color.clone());
                ProjectMutation::SetColor {
                    addr: *addr,
                    color: prev,
                }
            }
            ProjectMutation::SetBookmark { addr, label } => {
                let prev = apply_opt(&mut self.bookmarks, *addr, label.clone());
                ProjectMutation::SetBookmark {
                    addr: *addr,
                    label: prev,
                }
            }
        }
    }
}

fn apply_opt(map: &mut BTreeMap<Addr, String>, addr: Addr, val: Option<String>) -> Option<String> {
    match val {
        Some(v) if !v.is_empty() => map.insert(addr, v),
        _ => map.remove(&addr),
    }
}

/// An atomic, reversible mutation against project annotations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProjectMutation {
    Rename { addr: Addr, name: Option<String> },
    SetComment { addr: Addr, comment: Option<String> },
    SetColor { addr: Addr, color: Option<String> },
    SetBookmark { addr: Addr, label: Option<String> },
}

impl ProjectMutation {
    pub const fn addr(&self) -> Addr {
        match self {
            ProjectMutation::Rename { addr, .. }
            | ProjectMutation::SetComment { addr, .. }
            | ProjectMutation::SetColor { addr, .. }
            | ProjectMutation::SetBookmark { addr, .. } => *addr,
        }
    }
}

/// Event emitted whenever a `Project` changes state (consumable by UI IPC and plugins).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProjectEvent {
    AnalysisCompleted {
        function_count: usize,
        xref_count: usize,
        string_count: usize,
    },
    AnnotationChanged {
        mutation: ProjectMutation,
    },
    UndoApplied {
        mutation: ProjectMutation,
    },
    RedoApplied {
        mutation: ProjectMutation,
    },
    ProjectSaved {
        path: PathBuf,
    },
}

/// A paired forward/inverse mutation for undo/redo history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoEntry {
    pub forward: ProjectMutation,
    pub inverse: ProjectMutation,
}

/// Bounded undo/redo stack for project mutations.
#[derive(Debug, Clone)]
pub struct UndoStack {
    undo_entries: Vec<UndoEntry>,
    redo_entries: Vec<UndoEntry>,
    max_depth: usize,
}

impl Default for UndoStack {
    fn default() -> Self {
        Self::new(512)
    }
}

impl UndoStack {
    pub fn new(max_depth: usize) -> Self {
        Self {
            undo_entries: Vec::new(),
            redo_entries: Vec::new(),
            max_depth: max_depth.max(1),
        }
    }

    pub fn record(&mut self, forward: ProjectMutation, inverse: ProjectMutation) {
        if self.undo_entries.len() >= self.max_depth {
            self.undo_entries.remove(0);
        }
        self.undo_entries.push(UndoEntry { forward, inverse });
        self.redo_entries.clear();
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_entries.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_entries.is_empty()
    }

    pub fn undo_len(&self) -> usize {
        self.undo_entries.len()
    }

    pub fn redo_len(&self) -> usize {
        self.redo_entries.len()
    }

    pub fn pop_undo(&mut self) -> Option<UndoEntry> {
        let entry = self.undo_entries.pop()?;
        self.redo_entries.push(entry.clone());
        Some(entry)
    }

    pub fn pop_redo(&mut self) -> Option<UndoEntry> {
        let entry = self.redo_entries.pop()?;
        self.undo_entries.push(entry.clone());
        Some(entry)
    }

    pub fn clear(&mut self) {
        self.undo_entries.clear();
        self.redo_entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annotations_apply_and_invert_cleanly() {
        let mut ann = Annotations::default();
        let m1 = ProjectMutation::Rename {
            addr: 0x1000,
            name: Some("parse_header".into()),
        };
        let inv1 = ann.apply(&m1);
        assert_eq!(ann.rename_at(0x1000), Some("parse_header"));
        assert_eq!(
            inv1,
            ProjectMutation::Rename {
                addr: 0x1000,
                name: None
            }
        );

        let m2 = ProjectMutation::Rename {
            addr: 0x1000,
            name: Some("decode_packet".into()),
        };
        let inv2 = ann.apply(&m2);
        assert_eq!(ann.rename_at(0x1000), Some("decode_packet"));
        assert_eq!(
            inv2,
            ProjectMutation::Rename {
                addr: 0x1000,
                name: Some("parse_header".into())
            }
        );

        ann.apply(&inv2);
        assert_eq!(ann.rename_at(0x1000), Some("parse_header"));
        ann.apply(&inv1);
        assert_eq!(ann.rename_at(0x1000), None);
        assert!(ann.is_empty());
    }

    #[test]
    fn undo_stack_clears_redo_on_new_mutation() {
        let mut stack = UndoStack::new(10);
        let fwd = ProjectMutation::SetColor {
            addr: 0x2000,
            color: Some("#e06c75".into()),
        };
        let inv = ProjectMutation::SetColor {
            addr: 0x2000,
            color: None,
        };
        stack.record(fwd.clone(), inv.clone());
        assert!(stack.can_undo());
        assert!(!stack.can_redo());

        let popped = stack.pop_undo().unwrap();
        assert_eq!(popped.inverse, inv);
        assert!(!stack.can_undo());
        assert!(stack.can_redo());

        let redone = stack.pop_redo().unwrap();
        assert_eq!(redone.forward, fwd);
        assert!(stack.can_undo());
        assert!(!stack.can_redo());

        // Pop undo, then record a new edit -> redo history should clear.
        let _ = stack.pop_undo();
        assert!(stack.can_redo());
        stack.record(
            ProjectMutation::SetComment {
                addr: 0x2000,
                comment: Some("hello".into()),
            },
            ProjectMutation::SetComment {
                addr: 0x2000,
                comment: None,
            },
        );
        assert!(!stack.can_redo());
    }
}
