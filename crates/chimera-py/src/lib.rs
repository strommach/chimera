use std::path::Path;
use std::sync::{Arc, Mutex};

use chimera_core::{
    demangle_symbol, export_analysis_json, export_function_dot, Addr, AnalysisOptions, Arch,
    BasicBlock, ExtractedString, Instruction, LoadOptions, Project, Segment, StringEncoding,
    StringOptions, Xref, XrefKind,
};
use chimera_ir::{decompile_function, DecompiledFunction};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

type SharedProject = Arc<Mutex<Project>>;

fn to_py_err(err: chimera_core::ChimeraError) -> PyErr {
    PyRuntimeError::new_err(err.to_string())
}

fn lock_proj(proj: &SharedProject) -> PyResult<std::sync::MutexGuard<'_, Project>> {
    proj.lock()
        .map_err(|_| PyRuntimeError::new_err("project mutex poisoned"))
}

/// Opens a binary file (ELF, Mach-O, PE, raw blob) or saved `.chimera` project database.
#[pyfunction]
#[pyo3(signature = (path, arch=None, raw=false, base=0))]
fn open_binary(
    path: &str,
    arch: Option<&str>,
    raw: bool,
    base: Addr,
) -> PyResult<PyProject> {
    let arch_hint = match arch {
        Some(a) => Some(
            a.parse::<Arch>()
                .map_err(|e| PyValueError::new_err(e.to_string()))?,
        ),
        None => None,
    };
    let opts = LoadOptions {
        arch_hint,
        base_addr: base,
        force_raw: raw,
    };
    let proj = Project::open_auto(Path::new(path), &opts, None).map_err(to_py_err)?;
    Ok(PyProject {
        inner: Arc::new(Mutex::new(proj)),
    })
}

/// Opens a saved `.chimera` `redb` project database, optionally overriding the backing binary path.
#[pyfunction]
#[pyo3(signature = (path, binary=None))]
fn open_project(path: &str, binary: Option<&str>) -> PyResult<PyProject> {
    let proj = Project::open_saved(path, binary.map(Path::new)).map_err(to_py_err)?;
    Ok(PyProject {
        inner: Arc::new(Mutex::new(proj)),
    })
}

/// Loads a binary or raw shellcode buffer directly from Python `bytes`.
#[pyfunction]
#[pyo3(signature = (data, arch="x86_64", raw=true, base=0))]
fn from_bytes(data: &[u8], arch: &str, raw: bool, base: Addr) -> PyResult<PyProject> {
    let arch_hint = arch
        .parse::<Arch>()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let opts = LoadOptions {
        arch_hint: Some(arch_hint),
        base_addr: base,
        force_raw: raw,
    };
    let proj = Project::from_bytes(data.to_vec(), &opts).map_err(to_py_err)?;
    Ok(PyProject {
        inner: Arc::new(Mutex::new(proj)),
    })
}

/// Demangles a Rust or C++ (Itanium ABI) symbol name.
#[pyfunction]
fn demangle(name: &str) -> String {
    demangle_symbol(name)
}

/// Top-level Chimera reverse engineering project.
#[pyclass(name = "Project")]
pub struct PyProject {
    inner: SharedProject,
}

#[pymethods]
impl PyProject {
    #[getter]
    fn arch(&self) -> PyResult<String> {
        Ok(lock_proj(&self.inner)?.image.arch.to_string())
    }

    #[getter]
    fn format(&self) -> PyResult<String> {
        Ok(lock_proj(&self.inner)?.image.format.to_string())
    }

    #[getter]
    fn endianness(&self) -> PyResult<String> {
        Ok(lock_proj(&self.inner)?.image.endianness.to_string())
    }

    #[getter]
    fn image_base(&self) -> PyResult<Addr> {
        Ok(lock_proj(&self.inner)?.image.image_base)
    }

    #[getter]
    fn entry_point(&self) -> PyResult<Option<Addr>> {
        Ok(lock_proj(&self.inner)?.image.entry_point)
    }

    #[getter]
    fn sha256(&self) -> PyResult<String> {
        Ok(lock_proj(&self.inner)?.meta.binary_sha256.clone())
    }

    #[getter]
    fn can_undo(&self) -> PyResult<bool> {
        Ok(lock_proj(&self.inner)?.can_undo())
    }

    #[getter]
    fn can_redo(&self) -> PyResult<bool> {
        Ok(lock_proj(&self.inner)?.can_redo())
    }

    /// Runs parallel static analysis (CFG recovery, cross-references, strings), releasing the GIL.
    #[pyo3(signature = (min_string_len=4))]
    fn analyze(&self, py: Python<'_>, min_string_len: usize) -> PyResult<()> {
        let shared = Arc::clone(&self.inner);
        let opts = AnalysisOptions {
            strings: StringOptions {
                min_len: min_string_len,
                ..Default::default()
            },
            ..Default::default()
        };
        py.allow_threads(move || {
            let mut p = shared
                .lock()
                .map_err(|_| PyRuntimeError::new_err("project mutex poisoned"))?;
            p.analyze(&opts).map_err(to_py_err)?;
            Ok(())
        })
    }

    /// Persists the project snapshot to a `.chimera` database (or its currently attached store).
    #[pyo3(signature = (path=None))]
    fn save(&self, path: Option<&str>) -> PyResult<()> {
        let mut p = lock_proj(&self.inner)?;
        match path {
            Some(dest) => p.save_as(dest).map_err(to_py_err),
            None => p.save().map_err(to_py_err),
        }
    }

    /// Closes any attached `.chimera` `redb` database handle, releasing its file lock.
    fn close(&self) -> PyResult<()> {
        lock_proj(&self.inner)?.detach_store();
        Ok(())
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_val=None, _exc_tb=None))]
    fn __exit__(
        &self,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.close()?;
        Ok(false)
    }

    #[getter]
    fn functions(&self) -> PyResult<Vec<PyFunction>> {
        let p = lock_proj(&self.inner)?;
        let Some(ref analysis) = p.analysis else {
            return Ok(Vec::new());
        };
        Ok(analysis
            .functions
            .iter()
            .map(|f| PyFunction {
                project: Arc::clone(&self.inner),
                entry: f.entry,
            })
            .collect())
    }

    #[getter]
    fn strings(&self) -> PyResult<Vec<PyExtractedString>> {
        let p = lock_proj(&self.inner)?;
        Ok(p.analysis
            .as_ref()
            .map(|a| {
                a.strings
                    .iter()
                    .cloned()
                    .map(PyExtractedString::from)
                    .collect()
            })
            .unwrap_or_default())
    }

    #[getter]
    fn xrefs(&self) -> PyResult<Vec<PyXref>> {
        let p = lock_proj(&self.inner)?;
        Ok(p.analysis
            .as_ref()
            .map(|a| a.xrefs.iter().copied().map(PyXref::from).collect())
            .unwrap_or_default())
    }

    #[getter]
    fn segments(&self) -> PyResult<Vec<PySegment>> {
        let p = lock_proj(&self.inner)?;
        Ok(p.image
            .segments()
            .iter()
            .cloned()
            .map(PySegment::from)
            .collect())
    }

    fn function_at(&self, addr: Addr) -> PyResult<Option<PyFunction>> {
        let p = lock_proj(&self.inner)?;
        let exists = p
            .analysis
            .as_ref()
            .and_then(|a| a.function_at(addr))
            .is_some();
        Ok(exists.then(|| PyFunction {
            project: Arc::clone(&self.inner),
            entry: addr,
        }))
    }

    fn function_by_name(&self, name: &str) -> PyResult<Option<PyFunction>> {
        let p = lock_proj(&self.inner)?;
        let entry = p
            .analysis
            .as_ref()
            .and_then(|a| a.function_by_name(name))
            .map(|f| f.entry);
        Ok(entry.map(|e| PyFunction {
            project: Arc::clone(&self.inner),
            entry: e,
        }))
    }

    fn xrefs_to(&self, addr: Addr) -> PyResult<Vec<PyXref>> {
        let p = lock_proj(&self.inner)?;
        Ok(p.analysis
            .as_ref()
            .map(|a| a.xrefs_to(addr).into_iter().copied().map(PyXref::from).collect())
            .unwrap_or_default())
    }

    fn xrefs_from(&self, addr: Addr) -> PyResult<Vec<PyXref>> {
        let p = lock_proj(&self.inner)?;
        Ok(p.analysis
            .as_ref()
            .map(|a| {
                a.xrefs_from(addr)
                    .into_iter()
                    .copied()
                    .map(PyXref::from)
                    .collect()
            })
            .unwrap_or_default())
    }

    fn read_bytes<'py>(&self, py: Python<'py>, addr: Addr, length: usize) -> PyResult<Bound<'py, PyBytes>> {
        let p = lock_proj(&self.inner)?;
        let data = p
            .image
            .address_space
            .read_bytes(addr, length)
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, &data))
    }

    fn read_u32(&self, addr: Addr) -> PyResult<u32> {
        lock_proj(&self.inner)?
            .image
            .address_space
            .read_u32(addr)
            .map_err(to_py_err)
    }

    fn read_u64(&self, addr: Addr) -> PyResult<u64> {
        lock_proj(&self.inner)?
            .image
            .address_space
            .read_u64(addr)
            .map_err(to_py_err)
    }

    fn rename(&self, addr: Addr, name: &str) -> PyResult<()> {
        lock_proj(&self.inner)?
            .rename(addr, name)
            .map_err(to_py_err)
    }

    fn set_comment(&self, addr: Addr, comment: &str) -> PyResult<()> {
        lock_proj(&self.inner)?
            .set_comment(addr, comment)
            .map_err(to_py_err)
    }

    fn set_color(&self, addr: Addr, color: &str) -> PyResult<()> {
        lock_proj(&self.inner)?
            .set_color(addr, color)
            .map_err(to_py_err)
    }

    fn set_bookmark(&self, addr: Addr, label: &str) -> PyResult<()> {
        lock_proj(&self.inner)?
            .set_bookmark(addr, label)
            .map_err(to_py_err)
    }

    fn display_name(&self, addr: Addr) -> PyResult<Option<String>> {
        Ok(lock_proj(&self.inner)?.display_name(addr))
    }

    fn comment_at(&self, addr: Addr) -> PyResult<Option<String>> {
        Ok(lock_proj(&self.inner)?.comment_at(addr).map(str::to_string))
    }

    fn color_at(&self, addr: Addr) -> PyResult<Option<String>> {
        Ok(lock_proj(&self.inner)?.color_at(addr).map(str::to_string))
    }

    fn bookmark_at(&self, addr: Addr) -> PyResult<Option<String>> {
        Ok(lock_proj(&self.inner)?.bookmark_at(addr).map(str::to_string))
    }

    fn undo(&self) -> PyResult<bool> {
        lock_proj(&self.inner)?.undo().map_err(to_py_err)
    }

    fn redo(&self) -> PyResult<bool> {
        lock_proj(&self.inner)?.redo().map_err(to_py_err)
    }

    fn decompile(&self, py: Python<'_>, addr: Addr) -> PyResult<PyDecompiledFunction> {
        let shared = Arc::clone(&self.inner);
        py.allow_threads(move || {
            let p = shared
                .lock()
                .map_err(|_| PyRuntimeError::new_err("project mutex poisoned"))?;
            let analysis = p
                .analysis
                .as_ref()
                .ok_or_else(|| PyRuntimeError::new_err("call project.analyze() first"))?;
            let func = analysis
                .function_at(addr)
                .or_else(|| analysis.functions.iter().find(|f| f.block_at(addr).is_some()))
                .ok_or_else(|| PyValueError::new_err(format!("no function found at 0x{addr:x}")))?;
            Ok(PyDecompiledFunction::from(decompile_function(&p, func)))
        })
    }

    fn export_json(&self) -> PyResult<String> {
        let p = lock_proj(&self.inner)?;
        let analysis = p
            .analysis
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("call project.analyze() first"))?;
        export_analysis_json(&p.image, analysis).map_err(to_py_err)
    }

    #[pyo3(signature = (pattern, limit=1000))]
    fn search_pattern(&self, py: Python<'_>, pattern: String, limit: usize) -> PyResult<Vec<Addr>> {
        let shared = Arc::clone(&self.inner);
        py.allow_threads(move || {
            let p = shared
                .lock()
                .map_err(|_| PyRuntimeError::new_err("project mutex poisoned"))?;
            let hits = p.search_pattern(&pattern, limit).map_err(to_py_err)?;
            Ok(hits.into_iter().map(|m| m.addr).collect())
        })
    }

    fn __repr__(&self) -> PyResult<String> {
        let p = lock_proj(&self.inner)?;
        let fn_count = p.analysis.as_ref().map(|a| a.functions.len()).unwrap_or(0);
        Ok(format!(
            "<Project {} {} functions={}>",
            p.image.format, p.image.arch, fn_count
        ))
    }
}

/// Handle to a recovered function inside a [`PyProject`].
#[pyclass(name = "Function")]
#[derive(Clone)]
pub struct PyFunction {
    project: SharedProject,
    entry: Addr,
}

#[pymethods]
impl PyFunction {
    #[getter]
    fn entry(&self) -> Addr {
        self.entry
    }

    #[getter]
    fn name(&self) -> PyResult<String> {
        let p = lock_proj(&self.project)?;
        Ok(p.analysis
            .as_ref()
            .and_then(|a| a.function_at(self.entry))
            .map(|f| f.name.clone())
            .unwrap_or_else(|| format!("sub_{:x}", self.entry)))
    }

    #[getter]
    fn size(&self) -> PyResult<u64> {
        let p = lock_proj(&self.project)?;
        Ok(p.analysis
            .as_ref()
            .and_then(|a| a.function_at(self.entry))
            .map(|f| f.size)
            .unwrap_or(0))
    }

    #[getter]
    fn call_count(&self) -> PyResult<usize> {
        let p = lock_proj(&self.project)?;
        Ok(p.analysis
            .as_ref()
            .and_then(|a| a.function_at(self.entry))
            .map(|f| f.call_count())
            .unwrap_or(0))
    }

    #[getter]
    fn instruction_count(&self) -> PyResult<usize> {
        let p = lock_proj(&self.project)?;
        Ok(p.analysis
            .as_ref()
            .and_then(|a| a.function_at(self.entry))
            .map(|f| f.instruction_count())
            .unwrap_or(0))
    }

    #[getter]
    fn block_count(&self) -> PyResult<usize> {
        let p = lock_proj(&self.project)?;
        Ok(p.analysis
            .as_ref()
            .and_then(|a| a.function_at(self.entry))
            .map(|f| f.blocks.len())
            .unwrap_or(0))
    }

    #[getter]
    fn callees(&self) -> PyResult<Vec<Addr>> {
        let p = lock_proj(&self.project)?;
        Ok(p.analysis
            .as_ref()
            .and_then(|a| a.function_at(self.entry))
            .map(|f| f.callees.clone())
            .unwrap_or_default())
    }

    #[getter]
    fn blocks(&self) -> PyResult<Vec<PyBasicBlock>> {
        let p = lock_proj(&self.project)?;
        Ok(p.analysis
            .as_ref()
            .and_then(|a| a.function_at(self.entry))
            .map(|f| f.blocks.iter().cloned().map(PyBasicBlock::from).collect())
            .unwrap_or_default())
    }

    #[getter]
    fn xrefs_to(&self) -> PyResult<Vec<PyXref>> {
        let p = lock_proj(&self.project)?;
        Ok(p.analysis
            .as_ref()
            .map(|a| {
                a.xrefs_to(self.entry)
                    .into_iter()
                    .copied()
                    .map(PyXref::from)
                    .collect()
            })
            .unwrap_or_default())
    }

    #[getter]
    fn comment(&self) -> PyResult<Option<String>> {
        Ok(lock_proj(&self.project)?
            .comment_at(self.entry)
            .map(str::to_string))
    }

    #[getter]
    fn color(&self) -> PyResult<Option<String>> {
        Ok(lock_proj(&self.project)?
            .color_at(self.entry)
            .map(str::to_string))
    }

    #[getter]
    fn bookmark(&self) -> PyResult<Option<String>> {
        Ok(lock_proj(&self.project)?
            .bookmark_at(self.entry)
            .map(str::to_string))
    }

    fn rename(&self, name: &str) -> PyResult<()> {
        lock_proj(&self.project)?
            .rename(self.entry, name)
            .map_err(to_py_err)
    }

    fn set_comment(&self, comment: &str) -> PyResult<()> {
        lock_proj(&self.project)?
            .set_comment(self.entry, comment)
            .map_err(to_py_err)
    }

    fn set_color(&self, color: &str) -> PyResult<()> {
        lock_proj(&self.project)?
            .set_color(self.entry, color)
            .map_err(to_py_err)
    }

    fn set_bookmark(&self, label: &str) -> PyResult<()> {
        lock_proj(&self.project)?
            .set_bookmark(self.entry, label)
            .map_err(to_py_err)
    }

    fn decompile(&self, py: Python<'_>) -> PyResult<PyDecompiledFunction> {
        let shared = Arc::clone(&self.project);
        let entry = self.entry;
        py.allow_threads(move || {
            let p = shared
                .lock()
                .map_err(|_| PyRuntimeError::new_err("project mutex poisoned"))?;
            let func = p
                .analysis
                .as_ref()
                .and_then(|a| a.function_at(entry))
                .ok_or_else(|| PyValueError::new_err(format!("function 0x{entry:x} not found")))?;
            Ok(PyDecompiledFunction::from(decompile_function(&p, func)))
        })
    }

    fn to_dot(&self) -> PyResult<String> {
        let p = lock_proj(&self.project)?;
        let func = p
            .analysis
            .as_ref()
            .and_then(|a| a.function_at(self.entry))
            .ok_or_else(|| {
                PyValueError::new_err(format!("function 0x{:x} not found", self.entry))
            })?;
        Ok(export_function_dot(func))
    }

    fn __repr__(&self) -> PyResult<String> {
        Ok(format!("<Function {} @ 0x{:x}>", self.name()?, self.entry))
    }
}

/// Snapshot of a basic block inside a function CFG.
#[pyclass(name = "BasicBlock")]
#[derive(Clone)]
pub struct PyBasicBlock {
    #[pyo3(get)]
    start: Addr,
    #[pyo3(get)]
    end: Addr,
    #[pyo3(get)]
    size: u64,
    #[pyo3(get)]
    instructions: Vec<PyInstruction>,
    #[pyo3(get)]
    successors: Vec<(Addr, String)>,
    #[pyo3(get)]
    predecessors: Vec<Addr>,
}

impl From<BasicBlock> for PyBasicBlock {
    fn from(b: BasicBlock) -> Self {
        let size = b.byte_size();
        Self {
            start: b.start,
            end: b.end,
            size,
            instructions: b.instructions.into_iter().map(PyInstruction::from).collect(),
            successors: b
                .successors
                .into_iter()
                .map(|(a, k)| (a, format!("{k:?}").to_ascii_lowercase()))
                .collect(),
            predecessors: b.predecessors,
        }
    }
}

#[pymethods]
impl PyBasicBlock {
    fn __repr__(&self) -> String {
        format!(
            "<BasicBlock 0x{:x}..0x{:x} ({} insns)>",
            self.start,
            self.end,
            self.instructions.len()
        )
    }
}

/// Snapshot of a decoded machine instruction.
#[pyclass(name = "Instruction")]
#[derive(Clone)]
pub struct PyInstruction {
    #[pyo3(get)]
    addr: Addr,
    raw_bytes: Vec<u8>,
    #[pyo3(get)]
    mnemonic: String,
    #[pyo3(get)]
    operands: String,
    #[pyo3(get)]
    data_refs: Vec<Addr>,
}

impl From<Instruction> for PyInstruction {
    fn from(i: Instruction) -> Self {
        Self {
            addr: i.addr,
            raw_bytes: i.bytes,
            mnemonic: i.mnemonic,
            operands: i.operands,
            data_refs: i.data_refs,
        }
    }
}

#[pymethods]
impl PyInstruction {
    #[getter]
    fn bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.raw_bytes)
    }

    #[getter]
    fn size(&self) -> usize {
        self.raw_bytes.len()
    }

    fn __repr__(&self) -> String {
        if self.operands.is_empty() {
            format!("<Instruction 0x{:x}: {}>", self.addr, self.mnemonic)
        } else {
            format!(
                "<Instruction 0x{:x}: {} {}>",
                self.addr, self.mnemonic, self.operands
            )
        }
    }
}

/// Directed cross-reference between two virtual addresses.
#[pyclass(name = "Xref")]
#[derive(Clone)]
pub struct PyXref {
    #[pyo3(get)]
    from_addr: Addr,
    #[pyo3(get)]
    to_addr: Addr,
    #[pyo3(get)]
    from_func: Option<Addr>,
    #[pyo3(get)]
    kind: String,
}

impl From<Xref> for PyXref {
    fn from(x: Xref) -> Self {
        let kind = match x.kind {
            XrefKind::Call => "call",
            XrefKind::Jump => "jump",
            XrefKind::Data => "data",
            XrefKind::String => "string",
        }
        .to_string();
        Self {
            from_addr: x.from_addr,
            to_addr: x.to_addr,
            from_func: x.from_func,
            kind,
        }
    }
}

#[pymethods]
impl PyXref {
    fn __repr__(&self) -> String {
        format!(
            "<Xref 0x{:x} -> 0x{:x} ({})>",
            self.from_addr, self.to_addr, self.kind
        )
    }
}

/// Printable string extracted from the binary.
#[pyclass(name = "ExtractedString")]
#[derive(Clone)]
pub struct PyExtractedString {
    #[pyo3(get)]
    addr: Addr,
    #[pyo3(get)]
    value: String,
    #[pyo3(get)]
    encoding: String,
    #[pyo3(get)]
    byte_len: usize,
    #[pyo3(get)]
    section: Option<String>,
}

impl From<ExtractedString> for PyExtractedString {
    fn from(s: ExtractedString) -> Self {
        let encoding = match s.encoding {
            StringEncoding::Ascii => "ascii",
            StringEncoding::Utf16Le => "utf16le",
        }
        .to_string();
        Self {
            addr: s.addr,
            value: s.value,
            encoding,
            byte_len: s.byte_len,
            section: s.section,
        }
    }
}

#[pymethods]
impl PyExtractedString {
    fn __repr__(&self) -> String {
        format!("<ExtractedString 0x{:x}: {:?}>", self.addr, self.value)
    }
}

/// Loadable virtual memory segment.
#[pyclass(name = "Segment")]
#[derive(Clone)]
pub struct PySegment {
    #[pyo3(get)]
    name: String,
    #[pyo3(get)]
    va_start: Addr,
    #[pyo3(get)]
    va_size: u64,
    #[pyo3(get)]
    file_offset: u64,
    #[pyo3(get)]
    file_size: u64,
    #[pyo3(get)]
    permissions: String,
}

impl From<Segment> for PySegment {
    fn from(s: Segment) -> Self {
        Self {
            name: s.name,
            va_start: s.va_start,
            va_size: s.va_size,
            file_offset: s.file_offset,
            file_size: s.file_size,
            permissions: s.permissions.to_string(),
        }
    }
}

#[pymethods]
impl PySegment {
    fn __repr__(&self) -> String {
        format!(
            "<Segment {} 0x{:x}..0x{:x} {}>",
            self.name,
            self.va_start,
            self.va_start.saturating_add(self.va_size),
            self.permissions
        )
    }
}

/// Decompiled C-like pseudocode and optimized P-Code IR for a function.
#[pyclass(name = "DecompiledFunction")]
#[derive(Clone)]
pub struct PyDecompiledFunction {
    #[pyo3(get)]
    func_entry: Addr,
    #[pyo3(get)]
    func_name: String,
    #[pyo3(get)]
    signature: String,
    #[pyo3(get)]
    code: String,
    #[pyo3(get)]
    pcode: String,
}

impl From<DecompiledFunction> for PyDecompiledFunction {
    fn from(d: DecompiledFunction) -> Self {
        Self {
            func_entry: d.func_entry,
            func_name: d.func_name,
            signature: d.signature,
            code: d.code,
            pcode: d.pcode,
        }
    }
}

#[pymethods]
impl PyDecompiledFunction {
    fn __repr__(&self) -> String {
        format!(
            "<DecompiledFunction {} @ 0x{:x}>",
            self.func_name, self.func_entry
        )
    }
}

/// Chimera Python extension module (`import chimera`).
#[pymodule]
fn chimera(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(open_binary, m)?)?;
    m.add_function(wrap_pyfunction!(open_project, m)?)?;
    m.add_function(wrap_pyfunction!(from_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(demangle, m)?)?;
    m.add_class::<PyProject>()?;
    m.add_class::<PyFunction>()?;
    m.add_class::<PyBasicBlock>()?;
    m.add_class::<PyInstruction>()?;
    m.add_class::<PyXref>()?;
    m.add_class::<PyExtractedString>()?;
    m.add_class::<PySegment>()?;
    m.add_class::<PyDecompiledFunction>()?;
    Ok(())
}
