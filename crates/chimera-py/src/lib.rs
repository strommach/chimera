use pyo3::prelude::*;

/// Chimera Python extension module (`import chimera`).
#[pymodule]
fn chimera(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
