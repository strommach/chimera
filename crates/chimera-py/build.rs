fn main() {
    pyo3_build_config::use_pyo3_cfgs();
    #[cfg(feature = "extension-module")]
    pyo3_build_config::add_extension_module_link_args();
}
