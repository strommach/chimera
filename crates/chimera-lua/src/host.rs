use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mlua::{Error as LuaError, Function as LuaFn, Lua, RegistryKey, VmState};

use crate::bindings::{LuaProject, SharedProject};
use crate::{LuaPluginError, Result};

/// Resource limits applied to the sandboxed Luau runtime.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// Maximum heap memory (in bytes) allocated by the Luau VM.
    pub memory_limit_bytes: usize,
    /// Maximum VM interrupt ticks allowed per script load or hook invocation (`None` = unlimited).
    pub interrupt_steps: Option<u64>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            memory_limit_bytes: 64 * 1024 * 1024, // 64 MiB
            interrupt_steps: Some(500_000),
        }
    }
}

/// Summary returned after invoking plugin lifecycle hooks.
#[derive(Debug, Clone, Default)]
pub struct PluginRunReport {
    pub hooks_executed: usize,
    pub logs: Vec<String>,
}

/// Embedded sandboxed Luau plugin host.
pub struct PluginHost {
    lua: Lua,
    config: SandboxConfig,
    step_counter: Arc<AtomicU64>,
    logs: Arc<Mutex<Vec<String>>>,
    on_binary_load: Arc<Mutex<Vec<RegistryKey>>>,
    on_analysis_complete: Arc<Mutex<Vec<RegistryKey>>>,
    loaded_scripts: Vec<String>,
}

impl PluginHost {
    /// Initializes a new sandboxed Luau runtime with the `chimera` global API.
    pub fn new(config: SandboxConfig) -> Result<Self> {
        let lua = Lua::new();
        lua.set_memory_limit(config.memory_limit_bytes)?;

        let step_counter = Arc::new(AtomicU64::new(0));
        if let Some(limit) = config.interrupt_steps {
            let counter_ref = Arc::clone(&step_counter);
            lua.set_interrupt(move |_| {
                let steps = counter_ref.fetch_add(1, Ordering::Relaxed) + 1;
                if steps > limit {
                    Err(LuaError::runtime(format!(
                        "plugin exceeded instruction limit ({limit} VM steps)"
                    )))
                } else {
                    Ok(VmState::Continue)
                }
            });
        }

        let logs = Arc::new(Mutex::new(Vec::new()));
        let on_binary_load = Arc::new(Mutex::new(Vec::<RegistryKey>::new()));
        let on_analysis_complete = Arc::new(Mutex::new(Vec::<RegistryKey>::new()));

        let chimera_tbl = lua.create_table()?;
        chimera_tbl.set("version", env!("CARGO_PKG_VERSION"))?;

        {
            let logs_ref = Arc::clone(&logs);
            let log_fn = lua.create_function(move |_, msg: String| {
                if let Ok(mut buf) = logs_ref.lock() {
                    buf.push(msg);
                }
                Ok(())
            })?;
            chimera_tbl.set("log", log_fn)?;
        }

        {
            let hex_fn = lua.create_function(|_, addr: u64| Ok(format!("0x{addr:x}")))?;
            chimera_tbl.set("hex", hex_fn)?;
        }

        {
            let hooks_ref = Arc::clone(&on_binary_load);
            let register_fn = lua.create_function(move |lua, callback: LuaFn| {
                let key = lua.create_registry_value(callback)?;
                if let Ok(mut hooks) = hooks_ref.lock() {
                    hooks.push(key);
                }
                Ok(())
            })?;
            chimera_tbl.set("on_binary_load", register_fn)?;
        }

        {
            let hooks_ref = Arc::clone(&on_analysis_complete);
            let register_fn = lua.create_function(move |lua, callback: LuaFn| {
                let key = lua.create_registry_value(callback)?;
                if let Ok(mut hooks) = hooks_ref.lock() {
                    hooks.push(key);
                }
                Ok(())
            })?;
            chimera_tbl.set("on_analysis_complete", register_fn)?;
        }

        lua.globals().set("chimera", chimera_tbl)?;

        // Enable Luau's built-in sandbox: freezes global tables/metatables and isolates script envs.
        lua.sandbox(true)?;

        Ok(Self {
            lua,
            config,
            step_counter,
            logs,
            on_binary_load,
            on_analysis_complete,
            loaded_scripts: Vec::new(),
        })
    }

    /// Returns the default user plugin directory (`~/.config/chimera/plugins`).
    pub fn default_plugins_dir() -> Option<PathBuf> {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return Some(PathBuf::from(xdg).join("chimera").join("plugins"));
            }
        }
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("chimera")
                .join("plugins")
        })
    }

    /// Evaluates a Luau plugin script from source text, registering any lifecycle hooks.
    pub fn load_script_str(&mut self, name: &str, source: &str) -> Result<()> {
        self.reset_steps();
        let res = self.lua.load(source).set_name(name).exec();
        self.map_lua_result(res)?;
        self.loaded_scripts.push(name.to_string());
        Ok(())
    }

    /// Loads and evaluates a Luau plugin file from disk.
    pub fn load_script_file(&mut self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let source = fs::read_to_string(path)?;
        let name = path.display().to_string();
        self.load_script_str(&name, &source)
    }

    /// Discovers and loads all `.lua` / `.luau` scripts in `dir` in sorted order.
    pub fn load_plugins_dir(&mut self, dir: impl AsRef<Path>) -> Result<Vec<PathBuf>> {
        let dir = dir.as_ref();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .map(|ext| {
                            ext.eq_ignore_ascii_case("lua") || ext.eq_ignore_ascii_case("luau")
                        })
                        .unwrap_or(false)
            })
            .collect();
        entries.sort();

        for path in &entries {
            self.load_script_file(path)?;
        }
        Ok(entries)
    }

    /// Runs all registered `chimera.on_binary_load` callbacks against `project`.
    pub fn run_on_binary_load(&mut self, project: SharedProject) -> Result<PluginRunReport> {
        self.run_hook_list(Arc::clone(&self.on_binary_load), project)
    }

    /// Runs all registered `chimera.on_analysis_complete` callbacks against `project`.
    pub fn run_on_analysis_complete(&mut self, project: SharedProject) -> Result<PluginRunReport> {
        self.run_hook_list(Arc::clone(&self.on_analysis_complete), project)
    }

    fn run_hook_list(
        &mut self,
        hooks_arc: Arc<Mutex<Vec<RegistryKey>>>,
        project: SharedProject,
    ) -> Result<PluginRunReport> {
        let count = hooks_arc.lock().map(|h| h.len()).unwrap_or(0);

        let mut executed = 0usize;
        for idx in 0..count {
            self.reset_steps();
            let func: LuaFn = {
                let hooks = hooks_arc
                    .lock()
                    .map_err(|_| LuaError::runtime("hooks mutex poisoned"))?;
                self.lua.registry_value(&hooks[idx])?
            };
            let handle = LuaProject(Arc::clone(&project));
            let res = func.call::<()>(handle);
            self.map_lua_result(res)?;
            executed += 1;
        }

        let logs = self.drain_logs();
        Ok(PluginRunReport {
            hooks_executed: executed,
            logs,
        })
    }

    pub fn loaded_scripts(&self) -> &[String] {
        &self.loaded_scripts
    }

    pub fn drain_logs(&self) -> Vec<String> {
        self.logs
            .lock()
            .map(|mut buf| std::mem::take(&mut *buf))
            .unwrap_or_default()
    }

    fn reset_steps(&self) {
        self.step_counter.store(0, Ordering::Relaxed);
    }

    fn map_lua_result<T>(&self, res: mlua::Result<T>) -> Result<T> {
        match res {
            Ok(v) => Ok(v),
            Err(err) => {
                if let Some(limit) = self.config.interrupt_steps {
                    if self.step_counter.load(Ordering::Relaxed) > limit {
                        return Err(LuaPluginError::InstructionLimitExceeded(limit));
                    }
                }
                Err(LuaPluginError::Lua(err))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chimera_core::{AnalysisOptions, Arch, LoadOptions, Project};

    fn sample_project() -> SharedProject {
        // Two functions at 0x1_0000_1000 (tests >32-bit addresses in Luau!) and 0x1_0000_1020.
        // 0x1_0000_1000: call 0x1_0000_1020 (e8 1b 00 00 00); ret (c3)
        // 0x1_0000_1020: mov eax, 1 (b8 01 00 00 00); ret (c3)
        let mut code = vec![0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3];
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
        // Append ChaCha20 constant
        code.extend_from_slice(b"expand 32-byte k");

        let mut proj = Project::from_bytes(
            code,
            &LoadOptions {
                arch_hint: Some(Arch::X86_64),
                base_addr: 0x1_0000_1000,
                force_raw: true,
            },
        )
        .unwrap();
        proj.analyze(&AnalysisOptions::default()).unwrap();
        Arc::new(Mutex::new(proj))
    }

    #[test]
    fn readme_style_plugin_mutates_project_and_preserves_64bit_addrs() {
        let proj = sample_project();
        let mut host = PluginHost::new(SandboxConfig::default()).unwrap();

        host.load_script_str(
            "test_plugin.lua",
            r##"
            chimera.on_analysis_complete(function(project)
                chimera.log("arch=" .. project:arch())
                for _, func in ipairs(project:functions()) do
                    if func:call_count() >= 1 then
                        func:set_comment("Calls helper at " .. chimera.hex(func:callees()[1]))
                        func:set_color("#e06c75")
                    end
                end
                local hits = project:find_bytes("expand 32-byte k")
                for _, addr in ipairs(hits) do
                    project:set_bookmark(addr, "ChaCha20 sigma constant")
                end
            end)
            "##,
        )
        .unwrap();

        let report = host.run_on_analysis_complete(Arc::clone(&proj)).unwrap();
        assert_eq!(report.hooks_executed, 1);
        assert_eq!(report.logs, vec!["arch=x86_64"]);

        let p = proj.lock().unwrap();
        assert_eq!(
            p.comment_at(0x1_0000_1000),
            Some("Calls helper at 0x100001020")
        );
        assert_eq!(p.color_at(0x1_0000_1000), Some("#e06c75"));
        assert_eq!(
            p.bookmark_at(0x1_0000_1026),
            Some("ChaCha20 sigma constant")
        );
    }

    #[test]
    fn sandbox_stops_infinite_loop_and_blocks_unsafe_globals() {
        let mut host = PluginHost::new(SandboxConfig {
            memory_limit_bytes: 16 * 1024 * 1024,
            interrupt_steps: Some(1_000),
        })
        .unwrap();

        // Confirm io/os are not exposed in Luau sandbox.
        host.load_script_str(
            "check_sandbox.lua",
            r#"
            assert(io == nil, "io must not exist")
            assert(dofile == nil, "dofile must not exist")
            assert(loadfile == nil, "loadfile must not exist")
            "#,
        )
        .unwrap();

        // Confirm infinite loop trips instruction limit cleanly.
        let err = host
            .load_script_str("hang.lua", "while true do end")
            .unwrap_err();
        assert!(matches!(err, LuaPluginError::InstructionLimitExceeded(1_000)));
    }

    #[test]
    fn on_binary_load_and_find_pattern_work() {
        let proj = sample_project();
        let mut host = PluginHost::new(SandboxConfig::default()).unwrap();
        host.load_script_str(
            "pattern.lua",
            r#"
            chimera.on_binary_load(function(project)
                local hits = project:find_pattern("b8 ?? 00 00 00 c3")
                for _, addr in ipairs(hits) do
                    chimera.log("pattern@" .. chimera.hex(addr))
                end
            end)
            "#,
        )
        .unwrap();
        let report = host.run_on_binary_load(proj).unwrap();
        assert_eq!(report.hooks_executed, 1);
        assert_eq!(report.logs, vec!["pattern@0x100001020"]);
    }
}
