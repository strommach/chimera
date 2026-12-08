use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chimera_core::{AnalysisOptions, Arch, LoadOptions, Project};
use chimera_lua::{PluginHost, SandboxConfig};

fn workspace_plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("plugins")
}

#[test]
fn official_find_crypto_constants_detects_aes_sbox_and_annotates_caller() {
    // 0x1000: lea rax, [rip + 0x19] (48 8d 05 19 00 00 00) -> 0x1007 + 0x19 = 0x1020
    // 0x1007: ret (c3)
    // 0x1020: AES Forward S-Box prefix (16 bytes)
    let mut blob = vec![0x48, 0x8d, 0x05, 0x19, 0x00, 0x00, 0x00, 0xc3];
    blob.resize(0x20, 0x90);
    blob.extend_from_slice(&[
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76,
    ]);

    let tmp = std::env::temp_dir().join(format!("chimera_lua_crypto_{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let bin_path = tmp.join("aes_sample.bin");
    let db_path = tmp.join("aes_sample.chimera");
    std::fs::write(&bin_path, &blob).unwrap();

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

    let mut host = PluginHost::new(SandboxConfig::default()).unwrap();
    let loaded = host.load_plugins_dir(workspace_plugins_dir()).unwrap();
    assert!(loaded.len() >= 2);

    let shared = Arc::new(Mutex::new(proj));
    let report = host.run_on_analysis_complete(Arc::clone(&shared)).unwrap();
    drop(host);

    assert!(report
        .logs
        .iter()
        .any(|l| l.contains("AES Forward S-Box at 0x1020")));

    let mut proj = Arc::try_unwrap(shared).unwrap().into_inner().unwrap();
    assert_eq!(proj.bookmark_at(0x1020), Some("AES Forward S-Box"));
    assert_eq!(proj.color_at(0x1000), Some("#d19a66"));
    assert!(proj
        .comment_at(0x1000)
        .unwrap()
        .contains("AES Forward S-Box"));

    // Verify plugin annotations survive save_as -> open_saved roundtrip.
    proj.save_as(&db_path).unwrap();
    drop(proj);
    let reopened = Project::open_saved(&db_path, None).unwrap();
    assert_eq!(reopened.bookmark_at(0x1020), Some("AES Forward S-Box"));
    assert_eq!(reopened.color_at(0x1000), Some("#d19a66"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn official_highlight_calls_flags_high_fanout_unnamed_function() {
    // Entry at 0x1000 calls wrapper at 0x1020 (`sub_1020`).
    // `sub_1020` makes 16 distinct direct calls to 0x1100, 0x1104, ..., 0x113c.
    let mut blob = vec![0x90u8; 0x180];

    // 0x1000: call 0x1020 (rel32 = 0x1b); ret
    blob[0x00..0x06].copy_from_slice(&[0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3]);

    // 0x1020: 16 x `call 0x1100 + 4*i` (5 bytes each) + `ret`
    let mut off = 0x20usize;
    for i in 0..16u32 {
        let insn_va = 0x1000u64 + off as u64;
        let target_va = 0x1100u64 + (i as u64) * 4;
        let rel = (target_va as i64 - (insn_va as i64 + 5)) as i32;
        blob[off] = 0xe8;
        blob[off + 1..off + 5].copy_from_slice(&rel.to_le_bytes());
        off += 5;
        // Stub callee: `ret`
        blob[0x100 + (i as usize) * 4] = 0xc3;
    }
    blob[off] = 0xc3;

    let mut proj = Project::from_bytes(
        blob,
        &LoadOptions {
            arch_hint: Some(Arch::X86_64),
            base_addr: 0x1000,
            force_raw: true,
        },
    )
    .unwrap();
    proj.analyze(&AnalysisOptions::default()).unwrap();

    let mut host = PluginHost::new(SandboxConfig::default()).unwrap();
    host.load_script_file(workspace_plugins_dir().join("highlight_calls.lua"))
        .unwrap();

    let shared = Arc::new(Mutex::new(proj));
    let report = host.run_on_analysis_complete(Arc::clone(&shared)).unwrap();
    drop(host);

    assert!(report.logs.iter().any(|l| l.contains("Flagged 1")));
    let p = shared.lock().unwrap();
    assert_eq!(
        p.comment_at(0x1020),
        Some("High-complexity wrapper candidate")
    );
    assert_eq!(p.color_at(0x1020), Some("#e06c75"));
}
