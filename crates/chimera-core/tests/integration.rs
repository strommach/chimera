#[cfg(target_os = "macos")]
mod macos_integration {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use chimera_core::{
        export_analysis_json, export_function_dot, AnalysisOptions, Arch, BinaryFormat,
        LoadOptions, Project, XrefKind,
    };

    const SAMPLE_C: &str = r#"
#include <stdio.h>

__attribute__((noinline))
int helper_add(int a, int b) {
    return a * 3 + b;
}

__attribute__((noinline))
int classify(int x) {
    if (x > 10) {
        puts("CHIMERA_HIGH_VALUE");
        return x + 1;
    } else if (x < 0) {
        puts("CHIMERA_NEGATIVE_VALUE");
        return -x;
    }
    puts("CHIMERA_NORMAL_VALUE");
    return x;
}

int main(int argc, char** argv) {
    (void)argv;
    int sum = 0;
    for (int i = 0; i < argc + 4; ++i) {
        sum += helper_add(i, argc);
    }
    return classify(sum) & 0xff;
}
"#;

    #[test]
    fn compile_and_analyze_macho_both_aarch64_and_x86_64() {
        let tmp_dir = std::env::temp_dir().join(format!("chimera_test_{}", std::process::id()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let src_path = tmp_dir.join("sample.c");
        fs::write(&src_path, SAMPLE_C).unwrap();

        for (clang_arch, expected_arch) in [("arm64", Arch::AArch64), ("x86_64", Arch::X86_64)] {
            let bin_path = tmp_dir.join(format!("sample_{clang_arch}"));
            let status = Command::new("cc")
                .args([
                    "-O1",
                    "-arch",
                    clang_arch,
                    src_path.to_str().unwrap(),
                    "-o",
                    bin_path.to_str().unwrap(),
                ])
                .status()
                .expect("failed to invoke clang");
            assert!(status.success(), "cc failed for {clang_arch}");

            let mut project = Project::open(&bin_path, &LoadOptions::default()).unwrap();
            assert_eq!(project.image.format, BinaryFormat::MachO);
            assert_eq!(project.image.arch, expected_arch);

            project.analyze(&AnalysisOptions::default()).unwrap();
            let analysis = project.analysis.as_ref().unwrap();

            // Verify functions were recovered with CFGs.
            let main_fn = analysis
                .function_by_name("_main")
                .expect("_main should be discovered");
            let classify_fn = analysis
                .function_by_name("_classify")
                .expect("_classify should be discovered");
            let helper_fn = analysis
                .function_by_name("_helper_add")
                .expect("_helper_add should be discovered");

            assert!(
                classify_fn.blocks.len() >= 3,
                "expected multi-block CFG for _classify ({clang_arch}), got {}",
                classify_fn.blocks.len()
            );
            assert!(
                main_fn.blocks.len() >= 2,
                "expected loop CFG for _main ({clang_arch}), got {}",
                main_fn.blocks.len()
            );
            assert!(helper_fn.instruction_count() >= 2);

            // Verify call xrefs from _main -> _classify and _helper_add.
            assert!(
                analysis
                    .xrefs_to(classify_fn.entry)
                    .iter()
                    .any(|x| x.kind == XrefKind::Call && x.from_func == Some(main_fn.entry)),
                "expected call xref from _main to _classify ({clang_arch})"
            );
            assert!(
                analysis
                    .xrefs_to(helper_fn.entry)
                    .iter()
                    .any(|x| x.kind == XrefKind::Call && x.from_func == Some(main_fn.entry)),
                "expected call xref from _main to _helper_add ({clang_arch})"
            );

            // Verify string extraction and string xrefs from _classify.
            let high_str = analysis
                .strings
                .iter()
                .find(|s| s.value == "CHIMERA_HIGH_VALUE")
                .expect("expected CHIMERA_HIGH_VALUE string");
            assert!(
                analysis
                    .xrefs_to(high_str.addr)
                    .iter()
                    .any(|x| x.kind == XrefKind::String && x.from_func == Some(classify_fn.entry)),
                "expected string xref from _classify to CHIMERA_HIGH_VALUE ({clang_arch})"
            );

            // Verify JSON and DOT exporters.
            let json = export_analysis_json(&project.image, analysis).unwrap();
            assert!(json.contains("CHIMERA_HIGH_VALUE"));
            let dot = export_function_dot(classify_fn);
            assert!(dot.starts_with("digraph \"_classify\""));
            assert!(dot.contains("->"));

            // Verify .chimera redb persistence, incremental annotations, and instant reload.
            let classify_addr = classify_fn.entry;
            let expected_func_count = analysis.functions.len();
            let expected_xref_count = analysis.xrefs.len();
            let db_path = tmp_dir.join(format!("sample_{clang_arch}.chimera"));
            project.save_as(&db_path).unwrap();
            project.rename(classify_addr, "score_classifier").unwrap();
            project
                .set_comment(classify_addr, "Categorizes sum into 3 buckets")
                .unwrap();
            project.set_color(classify_addr, "#e06c75").unwrap();
            drop(project);

            let reloaded = Project::open_saved(&db_path, None).unwrap();
            let cached = reloaded.analysis.as_ref().expect("cached analysis");
            assert_eq!(cached.functions.len(), expected_func_count);
            assert_eq!(cached.xrefs.len(), expected_xref_count);
            assert_eq!(
                cached.function_at(classify_addr).unwrap().name,
                "score_classifier"
            );
            assert_eq!(
                reloaded.comment_at(classify_addr),
                Some("Categorizes sum into 3 buckets")
            );
            assert_eq!(reloaded.color_at(classify_addr), Some("#e06c75"));
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn analyze_system_universal_binary_both_slices() {
        let ls_path = Path::new("/bin/ls");
        if !ls_path.exists() {
            return;
        }
        for arch in [Arch::AArch64, Arch::X86_64] {
            let mut project = Project::open(
                ls_path,
                &LoadOptions {
                    arch_hint: Some(arch),
                    ..Default::default()
                },
            )
            .unwrap();
            project.analyze(&AnalysisOptions::default()).unwrap();
            let analysis = project.analysis.as_ref().unwrap();
            assert!(
                analysis.functions.len() >= 10,
                "expected >= 10 functions in /bin/ls ({arch}), got {}",
                analysis.functions.len()
            );
            assert!(
                !analysis.xrefs.is_empty(),
                "expected xrefs in /bin/ls ({arch})"
            );
            assert!(
                !analysis.strings.is_empty(),
                "expected strings in /bin/ls ({arch})"
            );
        }
    }
}
