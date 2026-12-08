#[cfg(target_os = "macos")]
mod macos_decompile {
    use std::fs;
    use std::process::Command;

    use chimera_core::{AnalysisOptions, LoadOptions, Project};
    use chimera_ir::decompile_function;

    const SAMPLE_C: &str = r#"
#include <stdio.h>

__attribute__((noinline))
int score(int x) {
    if (x > 10) {
        puts("SCORE_HIGH");
        putchar('!');
        return x + 1;
    }
    puts("SCORE_LOW");
    return x - 1;
}

int main(int argc, char** argv) {
    (void)argv;
    return score(argc);
}
"#;

    #[test]
    fn decompiles_compiled_clang_binaries_for_arm64_and_x86_64() {
        let tmp = std::env::temp_dir().join(format!("chimera_ir_test_{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        let src = tmp.join("score.c");
        fs::write(&src, SAMPLE_C).unwrap();

        for clang_arch in ["arm64", "x86_64"] {
            let bin = tmp.join(format!("score_{clang_arch}"));
            let status = Command::new("cc")
                .args([
                    "-O1",
                    "-arch",
                    clang_arch,
                    src.to_str().unwrap(),
                    "-o",
                    bin.to_str().unwrap(),
                ])
                .status()
                .expect("failed to run clang");
            assert!(status.success(), "clang failed for {clang_arch}");

            let mut proj = Project::open(&bin, &LoadOptions::default()).unwrap();
            proj.analyze(&AnalysisOptions::default()).unwrap();
            let func = proj
                .analysis
                .as_ref()
                .unwrap()
                .function_by_name("_score")
                .expect("_score should exist");

            let dec = decompile_function(&proj, func);
            assert!(
                dec.code.contains("if ("),
                "expected structured `if` for {clang_arch}, got:\n{}",
                dec.code
            );
            assert!(
                dec.code.contains("SCORE_HIGH"),
                "expected SCORE_HIGH string literal for {clang_arch}, got:\n{}",
                dec.code
            );
            assert!(
                dec.code.contains("SCORE_LOW"),
                "expected SCORE_LOW string literal for {clang_arch}, got:\n{}",
                dec.code
            );
            assert!(
                dec.code.contains("return"),
                "expected return statement for {clang_arch}, got:\n{}",
                dec.code
            );
            assert!(!dec.pcode.is_empty());
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
