"""Integration tests for Chimera's PyO3 Python bindings (`import chimera`)."""

import os
import tempfile
import unittest

import chimera


class TestChimeraPythonBindings(unittest.TestCase):
    def test_from_bytes_analysis_annotations_and_decompile(self):
        # x86_64: test edi, edi; je 0x100b; mov eax, 42; ret; nop; xor eax, eax; ret
        code = bytes([0x85, 0xFF, 0x74, 0x07, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x31, 0xC0, 0xC3])
        proj = chimera.from_bytes(code, arch="x86_64", raw=True, base=0x1000)
        self.assertEqual(proj.arch, "x86_64")
        self.assertEqual(proj.format, "Raw")

        proj.analyze()
        self.assertEqual(len(proj.functions), 1)
        func = proj.function_at(0x1000)
        self.assertIsNotNone(func)
        assert func is not None

        func.rename("check_flag")
        func.set_comment("Returns 42 if non-zero")
        func.set_color("#98c379")
        self.assertEqual(func.name, "check_flag")
        self.assertEqual(func.comment, "Returns 42 if non-zero")
        self.assertEqual(func.color, "#98c379")

        # Undo / redo color edit
        self.assertTrue(proj.undo())
        self.assertIsNone(func.color)
        self.assertTrue(proj.redo())
        self.assertEqual(func.color, "#98c379")

        # Decompile + DOT export
        dec = func.decompile()
        self.assertIn("if (arg1 == 0)", dec.code)
        self.assertIn("return 42;", dec.code)
        self.assertIn("digraph", func.to_dot())

    def test_open_macos_universal_binary_and_persist_redb(self):
        if not os.path.exists("/bin/ls"):
            self.skipTest("/bin/ls not available on this OS")

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "ls_arm64.chimera")

            proj = chimera.open_binary("/bin/ls", arch="aarch64")
            proj.analyze()
            self.assertEqual(proj.arch, "aarch64")
            self.assertGreater(len(proj.functions), 10)
            self.assertGreater(len(proj.strings), 10)

            # Verify README iteration pattern (`func.xrefs_to` -> `xref.from_addr`)
            xref_hits = 0
            for func in proj.functions:
                for xref in func.xrefs_to:
                    self.assertIsInstance(xref.from_addr, int)
                    xref_hits += 1
            self.assertGreater(xref_hits, 0)

            first_fn = proj.functions[0]
            first_entry = first_fn.entry
            first_fn.rename("py_renamed_fn")
            proj.save(db_path)
            proj.close()

            with chimera.open_project(db_path) as reopened:
                self.assertEqual(reopened.display_name(first_entry), "py_renamed_fn")
                dec = reopened.decompile(first_entry)
                self.assertIn("py_renamed_fn", dec.code)


if __name__ == "__main__":
    unittest.main()
