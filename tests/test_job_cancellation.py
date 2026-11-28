from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from high_security_encryptor.api import decrypt_file_streaming, encrypt_file_streaming
from high_security_encryptor.gui import run_quick_action


class SafeCancellationTests(unittest.TestCase):
    def test_cancelled_encryption_keeps_source_and_existing_target_and_cleans_staging(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "source.bin"
            target = root / "target.hse"
            original = b"source payload" * 400
            source.write_bytes(original)
            target.write_bytes(b"previous target")
            checks = 0

            def cancel_after_first_chunk() -> None:
                nonlocal checks
                checks += 1
                if checks == 2:
                    raise RuntimeError("cancel")

            with self.assertRaisesRegex(RuntimeError, "cancel"):
                encrypt_file_streaming(source, target, "test phrase", cancel_check=cancel_after_first_chunk)

            self.assertEqual(source.read_bytes(), original)
            self.assertEqual(target.read_bytes(), b"previous target")
            self.assertEqual(list(root.glob(".target.hse.*.tmp")), [])

    def test_cancelled_decryption_does_not_publish_partial_plaintext(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "source.bin"
            encrypted = root / "source.hse"
            target = root / "restored.bin"
            source.write_bytes(b"many chunks" * 500)
            encrypt_file_streaming(source, encrypted, "test phrase")
            checks = 0

            def cancel_during_restore() -> None:
                nonlocal checks
                checks += 1
                if checks == 2:
                    raise RuntimeError("cancel")

            with self.assertRaisesRegex(RuntimeError, "cancel"):
                decrypt_file_streaming(encrypted, target, "test phrase", cancel_check=cancel_during_restore)

            self.assertFalse(target.exists())
            self.assertEqual(source.read_bytes(), b"many chunks" * 500)
            self.assertEqual(list(root.glob(".restored.bin.*.tmp")), [])

    def test_stale_confirmed_target_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "source.bin"
            target = root / "planned.hse"
            source.write_bytes(b"source bytes")
            target.write_bytes(b"created after the plan was confirmed")

            with self.assertRaises(FileExistsError):
                run_quick_action("encrypt", source, "test phrase", planned_output_path=target)

            self.assertEqual(target.read_bytes(), b"created after the plan was confirmed")
            self.assertEqual(source.read_bytes(), b"source bytes")
            self.assertEqual(list(root.glob(".planned.hse.*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
