from __future__ import annotations

import unittest
from unittest.mock import patch

from high_security_encryptor import unified_entry


class UnifiedEntryTests(unittest.TestCase):
    def test_no_arguments_open_the_module_gui(self) -> None:
        with patch.object(unified_entry, "_hide_console_when_launched_from_explorer") as hide_console:
            with patch.object(unified_entry, "gui_main", return_value=0) as gui_main:
                self.assertEqual(unified_entry.main([]), 0)
        hide_console.assert_called_once_with()
        gui_main.assert_called_once_with([])

    def test_gui_flag_opens_the_module_gui(self) -> None:
        with patch.object(unified_entry, "_hide_console_when_launched_from_explorer"):
            with patch.object(unified_entry, "gui_main", return_value=0) as gui_main:
                self.assertEqual(unified_entry.main(["--gui"]), 0)
        gui_main.assert_called_once_with([])

    def test_cli_arguments_reach_the_existing_cli(self) -> None:
        with patch.object(unified_entry, "cli_main", return_value=3) as cli_main:
            self.assertEqual(unified_entry.main(["validate-config", "--kind", "encrypt"]), 3)
        cli_main.assert_called_once_with(["validate-config", "--kind", "encrypt"])

    def test_hse2_helper_alias_reaches_its_existing_command(self) -> None:
        with patch.dict(unified_entry.HSE2_HELPER_COMMANDS, {"hse2-open": lambda args: 7}):
            self.assertEqual(unified_entry.main(["hse2-open", "--help"]), 7)

    def test_smoke_test_checks_main_and_hse2_gui_modules(self) -> None:
        with patch.object(unified_entry, "gui_main", return_value=0) as gui_main:
            with patch.object(unified_entry, "hse2_gui_main", return_value=0) as hse2_main:
                self.assertEqual(unified_entry.main(["--smoke-test"]), 0)
        gui_main.assert_called_once_with(["--smoke-test"])
        hse2_main.assert_called_once_with(["--smoke-test"])


if __name__ == "__main__":
    unittest.main()
