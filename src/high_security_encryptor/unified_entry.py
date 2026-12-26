"""Single Windows entry point for the module launcher and command-line tools."""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Callable

from .cli import main as cli_main
from .gui_hse2_entry import main as gui_main
from .hse2_access_cli import main as hse2_access_main
from .hse2_archive_validate_cli import main as hse2_archive_validate_main
from .hse2_create_cli import main as hse2_create_main
from .hse2_gui_launcher import main as hse2_gui_main
from .hse2_header_backup_cli import main as hse2_header_backup_main
from .hse2_inspect_cli import main as hse2_inspect_main
from .hse2_open_cli import main as hse2_open_main
from .hse2_wrapper_cli import main as hse2_wrapper_main


HSE2_HELPER_COMMANDS: dict[str, Callable[[list[str] | None], int]] = {
    "hse2-create": hse2_create_main,
    "hse2-open": hse2_open_main,
    "hse2-archive-validate": hse2_archive_validate_main,
    "hse2-header-backup": hse2_header_backup_main,
    "hse2-inspect": hse2_inspect_main,
    "hse2-wrapper": hse2_wrapper_main,
    "hse2-access": hse2_access_main,
}


def _hide_console_when_launched_from_explorer() -> None:
    """Hide the console allocated for double-click GUI launches only."""

    if sys.platform != "win32":
        return
    kernel32 = ctypes.windll.kernel32
    console = kernel32.GetConsoleWindow()
    if not console:
        return

    process_ids = (ctypes.c_uint32 * 16)()
    attached_process_count = kernel32.GetConsoleProcessList(process_ids, len(process_ids))
    if attached_process_count <= 1:
        ctypes.windll.user32.ShowWindow(console, 0)


def main(argv: list[str] | None = None) -> int:
    """Open the GUI without arguments, or route command-line work to its module."""

    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--smoke-test"]:
        gui_main(["--smoke-test"])
        return hse2_gui_main(["--smoke-test"])
    if not args or args == ["--gui"]:
        _hide_console_when_launched_from_explorer()
        return gui_main([])

    helper = HSE2_HELPER_COMMANDS.get(args[0])
    if helper is not None:
        return helper(args[1:])
    return cli_main(args)


if __name__ == "__main__":
    raise SystemExit(main())
