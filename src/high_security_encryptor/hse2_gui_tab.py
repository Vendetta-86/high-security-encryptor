"""Reusable Tkinter tab component for explicit HSE2 workflows.

The component is intentionally isolated from the main GUI module so that the HSE2
experimental UI can be reviewed and tested before being wired into the existing
large Tkinter application.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import shutil
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Callable

from .dpapi_guidance import DPAPI_LOCAL_MACHINE_SCOPE_WARNING, DPAPI_WRAPPER_PORTABILITY_WARNING
from .hse2.access_management import DESTROY_ACCESS_CONFIRMATION_PHRASE
from .hse2.container_v4_crypto import V4_DESCRIPTOR_SIZE, V4_MAX_RECORDS, V4_RECORD_SIZE
from .hse2.container_v4_header import V4_PUBLIC_HEADER_SIZE
from .hse2_gui_actions import (
    HSE2_GUI_ACTION_HELP,
    HSE2_GUI_ACTION_LABELS,
    HSE2GuiCommandPlan,
    build_hse2_gui_command,
)


RunCommand = Callable[[HSE2GuiCommandPlan], None]
FieldWidgets = tuple[tk.Widget, ...]

HSE2_NEW_OUTPUT_ACTIONS = frozenset({
    "archive-create",
    "v4-create",
    "v5-create",
    "v4-replace",
    "v5-replace",
    "v5-password-update",
    "v5-compact",
    "v4-to-v5",
    "header-backup-export",
    "generate-keyfile",
    "dpapi-protect",
})


HSE2_GUI_FIELD_VISIBILITY: dict[str, frozenset[str]] = {
    "encrypt-config": frozenset({"config_path"}),
    "decrypt-config": frozenset({"config_path"}),
    "archive-create": frozenset({
        "root_path", "output_path", "password_file", "keyfile_path", "archive_profile", "archive_format_version",
        "archive_chunk_size", "new_wrapper_dpapi", "force", "archive_pad_last_chunk", "paranoid_warning", "dpapi_warning",
        "archive_validate_after_create",
        "archive_password", "archive_password_confirmation",
    }),
    "archive-open": frozenset({
        "input_path", "output_path", "password_file", "keyfile_path", "allow_dpapi", "force",
        "archive_validate_before_open", "dpapi_warning", "archive_password",
    }),
    "archive-validate": frozenset({
        "input_path", "password_file", "keyfile_path", "allow_dpapi", "dpapi_warning", "archive_password",
    }),
    "validate": frozenset(
        {
            "config_path",
            "validation_report_output",
            "validation_summary_only",
            "validation_exit_code_on_failure",
        }
    ),
    "inspect": frozenset({"input_path"}),
    "header-backup-export": frozenset({"input_path", "output_path", "force"}),
    "rotate-keyfile": frozenset({"config_path"}),
    "generate-keyfile": frozenset({"output_path", "size", "force", "paranoid_warning"}),
    "dpapi-protect": frozenset({"input_path", "output_path", "scope", "force", "dpapi_warning"}),
    "wrapper-list": frozenset({"input_path"}),
    "wrapper-add": frozenset({
        "input_path", "output_path", "wrapper_id", "password_file", "keyfile_path", "new_password_file",
        "new_keyfile_path", "new_kdf_profile", "new_label", "allow_dpapi", "new_wrapper_dpapi", "force",
        "paranoid_warning", "dpapi_warning",
    }),
    "wrapper-remove": frozenset(
        {"input_path", "output_path", "wrapper_id", "password_file", "keyfile_path", "allow_dpapi", "force", "paranoid_warning"}
    ),
    "wrapper-rewrap": frozenset({
        "input_path", "output_path", "wrapper_id", "new_wrapper_id", "password_file", "keyfile_path",
        "new_password_file", "new_keyfile_path", "new_kdf_profile", "new_label", "allow_dpapi",
        "new_wrapper_dpapi", "force", "paranoid_warning",
        "dpapi_warning",
    }),
    "access-destroy": frozenset(
        {"input_path", "output_path", "password_file", "keyfile_path", "allow_dpapi", "access_confirmation_phrase", "danger_text", "force", "paranoid_warning"}
    ),
    "v4-create": frozenset({"output_path", "primary_file_spec", "secondary_file_spec", "capacity_records", "v4_capacity_summary", "primary_password", "primary_password_confirmation", "secondary_password", "secondary_password_confirmation", "force", "v4_warning"}),
    "v4-open": frozenset({"input_path", "output_path", "archive_password", "v4_warning"}),
    "v4-replace": frozenset({"input_path", "output_path", "replace_file_spec", "archive_password", "force", "v4_warning"}),
    "v5-create": frozenset({"output_path", "primary_file_spec", "secondary_file_spec", "primary_password", "primary_password_confirmation", "secondary_password", "secondary_password_confirmation", "force", "v5_warning"}),
    "v5-open": frozenset({"input_path", "output_path", "archive_password", "v5_warning"}),
    "v5-verify": frozenset({"input_path", "archive_password", "v5_warning"}),
    "v5-preview": frozenset({"input_path", "output_path", "archive_password", "v5_warning"}),
    "v5-password-update": frozenset({
        "input_path", "output_path", "current_view_password", "new_view_password",
        "new_view_password_confirmation", "force", "v5_warning",
    }),
    "v5-replace": frozenset({"input_path", "output_path", "replace_file_spec", "archive_password", "force", "v5_warning"}),
    "v5-compact": frozenset({"input_path", "output_path", "primary_password", "secondary_password", "force", "v5_warning"}),
    "v4-to-v5": frozenset({"input_path", "output_path", "primary_password", "secondary_password", "force", "v5_warning"}),
}

_OPTION_FIELD_ORDER = (
    "force",
    "validation_summary_only",
    "validation_exit_code_on_failure",
    "allow_dpapi",
    "new_wrapper_dpapi",
    "archive_pad_last_chunk",
    "archive_validate_after_create",
    "archive_validate_before_open",
)

_HSE2_KDF_PROFILE_LABELS = {
    "compatible": "兼容旧设备",
    "hardened": "推荐高安全",
    "paranoid": "极高安全",
}

_OUTPUT_PATH_LABELS = {
    "archive-open": "恢复目录路径",
    "v4-open": "恢复目录路径",
    "v5-open": "恢复目录路径",
    "v5-preview": "预览目标目录路径",
}


def output_path_label_for_action(action: str) -> str:
    """Return a path label that reflects whether an action writes a file or directory."""

    normalized_action = hse2_gui_action_key_from_display(action)
    return _OUTPUT_PATH_LABELS.get(normalized_action, "输出文件")

HEADER_BACKUP_RECOVERY_WARNING = (
    "重要：header backup 只用于恢复容器头部，不能恢复或替代解锁所需的密码、keyfile 或 DPAPI 访问条件。"
    "建议在创建归档后立即导出，并将备份与 .hse2 容器分开保存；同时继续保管原有解锁因子。"
)


def estimate_v4_container_size(capacity_records: int) -> int:
    """Return the exact fixed v4 container length for a valid record capacity."""

    if type(capacity_records) is not int or not 2 <= capacity_records <= V4_MAX_RECORDS or capacity_records % 2:
        raise ValueError("v4 固定记录容量必须是 2 到 65,536 之间的偶数。")
    return V4_PUBLIC_HEADER_SIZE + 2 * V4_DESCRIPTOR_SIZE + capacity_records * V4_RECORD_SIZE


def _available_bytes_for_output(output_path: str) -> int | None:
    if not output_path.strip():
        return None
    directory = Path(output_path).expanduser().parent
    while not directory.exists() and directory != directory.parent:
        directory = directory.parent
    try:
        return shutil.disk_usage(directory).free if directory.exists() else None
    except OSError:
        return None


def format_v4_capacity_summary(capacity_records: int, output_path: str = "") -> str:
    """Explain v4's fixed output size and optionally compare it with free disk space."""

    try:
        required_bytes = estimate_v4_container_size(capacity_records)
    except ValueError:
        return "容量必须是 2 到 65,536 之间的偶数；修正后才能估算输出大小。"

    required_mib = required_bytes / (1024 * 1024)
    summary = f"预计容器大小：{required_bytes:,} 字节（{required_mib:.1f} MiB）；每个视图可用 {capacity_records // 2} 条记录。"
    available_bytes = _available_bytes_for_output(output_path)
    if available_bytes is not None:
        available_mib = available_bytes / (1024 * 1024)
        if available_bytes < required_bytes:
            summary = f"低空间警告：目标磁盘可用 {available_mib:.1f} MiB，少于预计输出大小。{summary}"
        else:
            summary += f" 目标磁盘可用 {available_mib:.1f} MiB。"
    return summary


def hse2_kdf_profile_display_values() -> tuple[str, ...]:
    return tuple(_HSE2_KDF_PROFILE_LABELS.values())


def hse2_kdf_profile_key_from_display(value: str) -> str:
    normalized = value.strip()
    if normalized in _HSE2_KDF_PROFILE_LABELS:
        return normalized
    for key, label in _HSE2_KDF_PROFILE_LABELS.items():
        if normalized == label:
            return key
    raise ValueError("请选择有效的 HSE2 密码 wrapper 安全等级。")


def should_show_paranoid_profile_warning(
    action: str, new_profile: str, new_password_file: str, *, has_typed_password: bool = False
) -> bool:
    return (
        hse2_gui_action_key_from_display(action) in {"archive-create", "wrapper-add", "wrapper-rewrap"}
        and hse2_kdf_profile_key_from_display(new_profile) == "paranoid"
        and (bool(new_password_file.strip()) or has_typed_password)
    )


def dpapi_warning_for_state(action: str, scope: str, new_wrapper_dpapi: bool) -> str | None:
    normalized_action = hse2_gui_action_key_from_display(action)
    if normalized_action == "dpapi-protect" and scope == "local_machine":
        return DPAPI_LOCAL_MACHINE_SCOPE_WARNING
    if normalized_action in {"archive-create", "archive-open", "archive-validate", "wrapper-add", "wrapper-rewrap"} and new_wrapper_dpapi:
        return DPAPI_WRAPPER_PORTABILITY_WARNING
    return None


@dataclass(frozen=True)
class HSE2GuiTabState:
    """Serializable field values collected by the HSE2 experimental tab."""

    action: str
    config_path: str = ""
    root_path: str = ""
    input_path: str = ""
    output_path: str = ""
    size: int = 32
    force: bool = False
    scope: str = "current_user"
    validation_report_output: str = ""
    validation_summary_only: bool = False
    validation_exit_code_on_failure: bool = False
    wrapper_id: str = ""
    password_file: str = ""
    keyfile_path: str = ""
    allow_dpapi: bool = False
    new_wrapper_id: str = ""
    new_password_file: str = ""
    new_keyfile_path: str = ""
    new_kdf_profile: str = "hardened"
    new_label: str = ""
    new_wrapper_dpapi: bool = False
    archive_profile: str = "hardened"
    archive_format_version: str = "2"
    archive_chunk_size: int = 1024 * 1024
    archive_pad_last_chunk: bool = False
    archive_validate_after_create: bool = False
    archive_validate_before_open: bool = True
    archive_password: str = field(default="", repr=False)
    archive_password_confirmation: str = field(default="", repr=False)
    access_confirmation_phrase: str = ""
    primary_file_spec: str = ""
    secondary_file_spec: str = ""
    capacity_records: int = 2
    primary_password: str = field(default="", repr=False)
    primary_password_confirmation: str = field(default="", repr=False)
    secondary_password: str = field(default="", repr=False)
    secondary_password_confirmation: str = field(default="", repr=False)
    current_view_password: str = field(default="", repr=False)
    new_view_password: str = field(default="", repr=False)
    new_view_password_confirmation: str = field(default="", repr=False)
    replace_file_spec: str = ""


def hse2_gui_action_display_values() -> tuple[str, ...]:
    """Return localized action labels for the HSE2 action combobox."""

    return tuple(HSE2_GUI_ACTION_LABELS[action] for action in HSE2_GUI_FIELD_VISIBILITY)


def hse2_gui_action_key_from_display(value: str) -> str:
    """Resolve a localized action label or stable action key to the stable action key."""

    normalized = value.strip()
    if normalized in HSE2_GUI_FIELD_VISIBILITY:
        return normalized
    for action, label in HSE2_GUI_ACTION_LABELS.items():
        if normalized == label:
            return action
    raise ValueError("请选择有效的 HSE2 实验操作。")


def hse2_gui_action_display_label(action: str) -> str:
    """Return the localized combobox label for an HSE2 action key or label."""

    return HSE2_GUI_ACTION_LABELS[hse2_gui_action_key_from_display(action)]


def hse2_gui_action_help_text(action: str) -> str:
    """Return beginner-facing purpose and caution text for an HSE2 action."""

    normalized_action = hse2_gui_action_key_from_display(action)
    return (
        "本页通过现有 HSE2 工作流执行，不在界面层重新实现加密逻辑。"
        f"当前操作：{HSE2_GUI_ACTION_LABELS[normalized_action]}：{HSE2_GUI_ACTION_HELP[normalized_action]}"
    )


def build_archive_format_guidance(format_version: str) -> str:
    """Explain the v2/v3 memory tradeoff without promising a universal bound."""

    if format_version == "2":
        return (
            "格式提示：v2 是兼容性默认格式；当前实现会把归档数据块保留在内存中，"
            "大文件可能显著增加内存用量。若处理较大数据且目标设备支持，可考虑 v3。"
        )
    if format_version == "3":
        return (
            "格式提示：v3 按数据块流式处理，减少整份归档驻留内存的需要；"
            "它不代表固定内存上限。先保留副本并确认读取端支持 v3。"
        )
    raise ValueError("容器格式版本必须是 2 或 3。")


def visible_hse2_gui_field_keys(action: str) -> frozenset[str]:
    """Return the GUI field keys that should be visible for one HSE2 action."""

    normalized_action = hse2_gui_action_key_from_display(action)
    return HSE2_GUI_FIELD_VISIBILITY[normalized_action]


def build_hse2_command_from_tab_state(state: HSE2GuiTabState) -> list[str]:
    """Convert HSE2 tab state into a CLI argument list."""

    return list(build_hse2_plan_from_tab_state(state).argv)


def build_hse2_plan_from_tab_state(state: HSE2GuiTabState) -> HSE2GuiCommandPlan:
    """Build a command plan while keeping typed credentials outside argv."""

    plan = build_hse2_gui_command(
        action=hse2_gui_action_key_from_display(state.action),
        config_path=state.config_path,
        root_path=state.root_path,
        input_path=state.input_path,
        output_path=state.output_path,
        size=state.size,
        force=state.force,
        scope=state.scope,
        validation_report_output=state.validation_report_output,
        validation_summary_only=state.validation_summary_only,
        validation_exit_code_on_failure=state.validation_exit_code_on_failure,
        wrapper_id=state.wrapper_id,
        password_file=state.password_file,
        keyfile_path=state.keyfile_path,
        allow_dpapi=state.allow_dpapi,
        new_wrapper_id=state.new_wrapper_id,
        new_password_file=state.new_password_file,
        new_keyfile_path=state.new_keyfile_path,
        new_profile_name=hse2_kdf_profile_key_from_display(state.new_kdf_profile),
        new_label=state.new_label,
        new_wrapper_dpapi=state.new_wrapper_dpapi,
        archive_profile=hse2_kdf_profile_key_from_display(state.archive_profile),
        archive_format_version=int(state.archive_format_version),
        archive_chunk_size=state.archive_chunk_size,
        archive_pad_last_chunk=state.archive_pad_last_chunk,
        archive_validate_after_create=state.archive_validate_after_create,
        archive_validate_before_open=state.archive_validate_before_open,
        archive_password=state.archive_password,
        archive_password_confirmation=state.archive_password_confirmation,
        access_confirmation_phrase=state.access_confirmation_phrase,
        primary_file_spec=state.primary_file_spec,
        secondary_file_spec=state.secondary_file_spec,
        capacity_records=state.capacity_records,
        primary_password=state.primary_password,
        primary_password_confirmation=state.primary_password_confirmation,
        secondary_password=state.secondary_password,
        secondary_password_confirmation=state.secondary_password_confirmation,
        current_view_password=state.current_view_password,
        new_view_password=state.new_view_password,
        new_view_password_confirmation=state.new_view_password_confirmation,
        replace_file_spec=state.replace_file_spec,
    )
    return plan


class HSE2ExperimentalTab(ttk.Frame):
    """Compact experimental HSE2 tab that delegates execution to an injected runner."""

    def __init__(self, master: tk.Misc, run_command: RunCommand) -> None:
        super().__init__(master, padding=12)
        self._run_command = run_command
        self.columnconfigure(1, weight=1)

        self.action = tk.StringVar(value="encrypt-config")
        self.action_label = tk.StringVar(value=hse2_gui_action_display_label(self.action.get()))
        self.action_help = tk.StringVar(value=hse2_gui_action_help_text(self.action.get()))
        self.config_path = tk.StringVar()
        self.root_path = tk.StringVar()
        self.input_path = tk.StringVar()
        self.output_path = tk.StringVar()
        self.size = tk.IntVar(value=32)
        self.force = tk.BooleanVar(value=False)
        self.scope = tk.StringVar(value="current_user")
        self.validation_report_output = tk.StringVar()
        self.validation_summary_only = tk.BooleanVar(value=False)
        self.validation_exit_code_on_failure = tk.BooleanVar(value=False)
        self.wrapper_id = tk.StringVar()
        self.password_file = tk.StringVar()
        self.archive_password = tk.StringVar()
        self.archive_password_confirmation = tk.StringVar()
        self.keyfile_path = tk.StringVar()
        self.allow_dpapi = tk.BooleanVar(value=False)
        self.new_wrapper_id = tk.StringVar()
        self.new_password_file = tk.StringVar()
        self.new_keyfile_path = tk.StringVar()
        self.new_kdf_profile = tk.StringVar(value=_HSE2_KDF_PROFILE_LABELS["hardened"])
        self.new_label = tk.StringVar()
        self.new_wrapper_dpapi = tk.BooleanVar(value=False)
        self.archive_profile = tk.StringVar(value=_HSE2_KDF_PROFILE_LABELS["hardened"])
        self.archive_format_version = tk.StringVar(value="2")
        self.archive_chunk_size = tk.IntVar(value=1024 * 1024)
        self.archive_pad_last_chunk = tk.BooleanVar(value=False)
        self.archive_validate_after_create = tk.BooleanVar(value=True)
        self.archive_validate_before_open = tk.BooleanVar(value=True)
        self.access_confirmation_phrase = tk.StringVar()
        self.primary_file_spec = tk.StringVar()
        self.secondary_file_spec = tk.StringVar()
        self.capacity_records = tk.IntVar(value=2)
        self.v4_capacity_summary = tk.StringVar()
        self.primary_password = tk.StringVar()
        self.primary_password_confirmation = tk.StringVar()
        self.secondary_password = tk.StringVar()
        self.secondary_password_confirmation = tk.StringVar()
        self.current_view_password = tk.StringVar()
        self.new_view_password = tk.StringVar()
        self.new_view_password_confirmation = tk.StringVar()
        self.replace_file_spec = tk.StringVar()

        self._field_widgets: dict[str, FieldWidgets] = {}
        self._option_widgets: dict[str, ttk.Checkbutton] = {}
        self._options_frame: ttk.Frame | None = None

        self._build_widgets()
        self.capacity_records.trace_add("write", lambda *_args: self._update_v4_capacity_summary())
        self.output_path.trace_add("write", lambda *_args: self._update_v4_capacity_summary())
        self.action_label.trace_add("write", self._on_action_label_changed)
        self.action.trace_add("write", self._on_action_changed)
        self.archive_format_version.trace_add("write", lambda *_args: self._refresh_action_help())
        self.new_kdf_profile.trace_add("write", lambda *_args: self._apply_action_visibility())
        self.new_password_file.trace_add("write", lambda *_args: self._apply_action_visibility())
        self.password_file.trace_add("write", lambda *_args: self._apply_action_visibility())
        self.allow_dpapi.trace_add("write", lambda *_args: self._apply_action_visibility())
        self.scope.trace_add("write", lambda *_args: self._apply_action_visibility())
        self.new_wrapper_dpapi.trace_add("write", lambda *_args: self._apply_action_visibility())
        self.archive_profile.trace_add("write", lambda *_args: self._apply_action_visibility())
        self._apply_action_visibility()
        self._update_v4_capacity_summary()

    def _update_v4_capacity_summary(self) -> None:
        try:
            capacity_records = int(self.capacity_records.get())
        except (TypeError, ValueError, tk.TclError):
            capacity_records = 0
        self.v4_capacity_summary.set(format_v4_capacity_summary(capacity_records, self.output_path.get()))

    def state(self) -> HSE2GuiTabState:
        """Return current widget state as a serializable object."""

        return HSE2GuiTabState(
            action=self.action.get(),
            config_path=self.config_path.get(),
            root_path=self.root_path.get(),
            input_path=self.input_path.get(),
            output_path=self.output_path.get(),
            size=int(self.size.get()),
            force=bool(self.force.get()),
            scope=self.scope.get(),
            validation_report_output=self.validation_report_output.get(),
            validation_summary_only=bool(self.validation_summary_only.get()),
            validation_exit_code_on_failure=bool(self.validation_exit_code_on_failure.get()),
            wrapper_id=self.wrapper_id.get(),
            password_file=self.password_file.get(),
            archive_password=self.archive_password.get(),
            archive_password_confirmation=self.archive_password_confirmation.get(),
            keyfile_path=self.keyfile_path.get(),
            allow_dpapi=bool(self.allow_dpapi.get()),
            new_wrapper_id=self.new_wrapper_id.get(),
            new_password_file=self.new_password_file.get(),
            new_keyfile_path=self.new_keyfile_path.get(),
            new_kdf_profile=hse2_kdf_profile_key_from_display(self.new_kdf_profile.get()),
            new_label=self.new_label.get(),
            new_wrapper_dpapi=bool(self.new_wrapper_dpapi.get()),
            archive_profile=hse2_kdf_profile_key_from_display(self.archive_profile.get()),
            archive_format_version=self.archive_format_version.get(),
            archive_chunk_size=int(self.archive_chunk_size.get()),
            archive_pad_last_chunk=bool(self.archive_pad_last_chunk.get()),
            access_confirmation_phrase=self.access_confirmation_phrase.get(),
            primary_file_spec=self.primary_file_spec.get(),
            secondary_file_spec=self.secondary_file_spec.get(),
            capacity_records=int(self.capacity_records.get()),
            primary_password=self.primary_password.get(),
            primary_password_confirmation=self.primary_password_confirmation.get(),
            secondary_password=self.secondary_password.get(),
            secondary_password_confirmation=self.secondary_password_confirmation.get(),
            current_view_password=self.current_view_password.get(),
            new_view_password=self.new_view_password.get(),
            new_view_password_confirmation=self.new_view_password_confirmation.get(),
            replace_file_spec=self.replace_file_spec.get(),
        )

    def build_command(self) -> list[str]:
        """Build CLI argv from the current tab state."""

        return build_hse2_command_from_tab_state(self.state())

    def build_plan(self) -> HSE2GuiCommandPlan:
        return build_hse2_plan_from_tab_state(self.state())

    def prepare_archive_open(self, input_path: str, wrapper_type: str) -> None:
        """Carry a newly created archive into the explicit restore step."""

        self.action.set("archive-open")
        self.input_path.set(input_path)
        self.output_path.set("")
        self.allow_dpapi.set(wrapper_type == "dpapi")
        self.archive_password.set("")
        self.archive_password_confirmation.set("")

    def run_selected_action(self) -> None:
        """Build and run the selected HSE2 action through the injected GUI runner."""

        if not self._confirm_destructive_action():
            return
        try:
            plan = self.build_plan()
            self._run_command(plan)
        except ValueError as exc:
            messagebox.showerror("输入无效", str(exc))
        finally:
            self.archive_password.set("")
            self.archive_password_confirmation.set("")
            for secret_name in (
                "primary_password", "primary_password_confirmation",
                "secondary_password", "secondary_password_confirmation",
                "current_view_password", "new_view_password", "new_view_password_confirmation",
            ):
                secret_var = getattr(self, secret_name, None)
                if secret_var is not None:
                    secret_var.set("")

    def _build_widgets(self) -> None:
        ttk.Label(
            self,
            textvariable=self.action_help,
            wraplength=780,
            justify=tk.LEFT,
        ).grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 10))

        ttk.Label(
            self,
            text=HEADER_BACKUP_RECOVERY_WARNING,
            wraplength=780,
            justify=tk.LEFT,
            foreground="#9b1c1c",
            font=("TkDefaultFont", 9, "bold"),
        ).grid(row=1, column=0, columnspan=3, sticky="ew", pady=(0, 10))

        dpapi_warning = ttk.Label(
            self,
            text="",
            wraplength=780,
            justify=tk.LEFT,
            foreground="#9b1c1c",
            font=("TkDefaultFont", 9, "bold"),
        )
        self._field_widgets["dpapi_warning"] = (dpapi_warning,)
        dpapi_warning.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(0, 10))

        _add_choice_row(self, 3, "操作", self.action_label, hse2_gui_action_display_values())
        self._field_widgets["config_path"] = _add_path_row(self, 4, "配置文件", self.config_path, self._browse_config)
        self._field_widgets["input_path"] = _add_path_row(
            self,
            5,
            "输入文件 / .hse2 容器",
            self.input_path,
            self._browse_input,
        )
        self._field_widgets["output_path"] = _add_path_row(
            self,
            6,
            "输出文件",
            self.output_path,
            self._browse_output,
            save=True,
        )
        self._field_widgets["validation_report_output"] = _add_path_row(
            self,
            7,
            "校验报告保存到",
            self.validation_report_output,
            self._browse_validation_report,
            save=True,
        )
        self._field_widgets["size"] = _add_spin_row(self, 8, "keyfile 大小", self.size)
        self._field_widgets["scope"] = _add_choice_row(self, 9, "DPAPI scope", self.scope, ("current_user", "local_machine"))
        self._field_widgets["wrapper_id"] = _add_text_row(self, 10, "wrapper id", self.wrapper_id)
        self._field_widgets["password_file"] = _add_path_row(self, 11, "密码文件", self.password_file, self._browse_password_file)
        self._field_widgets["keyfile_path"] = _add_path_row(self, 12, "keyfile", self.keyfile_path, self._browse_keyfile)
        self._field_widgets["new_wrapper_id"] = _add_text_row(self, 13, "新 wrapper id（留空则沿用原 ID）", self.new_wrapper_id)
        self._field_widgets["new_password_file"] = _add_path_row(self, 14, "新密码文件", self.new_password_file, self._browse_new_password_file)
        self._field_widgets["new_keyfile_path"] = _add_path_row(self, 15, "新 keyfile", self.new_keyfile_path, self._browse_new_keyfile)
        self._field_widgets["new_kdf_profile"] = _add_choice_row(self, 16, "新密码安全等级", self.new_kdf_profile, hse2_kdf_profile_display_values())
        self._field_widgets["new_label"] = _add_text_row(self, 17, "新 wrapper 标签", self.new_label)
        warning = ttk.Label(
            self,
            text="keyfile 丢失后无法解锁依赖它的容器。请保留独立离线备份，并确认能读取备份；不要把 keyfile 与 .hse2 容器放在同一目录。极高安全会明显增加密码 wrapper 创建、重新包装和解锁所需时间及内存；资源有限时请选择推荐档。",
            wraplength=780,
            justify=tk.LEFT,
        )
        self._field_widgets["paranoid_warning"] = (warning,)
        warning.grid(row=18, column=0, columnspan=3, sticky="ew", pady=(4, 0))
        self._field_widgets["access_confirmation_phrase"] = _add_text_row(
            self,
            19,
            "永久禁用访问确认短语",
            self.access_confirmation_phrase,
        )

        danger_label = ttk.Label(
            self,
            text=f"危险操作确认短语：{DESTROY_ACCESS_CONFIRMATION_PHRASE}",
            wraplength=780,
            justify=tk.LEFT,
        )
        danger_label.grid(row=20, column=0, columnspan=3, sticky="ew", pady=(6, 0))
        self._field_widgets["danger_text"] = (danger_label,)

        self._field_widgets["root_path"] = _add_path_row(self, 22, "要加密的文件夹", self.root_path, self._browse_root)
        self._field_widgets["archive_profile"] = _add_choice_row(
            self, 23, "归档密码安全等级", self.archive_profile, hse2_kdf_profile_display_values()
        )
        self._field_widgets["archive_format_version"] = _add_choice_row(
            self, 24, "容器格式版本", self.archive_format_version, ("2", "3")
        )
        self._field_widgets["archive_chunk_size"] = _add_spin_row(
            self, 25, "Payload chunk 大小（字节）", self.archive_chunk_size
        )
        self._field_widgets["archive_password"] = _add_secret_row(self, 26, "归档密码（可选）", self.archive_password)
        self._field_widgets["archive_password_confirmation"] = _add_secret_row(
            self, 27, "确认归档密码", self.archive_password_confirmation
        )
        self._field_widgets["primary_file_spec"] = _add_text_row(self, 30, "Primary 文件映射（归档路径=源文件）", self.primary_file_spec)
        self._field_widgets["secondary_file_spec"] = _add_text_row(self, 31, "Secondary 文件映射（归档路径=源文件）", self.secondary_file_spec)
        self._field_widgets["capacity_records"] = _add_v4_capacity_row(
            self, 32, "v4 固定记录容量（偶数，2–65,536）", self.capacity_records
        )
        capacity_summary = ttk.Label(self, textvariable=self.v4_capacity_summary, wraplength=780, justify=tk.LEFT)
        self._field_widgets["v4_capacity_summary"] = (capacity_summary,)
        capacity_summary.grid(row=39, column=0, columnspan=3, sticky="ew", pady=(4, 0))
        self._field_widgets["primary_password"] = _add_secret_row(self, 33, "Primary 视图密码", self.primary_password)
        self._field_widgets["primary_password_confirmation"] = _add_secret_row(self, 34, "确认 Primary 密码", self.primary_password_confirmation)
        self._field_widgets["secondary_password"] = _add_secret_row(self, 35, "Secondary 视图密码", self.secondary_password)
        self._field_widgets["secondary_password_confirmation"] = _add_secret_row(self, 36, "确认 Secondary 密码", self.secondary_password_confirmation)
        self._field_widgets["replace_file_spec"] = _add_text_row(self, 37, "替换视图文件映射（归档路径=源文件）", self.replace_file_spec)
        v4_warning = ttk.Label(
            self,
            text=(
                "v4 为实验性双视图格式；固定容量将平均分给两个视图，文件记录按 1 MiB 分块。"
                "当前 GUI 每个视图/每次操作只接受一个文件映射；需要多个文件时可用 CLI 重复指定 --primary-file、--secondary-file。"
                "此功能不提供可否认性保证，v2/v3 文件不会被此功能改写。"
            ),
            wraplength=780,
            justify=tk.LEFT,
        )
        self._field_widgets["v4_warning"] = (v4_warning,)
        v4_warning.grid(row=38, column=0, columnspan=3, sticky="ew", pady=(4, 0))
        v5_warning = ttk.Label(
            self,
            text=(
                "v5 是实验性、公开披露双视图的紧凑格式，不承诺可否认性。创建/替换/压缩/迁移均写入新输出文件；"
                "压缩和 v4→v5 导出必须提供两个不同视图密码。GUI 每个视图每次只接受一个文件映射；需要多个文件请用 CLI。"
                "更换单个视图口令时，新口令必须与另一视图口令不同；原输入档案仍可用旧口令打开，需由你单独保管或处理。"
            ),
            wraplength=780,
            justify=tk.LEFT,
        )
        self._field_widgets["v5_warning"] = (v5_warning,)
        v5_warning.grid(row=40, column=0, columnspan=3, sticky="ew", pady=(4, 0))
        self._field_widgets["current_view_password"] = _add_secret_row(
            self, 41, "当前视图口令", self.current_view_password
        )
        self._field_widgets["new_view_password"] = _add_secret_row(
            self, 42, "新视图口令", self.new_view_password
        )
        self._field_widgets["new_view_password_confirmation"] = _add_secret_row(
            self, 43, "确认新视图口令", self.new_view_password_confirmation
        )

        self._options_frame = ttk.Frame(self)
        self._options_frame.grid(row=28, column=0, columnspan=3, sticky="w", pady=(8, 0))
        self._option_widgets = {
            "force": ttk.Checkbutton(self._options_frame, text="允许覆盖输出文件", variable=self.force),
            "validation_summary_only": ttk.Checkbutton(
                self._options_frame,
                text="HSE2 校验只输出摘要",
                variable=self.validation_summary_only,
            ),
            "validation_exit_code_on_failure": ttk.Checkbutton(
                self._options_frame,
                text="HSE2 校验失败时返回失败状态",
                variable=self.validation_exit_code_on_failure,
            ),
            "allow_dpapi": ttk.Checkbutton(
                self._options_frame,
                text="允许 DPAPI 解锁 wrapper",
                variable=self.allow_dpapi,
            ),
            "new_wrapper_dpapi": ttk.Checkbutton(self._options_frame, text="新 wrapper 使用 Windows DPAPI", variable=self.new_wrapper_dpapi),
            "archive_pad_last_chunk": ttk.Checkbutton(self._options_frame, text="隐藏文件精确大小（末块 padding）", variable=self.archive_pad_last_chunk),
            "archive_validate_after_create": ttk.Checkbutton(
                self._options_frame, text="创建后校验归档（不写出明文）", variable=self.archive_validate_after_create
            ),
            "archive_validate_before_open": ttk.Checkbutton(
                self._options_frame,
                text="打开前完整校验归档（默认开启；避免校验失败时留下部分恢复文件，大型归档会更慢）",
                variable=self.archive_validate_before_open,
            ),
        }

        ttk.Button(self, text="运行 HSE2 实验操作", command=self.run_selected_action).grid(
            row=29,
            column=0,
            sticky="w",
            pady=(14, 0),
        )

    def _on_action_label_changed(self, *_args: object) -> None:
        normalized_action = hse2_gui_action_key_from_display(self.action_label.get())
        if self.action.get() != normalized_action:
            self.action.set(normalized_action)

    def _on_action_changed(self, *_args: object) -> None:
        display_label = hse2_gui_action_display_label(self.action.get())
        if self.action_label.get() != display_label:
            self.action_label.set(display_label)
        self._refresh_action_help()
        self._apply_action_visibility()

    def _refresh_action_help(self) -> None:
        action = hse2_gui_action_key_from_display(self.action.get())
        help_text = hse2_gui_action_help_text(action)
        if action == "archive-create":
            help_text = f"{help_text}\n{build_archive_format_guidance(self.archive_format_version.get())}"
        self.action_help.set(help_text)

    def _apply_action_visibility(self) -> None:
        action = hse2_gui_action_key_from_display(self.action.get())
        visible_fields = visible_hse2_gui_field_keys(action)
        self._field_widgets["output_path"][0].configure(text=output_path_label_for_action(action))
        wrapper_id_labels = {
            "wrapper-add": "新 wrapper id",
            "wrapper-remove": "要移除的 wrapper id",
            "wrapper-rewrap": "要替换的现有 wrapper id",
        }
        if action in wrapper_id_labels:
            self._field_widgets["wrapper_id"][0].configure(text=wrapper_id_labels[action])
        self._option_widgets["new_wrapper_dpapi"].configure(
            text="新建归档使用 Windows DPAPI" if action == "archive-create" else "新 wrapper 使用 Windows DPAPI"
        )
        for field_key, widgets in self._field_widgets.items():
            for widget in widgets:
                if field_key in visible_fields:
                    widget.grid()
                else:
                    widget.grid_remove()

        if "paranoid_warning" in visible_fields:
            always_show_keyfile_risk = action in {
                "generate-keyfile", "wrapper-add", "wrapper-remove", "wrapper-rewrap", "access-destroy"
            }
            if always_show_keyfile_risk or should_show_paranoid_profile_warning(
                action,
                self.archive_profile.get() if action == "archive-create" else self.new_kdf_profile.get(),
                self.password_file.get() if action == "archive-create" else self.new_password_file.get(),
                has_typed_password=action == "archive-create" and bool(self.archive_password.get()),
            ):
                for widget in self._field_widgets["paranoid_warning"]:
                    widget.grid()
            else:
                for widget in self._field_widgets["paranoid_warning"]:
                    widget.grid_remove()

        dpapi_enabled = bool(self.new_wrapper_dpapi.get()) or (
            action in {"archive-open", "archive-validate"} and bool(self.allow_dpapi.get())
        )
        dpapi_warning = dpapi_warning_for_state(action, self.scope.get(), dpapi_enabled)
        for widget in self._field_widgets["dpapi_warning"]:
            if "dpapi_warning" in visible_fields and dpapi_warning:
                widget.configure(text=dpapi_warning)
                widget.grid()
            else:
                widget.grid_remove()

        if self._options_frame is None:
            return
        any_visible_option = False
        for field_key in _OPTION_FIELD_ORDER:
            widget = self._option_widgets[field_key]
            widget.pack_forget()
            if field_key in visible_fields:
                any_visible_option = True
                widget.pack(side=tk.LEFT, padx=(0, 12))
        if any_visible_option:
            self._options_frame.grid()
        else:
            self._options_frame.grid_remove()

    def _confirm_destructive_action(self) -> bool:
        action = self.action.get()
        if action in HSE2_NEW_OUTPUT_ACTIONS and self.output_path.get().strip():
            output_path = Path(self.output_path.get().strip()).expanduser()
            input_path = self.input_path.get().strip()
            if input_path and Path(input_path).expanduser().resolve() == output_path.resolve():
                messagebox.showerror(
                    "输出路径无效",
                    "输出路径与输入归档相同。请选择新的输出路径，原归档必须保留。",
                )
                return False
            output_exists = output_path.exists()
            if output_exists and not self.force.get():
                messagebox.showerror(
                    "输出目标已存在",
                    "所选输出目标已经存在。请选择新的输出路径，或明确启用覆盖并确认覆盖计划。",
                )
                return False
            overwrite_note = "\n目标已存在；继续将覆盖该目标。" if output_exists else "\n不会覆盖现有目标。"
            return messagebox.askyesno(
                "确认 HSE2 输出计划",
                f"操作：{HSE2_GUI_ACTION_LABELS.get(action, action)}\n"
                f"输出目标：{output_path}\n"
                "输入归档会保留；请先确认新输出可用后再处理旧文件。"
                f"{overwrite_note}\n\n是否继续？",
            )
        if action == "wrapper-remove":
            return messagebox.askyesno(
                "确认移除 wrapper",
                "该操作会写出一个移除指定 wrapper 的新 HSE2 容器。请确认仍保留可用访问方式；若保留的方式依赖 keyfile，请确认已有独立离线备份且可读取。是否继续？",
            )
        if action == "wrapper-rewrap":
            portability_warning = (
                f"\n\n{DPAPI_WRAPPER_PORTABILITY_WARNING}"
                if self.new_wrapper_dpapi.get()
                else ""
            )
            return messagebox.askyesno(
                "确认更换 wrapper",
                "该操作会用新访问因子替换指定 wrapper，并写出新的 HSE2 容器。请确认新密码/keyfile/DPAPI 可用、已保留旧容器；keyfile 请另存可读取的离线备份，丢失可能导致容器无法恢复。"
                f"{portability_warning}\n\n是否继续？",
            )
        if action == "wrapper-add":
            portability_warning = (
                f"\n\n{DPAPI_WRAPPER_PORTABILITY_WARNING}"
                if self.new_wrapper_dpapi.get()
                else ""
            )
            return messagebox.askyesno(
                "确认添加 wrapper",
                "该操作会使用现有解锁因子验证容器，并写出包含新 wrapper 的 HSE2 副本。请确认新访问因子已安全保存；若使用 keyfile，请保留独立、可读取的离线备份。"
                f"{portability_warning}\n\n是否继续？",
            )
        if action == "access-destroy":
            return messagebox.askyesno(
                "确认永久禁用访问",
                "该操作会写出一个移除全部 wrapper 且标记 access_destroyed 的新 HSE2 容器。数据将无法再解锁。是否继续？",
            )
        return True

    def _browse_config(self) -> None:
        _browse_open(self.config_path, [("JSON 文件", "*.json"), ("所有文件", "*.*")])

    def _browse_input(self) -> None:
        _browse_open(self.input_path, [("HSE2 容器", "*.hse2"), ("所有文件", "*.*")])

    def _browse_root(self) -> None:
        path = filedialog.askdirectory(title="选择要加密的文件夹")
        if path:
            self.root_path.set(path)

    def _browse_output(self) -> None:
        _browse_save(self.output_path, "")

    def _browse_validation_report(self) -> None:
        _browse_save(self.validation_report_output, ".json")

    def _browse_password_file(self) -> None:
        _browse_open(self.password_file, [("文本文件", "*.txt"), ("所有文件", "*.*")])

    def _browse_keyfile(self) -> None:
        _browse_open(self.keyfile_path, [("所有文件", "*.*")])

    def _browse_new_password_file(self) -> None:
        _browse_open(self.new_password_file, [("文本文件", "*.txt"), ("所有文件", "*.*")])

    def _browse_new_keyfile(self) -> None:
        _browse_open(self.new_keyfile_path, [("所有文件", "*.*")])


def build_hse2_experimental_tab(notebook: ttk.Notebook, run_command: RunCommand) -> HSE2ExperimentalTab:
    """Create and add the HSE2 experimental tab to a notebook."""

    tab = HSE2ExperimentalTab(notebook, run_command)
    notebook.add(tab, text="HSE2 实验")
    return tab


def _add_choice_row(parent: ttk.Frame, row: int, label: str, variable: tk.StringVar, values: tuple[str, ...]) -> FieldWidgets:
    label_widget = ttk.Label(parent, text=label)
    label_widget.grid(row=row, column=0, sticky="w", pady=4)
    choice_widget = ttk.Combobox(parent, textvariable=variable, values=values, state="readonly")
    choice_widget.grid(
        row=row,
        column=1,
        sticky="ew",
        padx=(8, 8),
        pady=4,
    )
    return (label_widget, choice_widget)


def _add_spin_row(parent: ttk.Frame, row: int, label: str, variable: tk.IntVar) -> FieldWidgets:
    label_widget = ttk.Label(parent, text=label)
    label_widget.grid(row=row, column=0, sticky="w", pady=4)
    spin_widget = ttk.Spinbox(parent, from_=16, to=1048576, textvariable=variable, width=12)
    spin_widget.grid(
        row=row,
        column=1,
        sticky="w",
        padx=(8, 8),
        pady=4,
    )
    return (label_widget, spin_widget)


def _add_v4_capacity_row(parent: ttk.Frame, row: int, label: str, variable: tk.IntVar) -> FieldWidgets:
    label_widget = ttk.Label(parent, text=label)
    label_widget.grid(row=row, column=0, sticky="w", pady=4)
    spin_widget = ttk.Spinbox(parent, from_=2, to=V4_MAX_RECORDS, increment=2, textvariable=variable, width=12)
    spin_widget.grid(row=row, column=1, sticky="w", padx=(8, 8), pady=4)
    return (label_widget, spin_widget)


def _add_text_row(parent: ttk.Frame, row: int, label: str, variable: tk.StringVar) -> FieldWidgets:
    label_widget = ttk.Label(parent, text=label)
    label_widget.grid(row=row, column=0, sticky="w", pady=4)
    entry_widget = ttk.Entry(parent, textvariable=variable)
    entry_widget.grid(row=row, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=4)
    return (label_widget, entry_widget)


def _add_secret_row(parent: ttk.Frame, row: int, label: str, variable: tk.StringVar) -> FieldWidgets:
    label_widget = ttk.Label(parent, text=label)
    label_widget.grid(row=row, column=0, sticky="w", pady=4)
    entry_widget = ttk.Entry(parent, textvariable=variable, show="*")
    entry_widget.grid(row=row, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=4)
    return (label_widget, entry_widget)


def _add_path_row(
    parent: ttk.Frame,
    row: int,
    label: str,
    variable: tk.StringVar,
    browse_command: Callable[[], None],
    *,
    save: bool = False,
) -> FieldWidgets:
    label_widget = ttk.Label(parent, text=label)
    label_widget.grid(row=row, column=0, sticky="w", pady=4)
    entry_widget = ttk.Entry(parent, textvariable=variable)
    entry_widget.grid(row=row, column=1, sticky="ew", padx=(8, 8), pady=4)
    button_widget = ttk.Button(parent, text="保存到" if save else "选择", command=browse_command)
    button_widget.grid(row=row, column=2, pady=4)
    return (label_widget, entry_widget, button_widget)


def _browse_open(variable: tk.StringVar, filetypes: list[tuple[str, str]]) -> None:
    path = filedialog.askopenfilename(title="选择文件", filetypes=filetypes)
    if path:
        variable.set(path)


def _browse_save(variable: tk.StringVar, default_extension: str) -> None:
    path = filedialog.asksaveasfilename(
        title="选择保存位置",
        defaultextension=default_extension,
        filetypes=[("所有文件", "*.*")],
    )
    if path:
        variable.set(path)
