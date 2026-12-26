"""Tkinter GUI wrapper for High Security Encryptor."""

from __future__ import annotations

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import dataclass
import argparse
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Any, Callable

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
except ImportError:  # pragma: no cover - exercised only when optional GUI dependency is missing.
    DND_FILES = None
    TkinterDnD = None

from .api import decrypt_file_streaming, encrypt_file_streaming
from .batch_workflow_inputs import get_encrypted_target_path
from .batch_job_hooks import BatchJobHooks, batch_job_hooks
from .cli import main as cli_main
from .folder_decryption import decrypt_folder_archive
from .folder_workflow import get_folder_package_target_path, package_folder_to_encrypted_archive
from .removable_bitlocker import (
    BitLockerActionResult,
    BitLockerOperationError,
    RemovableStorageDevice,
    RemovableStorageInventory,
    RemovableStorageError,
    enable_removable_bitlocker,
    list_removable_storage_devices,
    lock_removable_bitlocker,
    open_mount_point,
    unlock_removable_bitlocker,
)
from .streaming_primitives import HEADER_MAGIC
from .job_controller import JobContext, JobController, JobSnapshot, JobState


SECURITY_MODES = ("compatible", "hardened", "no-password-tables")
CONFIG_KINDS = ("encrypt", "decrypt")
REPORT_FORMATS = ("json", "text")
QUICK_ACTIONS = ("encrypt", "decrypt")
PASSWORD_OUTPUT_ENV = "env"
PASSWORD_OUTPUT_LITERAL = "literal"
REMOVABLE_ENCRYPTION_METHODS = ("XtsAes256", "XtsAes128", "Aes256", "Aes128")

SECURITY_MODE_LABELS = {
    "compatible": "简单兼容：保存完整密码表",
    "hardened": "推荐安全：少保存一份密码表",
    "no-password-tables": "最高隐私：不保存密码表",
}
CONFIG_KIND_LABELS = {
    "encrypt": "加密配置",
    "decrypt": "解密配置",
}
REPORT_FORMAT_LABELS = {
    "json": "JSON 格式：方便程序读取",
    "text": "文本格式：方便人工查看",
}
QUICK_ACTION_LABELS = {
    "encrypt": "加密",
    "decrypt": "解密",
}
JOB_STATE_LABELS = {
    JobState.QUEUED: "排队中",
    JobState.RUNNING: "进行中",
    JobState.CANCELLING: "等待安全取消",
    JobState.CANCELLED: "已取消",
    JobState.SUCCEEDED: "已完成",
    JobState.PARTIAL: "部分完成",
    JobState.FAILED: "失败",
}

START_TASK_GROUPS = (
    (
        "单个文件或文件夹",
        "快速处理一个文件或一个文件夹。",
        (("quick_encrypt", "加密"), ("quick_decrypt", "解密/恢复")),
    ),
    (
        "多个文件",
        "使用批量配置处理多个文件，并检查输出和覆盖选项。",
        (("encrypt_many", "批量加密"), ("decrypt_many", "批量解密")),
    ),
    (
        "检查与学习",
        "创建配置示例、运行前检查配置，或查看教程和术语解释。",
        (("validate", "检查配置"), ("examples", "生成示例"), ("help", "查看教程")),
    ),
    (
        "移动存储设备",
        "使用 Windows BitLocker；开始前核对盘符和恢复信息。",
        (("removable", "打开设备保护"),),
    ),
)


@dataclass(frozen=True)
class StartModule:
    """A user-facing module card and the actions it can open."""

    key: str
    title: str
    summary: str
    difficulty: str
    audience: str
    prerequisites: str
    caution: str
    illustration: str
    actions: tuple[tuple[str, str], ...]


START_MODULES = (
    StartModule(
        key="quick",
        title="快速加密与恢复",
        summary="处理单个文件或文件夹，按提示选择来源、密码和输出位置。",
        difficulty="入门",
        audience="个人日常文件、少量临时任务",
        prerequisites="会选择文件，并能妥善保管主密码。",
        caution="密码遗失后无法恢复；开始前核对来源和输出计划。",
        illustration="quick",
        actions=(("quick_encrypt", "加密文件"), ("quick_decrypt", "恢复文件")),
    ),
    StartModule(
        key="batch",
        title="批量文件处理",
        summary="对多个文件或文件夹使用配置和批次清单，适合重复或有组织的任务。",
        difficulty="进阶",
        audience="个人资料整理、小团队批量处理",
        prerequisites="建议先完成单文件练习，并理解配置、输出目录和密码来源。",
        caution="批次中断可能留下已完成输出；重试前要按结果清单只选择未完成项。",
        illustration="batch",
        actions=(("encrypt_many", "批量加密"), ("decrypt_many", "批量恢复")),
    ),
    StartModule(
        key="hse2",
        title="HSE2 归档与密钥管理",
        summary="创建、校验和恢复归档，并管理 keyfile、wrapper 与恢复信息。",
        difficulty="高级 / 实验功能",
        audience="了解加密归档和凭据保管的个人或技术人员",
        prerequisites="先读对应教程；区分归档密码、keyfile、DPAPI 和 header backup。",
        caution="v4/v5 与部分维护操作仍属实验功能；不提供可否认性或抗胁迫能力。",
        illustration="archive",
        actions=(("hse2", "打开 HSE2 工具"),),
    ),
    StartModule(
        key="removable",
        title="移动存储设备保护",
        summary="查看 Windows 可移动设备状态，使用 BitLocker 管理加密、解锁和锁定。",
        difficulty="进阶",
        audience="需要保护 USB 或其他移动存储的 Windows 用户",
        prerequisites="先备份重要数据，并准备安全保存恢复密码的独立位置。",
        caution="加密和保护器变更会影响整块设备；确认盘符和恢复信息后再操作。",
        illustration="device",
        actions=(("removable", "打开设备保护"),),
    ),
    StartModule(
        key="config",
        title="配置与完整性检查",
        summary="生成配置示例、检查配置规则，或查看每项功能的教程和术语。",
        difficulty="入门到进阶",
        audience="需要复用设置或先检查计划的个人与技术人员",
        prerequisites="可从示例开始；不熟悉 JSON 时先跟随配置练习。",
        caution="配置检查只验证规则，不会替代实际操作前的路径与凭据核对。",
        illustration="guide",
        actions=(("validate", "检查配置"), ("examples", "生成示例"), ("help", "教程与术语")),
    ),
    StartModule(
        key="cli",
        title="命令行与自动化",
        summary="通过同一个程序运行批处理、归档、校验和维护命令，适合脚本与高级工作流。",
        difficulty="高级",
        audience="熟悉 PowerShell、路径和命令行参数的用户",
        prerequisites="先看命令行工作流说明；建议在临时副本上练习。",
        caution="CLI 参数可能直接触发写入或维护操作；逐项核对命令、输入和目标。",
        illustration="terminal",
        actions=(("help", "查看命令行说明"),),
    ),
)

_START_MODULE_ART = {
    "quick": ("#e8f1ff", "#2457a7"),
    "batch": ("#e9f5ed", "#28764a"),
    "archive": ("#f3edff", "#6941a5"),
    "device": ("#fff3e5", "#a65a18"),
    "guide": ("#e9f7f7", "#22747a"),
    "terminal": ("#222b37", "#90d6b0"),
}


def draw_start_module_thumbnail(canvas: tk.Canvas, illustration: str) -> None:
    """Draw a large, lightweight module thumbnail without external image files."""

    try:
        background, accent = _START_MODULE_ART[illustration]
    except KeyError as exc:
        raise ValueError(f"Unknown module illustration: {illustration}") from exc

    canvas.configure(background=background)
    canvas.create_rectangle(0, 0, 500, 110, fill=background, outline=background)
    if illustration == "quick":
        canvas.create_rectangle(42, 19, 94, 78, fill="white", outline=accent, width=3)
        canvas.create_line(52, 34, 83, 34, fill=accent, width=3)
        canvas.create_line(52, 45, 78, 45, fill=accent, width=3)
        canvas.create_arc(99, 37, 131, 70, start=0, extent=180, style=tk.ARC, outline=accent, width=4)
        canvas.create_rectangle(102, 53, 128, 76, fill=accent, outline=accent)
        canvas.create_oval(112, 59, 118, 65, fill="white", outline="white")
    elif illustration == "batch":
        for x, y in ((36, 26), (53, 18), (70, 10)):
            canvas.create_rectangle(x, y, x + 55, y + 62, fill="white", outline=accent, width=2)
            canvas.create_line(x + 10, y + 18, x + 43, y + 18, fill=accent, width=3)
            canvas.create_line(x + 10, y + 29, x + 38, y + 29, fill=accent, width=2)
    elif illustration == "archive":
        canvas.create_rectangle(35, 28, 117, 76, fill="white", outline=accent, width=3)
        canvas.create_rectangle(30, 19, 122, 34, fill=accent, outline=accent)
        canvas.create_line(76, 34, 76, 76, fill=accent, width=3)
        canvas.create_oval(67, 46, 85, 64, fill=accent, outline=accent)
        canvas.create_rectangle(70, 57, 82, 69, fill=accent, outline=accent)
    elif illustration == "device":
        canvas.create_rectangle(44, 25, 112, 76, fill="white", outline=accent, width=3)
        canvas.create_rectangle(54, 35, 102, 63, fill=accent, outline=accent)
        canvas.create_line(61, 45, 95, 45, fill="white", width=3)
        canvas.create_line(61, 54, 88, 54, fill="white", width=3)
        canvas.create_rectangle(60, 76, 96, 86, fill=accent, outline=accent)
    elif illustration == "guide":
        canvas.create_polygon(36, 23, 76, 30, 76, 78, 36, 70, fill="white", outline=accent, width=3)
        canvas.create_polygon(76, 30, 116, 23, 116, 70, 76, 78, fill="white", outline=accent, width=3)
        canvas.create_line(76, 30, 76, 78, fill=accent, width=3)
        canvas.create_line(45, 41, 67, 45, fill=accent, width=2)
        canvas.create_line(86, 45, 107, 41, fill=accent, width=2)
    elif illustration == "terminal":
        canvas.create_rectangle(31, 18, 125, 78, fill="#111820", outline=accent, width=3)
        canvas.create_rectangle(40, 27, 116, 68, fill="#18232c", outline="#18232c")
        canvas.create_text(77, 48, text=">_", fill=accent, font=("TkFixedFont", 22, "bold"))
        canvas.create_line(55, 84, 101, 84, fill=accent, width=3)

QUICK_TASK_GUIDANCE = {
    "encrypt": (
        "加密的作用：把所选文件或文件夹内容转换为受密码保护的文件。\n"
        "需要准备：要加密的来源，以及一个你能记住的主加密密码（加密时输入两次确认）。\n"
        "输出位置：默认在来源旁边；若文件名已存在，程序会改用可用名称，不覆盖原文件。"
    ),
    "decrypt": (
        "解密的作用：使用创建加密文件时的主密码验证并恢复内容。\n"
        "需要准备：加密文件，以及与加密时相同的主加密密码；解密时无需再次确认密码。\n"
        "输出位置：普通文件恢复到同目录；文件夹恢复到新目录。已存在的输出不会被覆盖。"
    ),
}


def build_quick_task_guidance(action: str) -> str:
    """Explain the quick encrypt/decrypt task before the user starts it."""

    try:
        return QUICK_TASK_GUIDANCE[action]
    except KeyError as exc:
        raise ValueError("请选择加密或解密。") from exc


def format_job_snapshot_row(snapshot: JobSnapshot) -> tuple[str, str, str, str, str]:
    """Return a credential-free, path-minimized row for the recent-job list."""

    if snapshot.total_items is None:
        progress = str(snapshot.completed_items)
    else:
        progress = f"{snapshot.completed_items}/{snapshot.total_items}"
    current_item = snapshot.current_item or "—"
    return (
        snapshot.job_id,
        snapshot.title,
        JOB_STATE_LABELS.get(snapshot.state, "未知状态"),
        progress,
        current_item,
    )


REMOVABLE_ENCRYPTION_METHOD_LABELS = {
    "XtsAes256": "XTS-AES 256 位（推荐）",
    "XtsAes128": "XTS-AES 128 位",
    "Aes256": "AES-CBC 256 位",
    "Aes128": "AES-CBC 128 位",
}

PASSWORD_PROVIDER_HINT = (
    "图形界面不会弹出控制台输入框。配置里的密码请使用直接填写、环境变量、本地文件或命令输出。详见说明。"
)

HELP_TEXT = """使用说明

开始页以卡片展示快速加密与恢复、批量处理、HSE2 归档、移动存储、配置检查和命令行等模块，并标明难度、适用范围、操作前准备和注意事项。GUI 与命令行工具由同一 Windows 程序提供。

新手材料：先看 docs/beginner/README.md。术语含义见 docs/beginner/glossary.md。单文件/文件夹练习见 docs/beginner/first-run.md 和 docs/beginner/folder-practice.md；配置生成与检查跟练见 docs/beginner/config-practice.md；单独文件口令练习见 docs/beginner/password-practice.md；GUI 详细说明见 docs/beginner_gui_usage.md，配置示例见 examples/beginner_encrypt_config.json 和 examples/beginner_multi_file_encrypt_config.json。

快速使用
适合临时、紧急、单次处理。选择文件或文件夹，或者把文件/文件夹直接拖进路径框，输入密码，点击“一键开始”。不需要写 JSON 配置。

加密：文件会生成 .hse；文件夹会生成一个加密后的文件夹文件。输出默认放在原文件旁边，遇到重名会自动改名，不会覆盖已有文件。
解密：选择 .hse 或 .zip.hse 文件，输入主加密密码。普通文件会恢复到同目录；文件夹会解到一个新的目录。
多个文件：点击“多个文件加密”或拖入多个项目，系统会转到“文件加密”的多文件配置；多个 .hse 文件会转到“文件解密”的多文件配置。
单文件队列：支持顺序提交多个 HSE1 流式文件任务；运行结果区显示当前项并可在分块检查点取消。旧版文件、文件夹归档和其他配置任务没有安全取消点，不提供强制终止。
主加密密码：加密时需要输入两次确认。请务必记住主加密密码，密码丢失后无法恢复。

检查配置
用于在真正加密或解密前检查 JSON 配置文件。它不会处理文件，只验证配置能否被程序识别，并在需要时列出异常、警告和解决建议。

配置用途：选择这份 JSON 是加密配置还是解密配置。选错用途时，字段校验会按错误的规则执行。
配置文件：选择要检查的 JSON 文件。
结果格式：JSON 适合复制给程序或 issue；文本格式适合直接阅读。
结果保存到：可选。填写后会把检查报告写入文件。
高级检查：在基础格式检查之外，额外检查安全模式和密码表策略是否一致。
显示检查结果：输出完整检查报告。
只看摘要：只输出错误和警告数量等摘要信息。
发现异常后退出检查：只要发现 error 级异常，就用失败状态结束，适合发布前检查。
出现警告后退出检查：warning 级问题也会用失败状态结束，适合更严格的发布流程。

文件加密
用于处理多个文件、多个文件夹，或运行已有加密配置。

运行已有配置：选择加密 JSON 配置文件后开始加密。初次使用请先查看随包附带的 examples/beginner_encrypt_config.json，并按 docs/beginner_gui_usage.md 修改路径和密码来源。图形界面不支持 prompt 密码来源，请使用直接填写、环境变量、本地文件或命令输出。详见说明。
多文件配置：一行一个文件或文件夹。系统会先整理为一个加密包，再用“密码表/清单密码”保护整个包（留空时沿用主加密密码）。需要给指定文件或文件夹内子文件单独加密时，按表单格式填写口令映射；安全练习见 docs/beginner/password-practice.md。
加密密码表：compatible 模式下，程序会自动创建加密的 batch_password_table.hsm。密码表/清单密码用于保护 batch_password_table.hsm、batch_manifest.hsm 和 batch_template.hsm。也可以手动指定密码表、manifest、template 的保存路径，不必和加密包放在同一目录。详见说明。

文件解密
用于恢复多个已加密文件、文件夹包，或运行已有解密配置。

运行已有配置：选择解密 JSON 配置文件后开始解密。密码、manifest、模板和密码表需要属于同一批次，否则完整性校验会失败。
多文件配置：可以手动指定 encrypted files、manifest、密码表、template 和输出目录，适合这些文件不在同一目录的情况。

生成配置
用于生成可编辑的示例 JSON。先生成示例，再按实际文件路径和密码来源修改，最后用“检查配置”验证。

密码表保存方式：选择安全模式。简单兼容会保存完整密码表；推荐安全会减少顶层密码表；最高隐私不保存密码表，需要模板和运行时密码来源。详见说明。
配置用途：选择生成加密配置或解密配置。
保存为：选择示例 JSON 的保存位置。
生成配置文件：写出示例配置文件。"""


HELP_TEXT += """

命令行与自动化
本程序也保留命令行入口。可在 PowerShell 中运行 .\\high-security-encryptor.exe --help 查看主命令，运行 .\\high-security-encryptor.exe hse2-create --help 查看 HSE2 归档命令；其他 HSE2 子命令可将 hse2-create 替换为 hse2-open、hse2-inspect、hse2-archive-validate、hse2-header-backup、hse2-wrapper 或 hse2-access。
GUI 用户通常不需要使用这些命令。命令行练习和自动化示例见 docs/beginner/hse2-cli-practice.md。

移动存储加密
用于 Windows 的 BitLocker To Go。这个页面会读取系统上的 USB 或 SD 移动存储设备信息，并在设备级别启用整盘加密。
设备加密后，未解锁前不能正常读写；解锁只恢复本次访问权限，不会删除密码；设备拔出后仍保持加密状态，再次插入时仍需重新解锁。
该功能需要管理员权限运行程序，建议同时保存恢复信息文件，避免忘记密码后无法恢复数据。
"""


@dataclass(frozen=True)
class GuiCommandResult:
    """Captured result from an existing CLI command."""

    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class QuickActionResult:
    """Result from the simplified one-click workflow."""

    action: str
    output_path: Path
    detail: str


@dataclass(frozen=True)
class QuickActionPlan:
    """Read-only destination and capacity estimate for one quick action."""

    action: str
    source_path: Path
    output_path: Path
    source_size_bytes: int | None
    available_bytes: int | None


def build_quick_action_plan(action: str, source_path: str | Path) -> QuickActionPlan:
    """Describe the quick action's selected output without creating files."""

    normalized_action = _require_choice(action, QUICK_ACTIONS, "请选择加密或解密。", QUICK_ACTION_LABELS)
    source = Path(source_path)
    if not source.exists():
        raise FileNotFoundError(source)
    if normalized_action == "encrypt":
        if source.is_dir():
            proposed_output = get_folder_package_target_path(source)
        elif source.is_file():
            proposed_output = get_encrypted_target_path(source)
        else:
            raise ValueError("请选择文件或文件夹。")
    elif source.name.endswith(".zip.hse"):
        proposed_output = source.with_name(f"{source.name[:-8]}_decrypted")
    elif source.name.endswith(".hse"):
        proposed_output = source.with_name(source.name[:-4])
    else:
        raise ValueError("快速解密请选择 .hse 或 .zip.hse 文件。")

    output = make_available_path(proposed_output)
    available_bytes = None
    try:
        available_bytes = shutil.disk_usage(output.parent).free
    except OSError:
        pass
    source_size = None if source.is_dir() else source.stat().st_size
    return QuickActionPlan(
        action=normalized_action,
        source_path=source,
        output_path=output,
        source_size_bytes=source_size,
        available_bytes=available_bytes,
    )


def format_quick_action_plan(plan: QuickActionPlan) -> str:
    """Render a short preflight summary, avoiding false precision about output size."""

    action_name = QUICK_ACTION_LABELS[plan.action]
    details = [
        f"操作：{action_name}",
        f"来源：{plan.source_path}",
        f"预计输出：{plan.output_path}",
        (
            f"来源大小：{format_size_bytes(plan.source_size_bytes)}（解密后的实际大小可能不同）"
            if plan.source_size_bytes is not None
            else "来源大小：文件夹；为避免预检时扫描大量文件，此处不统计总大小。"
        ),
    ]
    if plan.available_bytes is None:
        details.append("目标磁盘剩余空间：暂时无法读取")
    else:
        details.append(f"目标磁盘剩余空间：{format_size_bytes(plan.available_bytes)}（执行时可能变化）")
    details.append("开始时会再次检查重名，必要时换用新名称；不会覆盖来源。文件夹包内部冲突会在校验后拒绝。")
    return "\n".join(details)


@dataclass(frozen=True)
class GeneratedConfigPlan:
    """Config payload plus runtime-only secrets needed for immediate GUI execution."""

    payload: dict[str, Any]
    runtime_env: dict[str, str]


def invoke_cli_command(args: list[str]) -> GuiCommandResult:
    """Run the existing CLI implementation and capture its text output."""

    stdout_buffer = io.StringIO()
    stderr_buffer = io.StringIO()
    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
        exit_code = cli_main(args)
    return GuiCommandResult(
        exit_code=exit_code,
        stdout=stdout_buffer.getvalue(),
        stderr=stderr_buffer.getvalue(),
    )


def build_validate_config_args(
    *,
    kind: str,
    config_path: str,
    strict: bool,
    report: bool,
    report_format: str,
    output_path: str,
    summary_only: bool,
    exit_code_on_issues: bool,
    warnings_as_errors: bool,
) -> list[str]:
    """Build CLI arguments for config validation."""

    normalized_config_path = _require_path(config_path, "请选择配置文件。")
    effective_exit_code_on_issues = exit_code_on_issues or warnings_as_errors
    effective_report = report or effective_exit_code_on_issues
    args = [
        "validate-config",
        "--kind",
        _require_choice(kind, CONFIG_KINDS, "请选择加密配置或解密配置。", CONFIG_KIND_LABELS),
        "--config",
        normalized_config_path,
    ]
    if strict:
        args.append("--strict")
    if effective_report:
        args.append("--report")
        args.extend(
            [
                "--format",
                _require_choice(report_format, REPORT_FORMATS, "请选择报告格式。", REPORT_FORMAT_LABELS),
            ]
        )
        if summary_only and not effective_exit_code_on_issues:
            args.append("--summary-only")
        if output_path.strip():
            args.extend(["--output", output_path.strip()])
        if effective_exit_code_on_issues:
            args.append("--exit-code-on-issues")
        if warnings_as_errors:
            args.append("--warnings-as-errors")
    return args


def build_batch_args(*, command: str, config_path: str) -> list[str]:
    """Build CLI arguments for batch encryption or decryption."""

    if command not in {"encrypt-batch", "decrypt-batch"}:
        raise ValueError("请选择 encrypt-batch 或 decrypt-batch。")
    return [command, "--config", _require_path(config_path, "请选择配置文件。")]


def build_init_example_args(*, mode: str, kind: str, output_path: str) -> list[str]:
    """Build CLI arguments for example config generation."""

    return [
        "init-example",
        "--mode",
        _require_choice(mode, SECURITY_MODES, "请选择保存密码表的方式。", SECURITY_MODE_LABELS),
        "--kind",
        _require_choice(kind, CONFIG_KINDS, "请选择加密配置或解密配置。", CONFIG_KIND_LABELS),
        "--output",
        _require_path(output_path, "请选择输出路径。"),
    ]


def parse_nonempty_lines(value: str) -> list[str]:
    """Parse newline-separated text fields."""

    return [line.strip() for line in value.splitlines() if line.strip() and not line.strip().startswith("#")]


def parse_password_override_lines(value: str) -> dict[str, str]:
    """Parse `path=password` lines used by the file-config tab."""

    overrides: dict[str, str] = {}
    for line in parse_nonempty_lines(value):
        if "=" not in line:
            raise ValueError(f"密码行需要使用 路径=密码 格式：{line}")
        path, password = line.split("=", 1)
        path = path.strip()
        password = password.strip()
        if not path or not password:
            raise ValueError(f"密码行的路径和密码都不能为空：{line}")
        overrides[path] = password
    return overrides


def parse_folder_inner_password_lines(value: str) -> tuple[dict[str, list[str]], dict[str, dict[str, str]]]:
    """Parse `folder|relative/path|password` lines for folder-internal encryption."""

    selections: dict[str, list[str]] = {}
    passwords: dict[str, dict[str, str]] = {}
    for line in parse_nonempty_lines(value):
        parts = [part.strip() for part in line.split("|")]
        if len(parts) != 3:
            raise ValueError(f"文件夹内单独加密行需要使用 文件夹路径|相对路径|密码 格式：{line}")
        folder, relative_path, password = parts
        if not folder or not relative_path or not password:
            raise ValueError(f"文件夹路径、相对路径和密码都不能为空：{line}")
        selections.setdefault(folder, [])
        if relative_path not in selections[folder]:
            selections[folder].append(relative_path)
        passwords.setdefault(folder, {})[relative_path] = password
    return selections, passwords


def build_file_encryption_config_plan(
    *,
    sources_text: str,
    default_password: str,
    metadata_password: str,
    output_dir: str,
    security_mode: str,
    source_passwords_text: str = "",
    folder_inner_passwords_text: str = "",
    bundle_output_path: str = "",
    manifest_output_path: str = "",
    password_table_output_path: str = "",
    template_output_path: str = "",
    package_as_bundle: bool | None = None,
    write_password_table: bool | None = None,
    write_internal_password_tables: bool | None = None,
    password_output: str = PASSWORD_OUTPUT_ENV,
) -> GeneratedConfigPlan:
    """Build an encryption config without persisting GUI-entered secrets by default."""

    sources = parse_nonempty_lines(sources_text)
    if not sources:
        raise ValueError("请至少添加一个要加密的文件或文件夹。")
    if not default_password:
        raise ValueError("请输入主加密密码。")
    if not metadata_password:
        metadata_password = default_password
    output_dir = _require_path(output_dir, "请选择输出目录。")
    security_mode_value = _require_choice(security_mode, SECURITY_MODES, "请选择密码表保存方式。", SECURITY_MODE_LABELS)
    if write_password_table is None:
        write_password_table = security_mode_value == "compatible"
    if write_internal_password_tables is None:
        write_internal_password_tables = security_mode_value in {"compatible", "hardened"}
    source_overrides = parse_password_override_lines(source_passwords_text)
    folder_selections, folder_passwords = parse_folder_inner_password_lines(folder_inner_passwords_text)
    runtime_env: dict[str, str] = {}
    source_passwords = {
        source: _secret_spec_for_gui_password(
            source_overrides.get(source, default_password),
            f"HSE_GUI_SOURCE_PASSWORD_{index}",
            runtime_env,
            password_output,
        )
        for index, source in enumerate(sources, start=1)
    }
    metadata_secret = _secret_spec_for_gui_password(
        metadata_password,
        "HSE_GUI_METADATA_PASSWORD",
        runtime_env,
        password_output,
    )
    folder_secret_specs: dict[str, dict[str, Any]] = {}
    for folder_index, (folder, relative_passwords) in enumerate(folder_passwords.items(), start=1):
        folder_secret_specs[folder] = {}
        for relative_index, (relative_path, password) in enumerate(relative_passwords.items(), start=1):
            folder_secret_specs[folder][relative_path] = _secret_spec_for_gui_password(
                password,
                f"HSE_GUI_FOLDER_INNER_PASSWORD_{folder_index}_{relative_index}",
                runtime_env,
                password_output,
            )
    effective_package_as_bundle = len(sources) > 1 if package_as_bundle is None else bool(package_as_bundle)
    payload: dict[str, Any] = {
        "sources": sources,
        "source_passwords": source_passwords,
        "metadata_password": metadata_secret,
        "output_dir": output_dir,
        "security_mode": security_mode_value,
        "package_as_bundle": effective_package_as_bundle,
        "individually_encrypted_files_by_folder": folder_selections,
        "folder_inner_passwords": folder_secret_specs,
        "write_password_table": bool(write_password_table),
        "write_internal_password_tables": bool(write_internal_password_tables),
    }
    if bundle_output_path.strip() and effective_package_as_bundle:
        payload["bundle_output_path"] = bundle_output_path.strip()
    if manifest_output_path.strip():
        payload["manifest_output_path"] = manifest_output_path.strip()
    if password_table_output_path.strip():
        payload["password_table_output_path"] = password_table_output_path.strip()
    if template_output_path.strip():
        payload["template_output_path"] = template_output_path.strip()
    return GeneratedConfigPlan(payload=payload, runtime_env=runtime_env)


def build_file_encryption_config_payload(**kwargs: Any) -> dict[str, Any]:
    """Build an encryption JSON payload from beginner-friendly text fields."""

    return build_file_encryption_config_plan(**kwargs).payload


def build_file_decryption_config_plan(
    *,
    encrypted_files_text: str,
    manifest_path: str,
    password_table_path: str,
    template_path: str,
    metadata_password: str,
    output_dir: str,
    security_mode: str,
    password_output: str = PASSWORD_OUTPUT_ENV,
) -> GeneratedConfigPlan:
    """Build a decryption config without persisting GUI-entered secrets by default."""

    encrypted_files = parse_nonempty_lines(encrypted_files_text)
    if not encrypted_files:
        raise ValueError("请至少添加一个要解密的 .hse 文件。")
    runtime_env: dict[str, str] = {}
    payload: dict[str, Any] = {
        "encrypted_files": encrypted_files,
        "manifest_path": _require_path(manifest_path, "请选择 manifest 文件。"),
        "password_table_path": _require_path(password_table_path, "请选择加密密码表。"),
        "template_path": _require_path(template_path, "请选择 template 文件。"),
        "metadata_password": _secret_spec_for_gui_password(
            _require_path(metadata_password, "请输入密码表/清单密码。"),
            "HSE_GUI_METADATA_PASSWORD",
            runtime_env,
            password_output,
        ),
        "output_dir": _require_path(output_dir, "请选择输出目录。"),
        "security_mode": _require_choice(security_mode, SECURITY_MODES, "请选择密码表保存方式。", SECURITY_MODE_LABELS),
    }
    if payload["security_mode"] != "compatible":
        raise ValueError("手动指定密码表时，请选择“简单兼容：保存完整密码表”。")
    return GeneratedConfigPlan(payload=payload, runtime_env=runtime_env)


def build_file_decryption_config_payload(**kwargs: Any) -> dict[str, Any]:
    """Build a decryption JSON payload with manually chosen sidecar paths."""

    return build_file_decryption_config_plan(**kwargs).payload


def write_json_config_file(payload: dict[str, Any], output_path: str | Path) -> Path:
    """Persist a generated config payload."""

    target = Path(_require_path(str(output_path), "请选择配置保存路径。"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return target


def run_quick_action(
    action: str,
    source_path: str | Path,
    password: str,
    *,
    cancel_check: Callable[[], None] | None = None,
    planned_output_path: str | Path | None = None,
) -> QuickActionResult:
    """Run the no-config quick encrypt/decrypt workflow."""

    normalized_action = _require_choice(action, QUICK_ACTIONS, "请选择加密或解密。", QUICK_ACTION_LABELS)
    source = Path(source_path)
    if not password:
        raise ValueError("请输入密码。")
    if not source.exists():
        raise FileNotFoundError(source)

    if normalized_action == "encrypt":
        if source.is_dir():
            target = make_available_path(get_folder_package_target_path(source))
            package_folder_to_encrypted_archive(
                source,
                target,
                folder_password=password,
                metadata_password=password,
            )
            return QuickActionResult(
                action=normalized_action,
                output_path=target,
                detail="文件夹已加密。请保存输出文件和主加密密码。",
            )
        if not source.is_file():
            raise ValueError("请选择文件或文件夹。")
        target = (
            Path(planned_output_path)
            if planned_output_path is not None
            else make_available_path(get_encrypted_target_path(source))
        )
        encrypt_file_streaming(source, target, password, cancel_check=cancel_check, no_overwrite=True)
        return QuickActionResult(
            action=normalized_action,
            output_path=target,
            detail="文件已加密为 .hse。请保存该文件和主加密密码。",
        )

    if source.name.endswith(".zip.hse"):
        output_dir = make_available_path(source.with_name(f"{source.name[:-8]}_decrypted"))
        result = decrypt_folder_archive(
            source,
            output_dir,
            folder_password=password,
            metadata_password=password,
        )
        return QuickActionResult(
            action=normalized_action,
            output_path=result.extracted_root,
            detail="文件夹包已解密到新目录。",
        )
    if source.name.endswith(".hse"):
        target = (
            Path(planned_output_path)
            if planned_output_path is not None
            else make_available_path(source.with_name(source.name[:-4]))
        )
        decrypt_file_streaming(source, target, password, cancel_check=cancel_check, no_overwrite=True)
        return QuickActionResult(
            action=normalized_action,
            output_path=target,
            detail="文件已解密。",
        )
    raise ValueError("快速解密请选择 .hse 或 .zip.hse 文件。")


def make_available_path(path: str | Path) -> Path:
    """Return a non-existing sibling path without overwriting user files."""

    target = Path(path)
    if not target.exists():
        return target
    for index in range(1, 1000):
        candidate = target.with_name(f"{target.stem} ({index}){target.suffix}")
        if not candidate.exists():
            return candidate
    raise FileExistsError(f"无法为输出自动选择可用文件名：{target}")


def split_drop_paths(data: str, splitlist: Any | None = None) -> list[str]:
    """Parse TkinterDnD file-list payloads into filesystem paths."""

    if not data.strip():
        return []
    if splitlist is not None:
        try:
            return [str(item) for item in splitlist(data) if str(item).strip()]
        except tk.TclError:
            pass
    try:
        interpreter = tk.Tcl()
        return [str(item) for item in interpreter.splitlist(data) if str(item).strip()]
    except tk.TclError:
        return [data.strip()]


def choose_multi_file_workflow(paths: list[str], quick_action: str) -> str:
    """Choose the advanced workflow reached from quick-use multi-file entry points."""

    if not paths:
        raise ValueError("请选择多个文件。")
    action = _require_choice(quick_action, QUICK_ACTIONS, "请选择加密或解密。", QUICK_ACTION_LABELS)
    if action == "decrypt" or all(path.lower().endswith(".hse") for path in paths):
        return "decrypt"
    return "encrypt"


def config_uses_prompt_provider(config_path: str) -> bool:
    """Return whether a config contains prompt password providers."""

    path = Path(config_path)
    if not path.is_file():
        return False
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return _contains_prompt_provider(payload)


def build_validation_result_guidance(args: list[str], result: GuiCommandResult) -> str:
    """Build a user-facing issue summary for failed GUI validation runs."""

    if result.exit_code == 0 or not args or args[0] != "validate-config":
        return ""

    summary = _extract_json_summary(result.stdout)
    issues = summary.get("issues", []) if isinstance(summary, dict) else []
    if not issues:
        detail = (result.stderr or result.stdout).strip()
        lines = [
            "检查未完成，未取得结构化问题列表。",
            "异常信息：",
            detail or "没有返回详细错误信息。",
            "解决建议：确认配置文件路径存在、JSON 格式正确，并检查配置用途是否选择正确。",
        ]
        return "\n".join(lines)

    lines = ["检查发现的问题和处理建议："]
    for index, issue in enumerate(issues, start=1):
        severity = issue.get("severity", "issue")
        severity_label = {"error": "异常", "warning": "警告"}.get(severity, severity)
        lines.append(f"{index}. {severity_label} {issue.get('code', 'unknown')}")
        lines.append(f"   异常信息：{issue.get('message', '没有返回问题说明。')}")
        lines.append(f"   解决建议：{issue.get('suggestion', '请检查配置文件后重试。')}")
    return "\n".join(lines)


def format_size_bytes(value: int | None) -> str:
    """Format a byte count into a short human-readable string."""

    if value is None:
        return "-"
    size = float(value)
    units = ("B", "KB", "MB", "GB", "TB")
    unit = units[0]
    for unit in units:
        if size < 1024 or unit == units[-1]:
            break
        size /= 1024
    if unit == "B":
        return f"{int(size)} {unit}"
    return f"{size:.1f} {unit}"


def describe_removable_device_status(device: RemovableStorageDevice) -> str:
    """Return a short BitLocker status label for the removable-device table."""

    status = (device.bitlocker_volume_status or "").strip().casefold()
    protection = (device.bitlocker_protection_status or "").strip().casefold()
    if status == "encryptioninprogress":
        if device.bitlocker_encryption_percentage is not None:
            return f"正在加密 {device.bitlocker_encryption_percentage}%"
        return "正在加密"
    if status == "decryptioninprogress":
        return "正在解密"
    if status == "encryptionpaused":
        return "加密已暂停"
    if status == "decryptionpaused":
        return "解密已暂停"
    if status == "fullyencrypted":
        if protection == "off":
            return "已加密（保护关闭）"
        if protection == "unknown" or not protection:
            return "已加密（保护状态未知）"
        return "已加密"
    if status == "fullydecrypted":
        if protection == "on":
            return "状态不一致（保护已启用）"
        if protection == "unknown" or not protection:
            return "未加密（保护状态未知）"
        return "未加密"
    if status == "unknown" or not status:
        if protection == "on":
            return "保护已启用（卷状态未知）"
        return "未知"
    if device.bitlocker_volume_status:
        return device.bitlocker_volume_status
    return "未知"


def describe_removable_encryption_gate(device: RemovableStorageDevice) -> str | None:
    """Explain why an encryption start should be ignored for the selected volume."""

    status = (device.bitlocker_volume_status or "").strip().casefold()
    protection = (device.bitlocker_protection_status or "").strip().casefold()
    if status == "encryptioninprogress":
        progress = (
            f"（{device.bitlocker_encryption_percentage}%）"
            if device.bitlocker_encryption_percentage is not None
            else ""
        )
        return f"{device.mount_point} 正在进行 BitLocker 加密{progress}，请勿重复启动；保持设备连接并刷新查看进度。"
    if status == "decryptioninprogress":
        return f"{device.mount_point} 正在进行 BitLocker 解密，当前不能开始加密；请等待转换结束并刷新状态。"
    if status == "encryptionpaused":
        return f"{device.mount_point} 的 BitLocker 加密已暂停；请先刷新并检查卷状态，不要重复启动加密。"
    if status == "decryptionpaused":
        return f"{device.mount_point} 的 BitLocker 解密已暂停；请先检查卷状态，不要启动加密。"
    if status == "fullyencrypted":
        if protection == "off":
            return f"{device.mount_point} 已完成加密，但保护状态为关闭；请勿重复启动加密，先刷新并检查 BitLocker 状态。"
        if protection == "on":
            return f"{device.mount_point} 已启用 BitLocker，请勿重复加密；需要访问时请使用“解锁设备”。"
        return f"{device.mount_point} 已完成加密，但保护状态未知；请勿重复启动加密，刷新并检查 BitLocker 状态。"
    if status == "fullydecrypted":
        if protection == "off":
            return None
        return f"{device.mount_point} 报告为未加密，但保护状态为 {device.bitlocker_protection_status or '未知'}；状态不一致，刷新后再处理。"
    if protection == "on":
        return f"{device.mount_point} 的 BitLocker 保护已启用，但卷转换状态未知；请勿重复启动加密，刷新并检查设备状态。"
    if status == "unknown" or not status:
        return f"无法确认 {device.mount_point} 的 BitLocker 卷状态；为避免重复加密，当前不会启动操作。请刷新设备状态后再试。"
    if status:
        return f"{device.mount_point} 当前状态为 {device.bitlocker_volume_status}，暂不能开始加密；请勿重复操作，刷新设备状态后再处理。"


def describe_removable_unlock_gate(device: RemovableStorageDevice) -> str | None:
    """Explain why an unlock request is unnecessary or unsafe for the selected volume."""

    status = (device.bitlocker_volume_status or "").strip().casefold()
    protection = (device.bitlocker_protection_status or "").strip().casefold()
    lock_status = (device.bitlocker_lock_status or "").strip().casefold()
    if status == "fullydecrypted":
        if protection == "off":
            return f"{device.mount_point} 尚未启用 BitLocker，无法执行解锁。"
        return f"{device.mount_point} 报告为完全解密，但保护状态为 {device.bitlocker_protection_status or '未知'}；请刷新设备状态后再处理。"
    if lock_status == "unlocked":
        return f"{device.mount_point} 当前已解锁，无需重复解锁；可直接打开盘符。"
    # A locked volume can have ProtectionStatus=Unknown until unlocked. Allow
    # Windows to validate the supplied protector rather than blocking on it.
    return None


def describe_removable_lock_gate(device: RemovableStorageDevice) -> str | None:
    """Explain why a lock request is unnecessary or unsafe for the selected volume."""

    status = (device.bitlocker_volume_status or "").strip().casefold()
    protection = (device.bitlocker_protection_status or "").strip().casefold()
    lock_status = (device.bitlocker_lock_status or "").strip().casefold()
    if lock_status == "locked":
        return f"{device.mount_point} 已上锁，无需重复操作。"
    if device.auto_unlock_enabled is True:
        return (
            f"{device.mount_point} 已启用自动解锁，Windows 当前不允许上锁。请先在管理员 PowerShell 运行 "
            f"Disable-BitLockerAutoUnlock -MountPoint '{device.mount_point}'，刷新状态后再试。"
        )
    if status in {"encryptioninprogress", "decryptioninprogress"}:
        return f"{device.mount_point} 正在进行 BitLocker 转换；请等待转换结束并刷新状态后再上锁。"
    if status in {"encryptionpaused", "decryptionpaused"}:
        return f"{device.mount_point} 的 BitLocker 转换已暂停；请先检查状态并恢复转换，再决定是否上锁。"
    if status == "fullydecrypted":
        return f"{device.mount_point} 尚未启用 BitLocker，无法执行上锁。"
    if status == "fullyencrypted" and protection == "on":
        return None
    if status == "fullyencrypted":
        return f"{device.mount_point} 已完成加密，但保护状态为 {device.bitlocker_protection_status or '未知'}；刷新并确认保护状态后再上锁。"
    return f"无法确认 {device.mount_point} 已完成 BitLocker 加密；当前不会执行上锁，请刷新设备状态后再试。"


def describe_removable_inventory_status(inventory: RemovableStorageInventory) -> str:
    """Return the status line shown above the removable-device list."""

    if inventory.status_warning:
        return inventory.status_warning
    if not inventory.devices:
        return "未检测到可操作的 USB 或 SD 移动存储设备。"
    return f"已检测到 {len(inventory.devices)} 个可移动存储卷，可在下方选择后执行加密、解锁或上锁。"


def build_removable_action_summary(action: str, result: BitLockerActionResult) -> str:
    """Summarize a removable-device action for the shared GUI log."""

    lines = [
        f"{action}完成：{result.mount_point}",
        f"卷状态：{result.volume_status or '未知'}",
        f"保护状态：{result.protection_status or '未知'}",
        f"锁定状态：{result.lock_status or '未知'}",
    ]
    if result.encryption_percentage is not None:
        lines.append(f"加密进度：{result.encryption_percentage}%")
    if result.encryption_method:
        lines.append(f"加密算法：{result.encryption_method}")
    if result.auto_unlock_enabled is not None:
        lines.append(f"自动解锁：{'开启' if result.auto_unlock_enabled else '关闭'}")
    if result.recovery_file is not None:
        lines.append(f"恢复信息：{result.recovery_file}")
    return "\n".join(lines)


def smoke_test() -> None:
    """Validate GUI imports without opening a window."""

    root = tk.Tcl()
    if not root.call("info", "patchlevel"):
        raise RuntimeError("tkinter 不可用")


def create_gui_root() -> tk.Tk:
    """Create a Tk root with drag-and-drop support when available."""

    if TkinterDnD is not None:
        return TkinterDnD.Tk()
    return tk.Tk()

def get_gui_resource_base_dir() -> Path:
    """Return the directory that contains packaged docs/examples resources."""

    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def open_path_in_file_manager(path: Path) -> None:
    """Open a file or folder with the platform default application."""

    if not path.exists():
        raise FileNotFoundError(path)
    if sys.platform.startswith("win"):
        os.startfile(path)  # type: ignore[attr-defined]
        return
    if sys.platform == "darwin":
        import subprocess

        subprocess.Popen(["open", str(path)])
        return

    import subprocess

    subprocess.Popen(["xdg-open", str(path)])

class HighSecurityEncryptorApp(ttk.Frame):
    """Main Tkinter application."""

    def __init__(self, master: tk.Tk) -> None:
        super().__init__(master, padding=12)
        self.master = master
        self.master.title("文件加解密工具")
        self.master.minsize(860, 620)
        self._is_busy = False
        self._last_generated_runtime_env: dict[str, str] = {}
        self._job_controller = JobController()
        self._active_job_id: str | None = None
        self._queue_job_ids: list[str] = []
        self._quick_job_sources: dict[str, tuple[str, str]] = {}
        self._failed_quick_sources: dict[str, tuple[str, str]] = {}
        self._batch_job_sources: dict[str, tuple[str, str]] = {}
        self._failed_batch_sources: dict[str, tuple[str, str]] = {}
        self._close_requested = False

        self.pack(fill=tk.BOTH, expand=True)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        self._build_controls()
        self._build_log()
        self.master.protocol("WM_DELETE_WINDOW", self._close_app)
        self.after(150, lambda: self._refresh_removable_devices(show_message=False, write_log=False))

    def _build_controls(self) -> None:
        notebook = ttk.Notebook(self)
        notebook.grid(row=0, column=0, sticky="nsew")
        self.main_notebook = notebook

        self._build_quick_tab(notebook)
        self._build_encrypt_tab(notebook)
        self._build_decrypt_tab(notebook)
        self._build_removable_storage_tab(notebook)
        self._build_validate_tab(notebook)
        self._build_examples_tab(notebook)
        self._build_help_tab(notebook)
        self._build_start_tab(notebook)

    def _build_start_tab(self, notebook: ttk.Notebook) -> None:
        frame = ttk.Frame(notebook, padding=16)
        notebook.insert(0, frame, text="开始")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(2, weight=1)

        ttk.Label(frame, text="安全工具箱", font=("TkDefaultFont", 18, "bold")).grid(
            row=0, column=0, sticky="w", pady=(0, 4)
        )
        ttk.Label(
            frame,
            text="按你要完成的任务选择模块。卡片说明上手难度、适用场景和操作前准备；不熟悉时先读教程，再处理重要资料。",
            wraplength=820,
            justify=tk.LEFT,
        ).grid(row=1, column=0, sticky="w", pady=(0, 14))

        scroll_frame = ttk.Frame(frame)
        scroll_frame.grid(row=2, column=0, sticky="nsew")
        scroll_frame.columnconfigure(0, weight=1)
        scroll_frame.rowconfigure(0, weight=1)
        scroll_canvas = tk.Canvas(scroll_frame, highlightthickness=0, borderwidth=0)
        scroll_canvas.grid(row=0, column=0, sticky="nsew")
        scroll_bar = ttk.Scrollbar(scroll_frame, orient=tk.VERTICAL, command=scroll_canvas.yview)
        scroll_bar.grid(row=0, column=1, sticky="ns")
        scroll_canvas.configure(yscrollcommand=scroll_bar.set)

        cards = ttk.Frame(scroll_canvas)
        cards_window = scroll_canvas.create_window((0, 0), window=cards, anchor="nw")
        cards.columnconfigure(0, weight=1)
        cards.columnconfigure(1, weight=1)
        cards.bind(
            "<Configure>",
            lambda _event: scroll_canvas.configure(scrollregion=scroll_canvas.bbox("all")),
        )
        scroll_canvas.bind(
            "<Configure>",
            lambda event: scroll_canvas.itemconfigure(cards_window, width=event.width),
        )

        modules = tuple(
            module
            for module in START_MODULES
            if module.key != "hse2" or callable(getattr(self, "_open_hse2_experimental_gui", None))
        )
        for index, module in enumerate(modules):
            card = ttk.LabelFrame(cards, text=module.title, padding=12)
            row, column = divmod(index, 2)
            card.grid(row=row, column=column, sticky="nsew", padx=6, pady=6)
            card.columnconfigure(0, weight=1)
            thumbnail = tk.Canvas(card, width=350, height=96, highlightthickness=0, borderwidth=0)
            thumbnail.grid(row=0, column=0, sticky="ew", pady=(0, 9))
            draw_start_module_thumbnail(thumbnail, module.illustration)
            ttk.Label(card, text=module.summary, wraplength=350, justify=tk.LEFT).grid(
                row=1, column=0, sticky="w", pady=(0, 6)
            )
            ttk.Label(card, text=f"上手难度：{module.difficulty}", font=("TkDefaultFont", 9, "bold")).grid(
                row=2, column=0, sticky="w", pady=(0, 2)
            )
            ttk.Label(card, text=f"适用范围：{module.audience}", wraplength=350, justify=tk.LEFT).grid(
                row=3, column=0, sticky="w", pady=2
            )
            ttk.Label(card, text=f"建议准备：{module.prerequisites}", wraplength=350, justify=tk.LEFT).grid(
                row=4, column=0, sticky="w", pady=2
            )
            ttk.Label(card, text=f"注意：{module.caution}", wraplength=350, justify=tk.LEFT).grid(
                row=5, column=0, sticky="w", pady=(2, 8)
            )
            action_row = ttk.Frame(card)
            action_row.grid(row=6, column=0, sticky="w")
            for target, button_text in module.actions:
                ttk.Button(
                    action_row,
                    text=button_text,
                    command=lambda key=target: self._navigate_start_task(key),
                ).pack(side=tk.LEFT, padx=(0, 6))

        def scroll_module_cards(event: tk.Event) -> str:
            direction = -1 if event.delta > 0 else 1
            scroll_canvas.yview_scroll(direction * max(1, abs(event.delta) // 120), "units")
            return "break"

        def bind_module_card_wheel(widget: tk.Widget) -> None:
            widget.bind("<MouseWheel>", scroll_module_cards)
            for child in widget.winfo_children():
                bind_module_card_wheel(child)

        bind_module_card_wheel(cards)

        notebook.select(frame)

    def _navigate_start_task(self, target: str) -> None:
        if target in {"quick_encrypt", "quick_decrypt"}:
            action = "decrypt" if target == "quick_decrypt" else "encrypt"
            self.quick_action.set(QUICK_ACTION_LABELS[action])
            self._select_main_tab("快速使用")
        elif target == "encrypt_many":
            self._open_encrypt_multi_file_setup()
        elif target == "decrypt_many":
            self._open_decrypt_multi_file_setup()
        elif target == "validate":
            self._select_main_tab("检查配置")
        elif target == "examples":
            self._select_main_tab("生成配置")
        elif target == "removable":
            self._select_main_tab("移动存储加密")
        elif target == "help":
            self._select_main_tab("说明")
        elif target == "hse2":
            open_hse2 = getattr(self, "_open_hse2_experimental_gui", None)
            if not callable(open_hse2):
                raise LookupError("HSE2 工具未包含在当前图形界面中。")
            open_hse2()
        else:
            raise ValueError(f"Unknown start task: {target}")

    def _select_main_tab(self, label: str) -> None:
        for tab_id in self.main_notebook.tabs():
            if self.main_notebook.tab(tab_id, "text") == label:
                self.main_notebook.select(tab_id)
                return
        raise LookupError(f"The GUI tab is unavailable: {label}")

    def _build_quick_tab(self, notebook: ttk.Notebook) -> None:
        frame = ttk.Frame(notebook, padding=12)
        notebook.add(frame, text="快速使用")
        frame.columnconfigure(1, weight=1)

        self.quick_action = tk.StringVar(value=QUICK_ACTION_LABELS["encrypt"])
        self.quick_source = tk.StringVar()
        self.quick_password = tk.StringVar()
        self.quick_password_confirm = tk.StringVar()

        ttk.Label(
            frame,
            text="不写配置，直接加密或解密一个文件/文件夹。可拖入文件或文件夹，输出不会覆盖已有文件。",
        ).grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 10))
        self._add_choice_row(frame, 1, "我要", self.quick_action, _choice_label_values(QUICK_ACTION_LABELS))

        ttk.Label(frame, text="文件或文件夹").grid(row=2, column=0, sticky="w", pady=4)
        source_entry = ttk.Entry(frame, textvariable=self.quick_source)
        source_entry.grid(row=2, column=1, sticky="ew", padx=(8, 8), pady=4)
        ttk.Button(frame, text="选择文件", command=self._browse_quick_file).grid(row=2, column=2, pady=4)
        ttk.Button(frame, text="选择文件夹", command=self._browse_quick_folder).grid(row=2, column=3, pady=4)

        ttk.Label(frame, text="主加密密码").grid(row=3, column=0, sticky="w", pady=4)
        self.quick_password_entry = ttk.Entry(frame, textvariable=self.quick_password, show="*")
        self.quick_password_entry.grid(
            row=3,
            column=1,
            sticky="ew",
            padx=(8, 8),
            pady=4,
        )
        ttk.Label(frame, text="确认主加密密码").grid(row=4, column=0, sticky="w", pady=4)
        ttk.Entry(frame, textvariable=self.quick_password_confirm, show="*").grid(
            row=4,
            column=1,
            sticky="ew",
            padx=(8, 8),
            pady=4,
        )

        ttk.Label(
            frame,
            text="加密时请填写两次主加密密码；解密时只需要填写“主加密密码”。多个文件请用下面的多文件入口。",
        ).grid(row=5, column=0, columnspan=4, sticky="w", pady=(8, 0))
        action_row = ttk.Frame(frame)
        action_row.grid(row=6, column=0, columnspan=4, sticky="w", pady=(14, 0))
        ttk.Button(action_row, text="一键开始", command=self._run_quick).pack(side=tk.LEFT)
        ttk.Button(action_row, text="多个文件加密", command=self._open_encrypt_multi_file_setup).pack(
            side=tk.LEFT,
            padx=(8, 0),
        )
        ttk.Button(action_row, text="多个文件解密", command=self._open_decrypt_multi_file_setup).pack(
            side=tk.LEFT,
            padx=(8, 0),
        )

        self.quick_guidance = ttk.Label(frame, wraplength=760, justify=tk.LEFT)
        self.quick_guidance.grid(row=7, column=0, columnspan=4, sticky="w", pady=(14, 0))
        self.quick_action.trace_add("write", self._refresh_quick_guidance)
        self._refresh_quick_guidance()

        self._enable_drop_target(frame, self._handle_quick_drop)
        self._enable_drop_target(source_entry, self._handle_quick_drop)

    def _refresh_quick_guidance(self, *_args: Any) -> None:
        action = next(
            (key for key, label in QUICK_ACTION_LABELS.items() if label == self.quick_action.get()),
            None,
        )
        if action is None:
            return
        self.quick_guidance.configure(text=build_quick_task_guidance(action))

    def _build_file_encrypt_config_tab(self, notebook: ttk.Notebook, *, tab_text: str = "多文件配置") -> ttk.Frame:
        frame = ttk.Frame(notebook, padding=10)
        notebook.add(frame, text=tab_text)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(1, weight=1)
        frame.rowconfigure(6, weight=1)
        frame.rowconfigure(7, weight=1)

        self.config_encrypt_sources = scrolledtext.ScrolledText(frame, height=5, wrap=tk.WORD)
        self.config_encrypt_source_passwords = scrolledtext.ScrolledText(frame, height=4, wrap=tk.WORD)
        self.config_encrypt_folder_inner = scrolledtext.ScrolledText(frame, height=4, wrap=tk.WORD)
        self.config_encrypt_default_password = tk.StringVar()
        self.config_encrypt_metadata_password = tk.StringVar()
        self.config_encrypt_output_dir = tk.StringVar()
        self.config_encrypt_security_mode = tk.StringVar(value=SECURITY_MODE_LABELS["no-password-tables"])
        self.config_encrypt_bundle_path = tk.StringVar()
        self.config_encrypt_manifest_path = tk.StringVar()
        self.config_encrypt_password_table_path = tk.StringVar()
        self.config_encrypt_template_path = tk.StringVar()
        self.config_encrypt_save_path = tk.StringVar()
        self.config_encrypt_write_password_table = tk.BooleanVar(value=False)
        self.config_encrypt_write_internal_password_tables = tk.BooleanVar(value=False)

        ttk.Label(frame, text="加密文件/文件夹，每行一个").grid(row=0, column=0, sticky="nw", pady=4)
        self.config_encrypt_sources.grid(row=0, column=1, sticky="nsew", padx=(8, 8), pady=4)
        buttons = ttk.Frame(frame)
        buttons.grid(row=0, column=2, sticky="n", pady=4)
        ttk.Button(buttons, text="添加文件", command=self._add_config_encrypt_files).pack(fill=tk.X, pady=(0, 4))
        ttk.Button(buttons, text="添加文件夹", command=self._add_config_encrypt_folder).pack(fill=tk.X)

        self._add_secret_row(frame, 1, "主加密密码", self.config_encrypt_default_password)
        self._add_secret_row(frame, 2, "密码表/清单密码（留空则同主加密密码）；详见说明", self.config_encrypt_metadata_password)
        self._add_path_row(frame, 3, "输出目录", self.config_encrypt_output_dir, self._browse_config_encrypt_output_dir)
        self._add_choice_row(
            frame,
            4,
            "密码表保存方式",
            self.config_encrypt_security_mode,
            _choice_label_values(SECURITY_MODE_LABELS),
        )
        options = ttk.Frame(frame)
        options.grid(row=5, column=1, sticky="w", pady=4)
        ttk.Checkbutton(options, text="输出加密密码表", variable=self.config_encrypt_write_password_table).pack(
            side=tk.LEFT,
            padx=(0, 12),
        )
        ttk.Checkbutton(
            options,
            text="文件夹内单独加密时输出内部密码表",
            variable=self.config_encrypt_write_internal_password_tables,
        ).pack(side=tk.LEFT)

        ttk.Label(frame, text="单独文件密码\n格式：完整路径=密码\n详见说明").grid(row=6, column=0, sticky="nw", pady=4)
        self.config_encrypt_source_passwords.grid(row=6, column=1, columnspan=2, sticky="nsew", padx=(8, 0), pady=4)
        ttk.Label(frame, text="文件夹内单独加密\n格式：文件夹路径|相对路径|密码\n详见说明").grid(row=7, column=0, sticky="nw", pady=4)
        self.config_encrypt_folder_inner.grid(row=7, column=1, columnspan=2, sticky="nsew", padx=(8, 0), pady=4)

        self._add_path_row(
            frame,
            8,
            "多文件加密包保存到",
            self.config_encrypt_bundle_path,
            self._browse_config_encrypt_bundle,
            save=True,
        )
        self._add_path_row(frame, 9, "manifest 保存到", self.config_encrypt_manifest_path, self._browse_config_encrypt_manifest, save=True)
        self._add_path_row(
            frame,
            10,
            "加密密码表保存到",
            self.config_encrypt_password_table_path,
            self._browse_config_encrypt_password_table,
            save=True,
        )
        self._add_path_row(frame, 11, "template 保存到", self.config_encrypt_template_path, self._browse_config_encrypt_template, save=True)
        self._add_path_row(frame, 12, "配置保存到", self.config_encrypt_save_path, self._browse_config_encrypt_save, save=True)

        action_row = ttk.Frame(frame)
        action_row.grid(row=13, column=1, sticky="w", pady=(10, 0))
        ttk.Button(action_row, text="生成加密配置", command=self._generate_file_encrypt_config).pack(side=tk.LEFT)
        ttk.Button(action_row, text="生成并开始加密", command=self._generate_and_run_file_encrypt_config).pack(
            side=tk.LEFT,
            padx=(8, 0),
        )
        return frame

    def _build_file_decrypt_config_tab(self, notebook: ttk.Notebook, *, tab_text: str = "多文件解密配置") -> ttk.Frame:
        frame = ttk.Frame(notebook, padding=10)
        notebook.add(frame, text=tab_text)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(0, weight=1)

        self.config_decrypt_files = scrolledtext.ScrolledText(frame, height=5, wrap=tk.WORD)
        self.config_decrypt_manifest_path = tk.StringVar()
        self.config_decrypt_password_table_path = tk.StringVar()
        self.config_decrypt_template_path = tk.StringVar()
        self.config_decrypt_metadata_password = tk.StringVar()
        self.config_decrypt_output_dir = tk.StringVar()
        self.config_decrypt_security_mode = tk.StringVar(value=SECURITY_MODE_LABELS["compatible"])
        self.config_decrypt_save_path = tk.StringVar()

        ttk.Label(frame, text="要解密的 .hse 文件，每行一个").grid(row=0, column=0, sticky="nw", pady=4)
        self.config_decrypt_files.grid(row=0, column=1, sticky="nsew", padx=(8, 8), pady=4)
        ttk.Button(frame, text="添加文件", command=self._add_config_decrypt_files).grid(row=0, column=2, sticky="n", pady=4)
        self._add_path_row(frame, 1, "manifest 文件", self.config_decrypt_manifest_path, self._browse_config_decrypt_manifest)
        self._add_path_row(frame, 2, "加密密码表", self.config_decrypt_password_table_path, self._browse_config_decrypt_password_table)
        self._add_path_row(frame, 3, "template 文件", self.config_decrypt_template_path, self._browse_config_decrypt_template)
        self._add_secret_row(frame, 4, "密码表/清单密码", self.config_decrypt_metadata_password)
        self._add_path_row(frame, 5, "输出目录", self.config_decrypt_output_dir, self._browse_config_decrypt_output_dir)
        self._add_choice_row(
            frame,
            6,
            "密码表保存方式",
            self.config_decrypt_security_mode,
            _choice_label_values(SECURITY_MODE_LABELS),
        )
        self._add_path_row(frame, 7, "配置保存到", self.config_decrypt_save_path, self._browse_config_decrypt_save, save=True)

        action_row = ttk.Frame(frame)
        action_row.grid(row=8, column=1, sticky="w", pady=(10, 0))
        ttk.Button(action_row, text="生成解密配置", command=self._generate_file_decrypt_config).pack(side=tk.LEFT)
        ttk.Button(action_row, text="生成并开始解密", command=self._generate_and_run_file_decrypt_config).pack(
            side=tk.LEFT,
            padx=(8, 0),
        )
        return frame

    def _build_removable_storage_tab(self, notebook: ttk.Notebook) -> None:
        frame = ttk.Frame(notebook, padding=12)
        notebook.add(frame, text="移动存储加密")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(2, weight=1)

        ttk.Label(
            frame,
            text=(
                "Windows 专用：调用 BitLocker To Go 管理 USB 或 SD 移动存储设备。"
                "设备加密后，未解锁前不能读写；解锁只恢复当前访问权限，不会移除密码；"
                "设备拔出后仍保持加密状态，再次插入时仍需重新解锁。"
            ),
            wraplength=780,
            justify=tk.LEFT,
        ).grid(row=0, column=0, sticky="ew")

        self.removable_status_text = tk.StringVar(value="正在读取移动存储设备信息...")
        ttk.Label(
            frame,
            textvariable=self.removable_status_text,
            wraplength=780,
            justify=tk.LEFT,
        ).grid(row=1, column=0, sticky="ew", pady=(8, 8))

        device_frame = ttk.LabelFrame(frame, text="设备列表", padding=8)
        device_frame.grid(row=2, column=0, sticky="nsew")
        device_frame.columnconfigure(0, weight=1)
        device_frame.rowconfigure(0, weight=1)

        columns = ("mount", "label", "filesystem", "size", "free", "bus", "status", "lock", "progress")
        self.removable_tree = ttk.Treeview(device_frame, columns=columns, show="headings", height=8, selectmode="browse")
        headings = {
            "mount": "盘符",
            "label": "卷标",
            "filesystem": "文件系统",
            "size": "容量",
            "free": "剩余",
            "bus": "总线",
            "status": "加密状态",
            "lock": "锁定状态",
            "progress": "进度",
        }
        widths = {
            "mount": 70,
            "label": 150,
            "filesystem": 100,
            "size": 110,
            "free": 110,
            "bus": 90,
            "status": 110,
            "lock": 100,
            "progress": 80,
        }
        for column in columns:
            self.removable_tree.heading(column, text=headings[column])
            anchor = tk.CENTER if column in {"mount", "filesystem", "bus", "status", "lock", "progress"} else tk.W
            self.removable_tree.column(column, width=widths[column], anchor=anchor, stretch=column in {"label"})
        self.removable_tree.grid(row=0, column=0, sticky="nsew")
        self.removable_tree.bind("<<TreeviewSelect>>", self._handle_removable_tree_selection)

        tree_scrollbar = ttk.Scrollbar(device_frame, orient=tk.VERTICAL, command=self.removable_tree.yview)
        tree_scrollbar.grid(row=0, column=1, sticky="ns")
        self.removable_tree.configure(yscrollcommand=tree_scrollbar.set)

        controls = ttk.LabelFrame(frame, text="设备操作", padding=8)
        controls.grid(row=3, column=0, sticky="ew", pady=(10, 0))
        controls.columnconfigure(1, weight=1)

        self._removable_devices_by_mount: dict[str, RemovableStorageDevice] = {}
        self.removable_selected_mount = tk.StringVar()
        self.removable_password = tk.StringVar()
        self.removable_password_confirm = tk.StringVar()
        self.removable_recovery_dir = tk.StringVar()
        self.removable_encryption_method = tk.StringVar(value=REMOVABLE_ENCRYPTION_METHOD_LABELS["XtsAes256"])
        self.removable_used_space_only = tk.BooleanVar(value=False)
        self.removable_disable_auto_unlock = tk.BooleanVar(value=True)

        ttk.Label(controls, text="目标盘符").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(controls, textvariable=self.removable_selected_mount, state="readonly").grid(
            row=0,
            column=1,
            sticky="ew",
            padx=(8, 8),
            pady=4,
        )
        ttk.Button(controls, text="刷新设备", command=self._refresh_removable_devices).grid(row=0, column=2, pady=4)
        self._add_path_row(controls, 1, "恢复信息保存目录", self.removable_recovery_dir, self._browse_removable_recovery_dir)
        self._add_choice_row(
            controls,
            2,
            "加密方式",
            self.removable_encryption_method,
            _choice_label_values(REMOVABLE_ENCRYPTION_METHOD_LABELS),
        )
        self._add_secret_row(controls, 3, "设备密码", self.removable_password)
        self._add_secret_row(controls, 4, "确认设备密码（仅加密时需要）", self.removable_password_confirm)

        options = ttk.Frame(controls)
        options.grid(row=5, column=0, columnspan=3, sticky="w", pady=(4, 0))
        ttk.Checkbutton(options, text="仅加密已用空间（新盘更快）", variable=self.removable_used_space_only).pack(
            side=tk.LEFT,
            padx=(0, 12),
        )
        ttk.Checkbutton(
            options,
            text="禁用自动解锁，拔出后重新插入仍需手动解锁",
            variable=self.removable_disable_auto_unlock,
        ).pack(side=tk.LEFT)

        button_row = ttk.Frame(controls)
        button_row.grid(row=6, column=0, columnspan=3, sticky="w", pady=(10, 0))
        ttk.Button(button_row, text="开始加密", command=self._run_removable_encrypt).pack(side=tk.LEFT)
        ttk.Button(button_row, text="解锁设备", command=self._run_removable_unlock).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(button_row, text="立即上锁", command=self._run_removable_lock).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(button_row, text="打开盘符", command=self._open_selected_removable_mount).pack(side=tk.LEFT, padx=(8, 0))

    def _build_validate_tab(self, notebook: ttk.Notebook) -> None:
        frame = ttk.Frame(notebook, padding=12)
        notebook.add(frame, text="检查配置")
        frame.columnconfigure(1, weight=1)

        self.validate_kind = tk.StringVar(value=CONFIG_KIND_LABELS["encrypt"])
        self.validate_config = tk.StringVar()
        self.validate_strict = tk.BooleanVar(value=False)
        self.validate_report = tk.BooleanVar(value=True)
        self.validate_format = tk.StringVar(value=REPORT_FORMAT_LABELS["json"])
        self.validate_output = tk.StringVar()
        self.validate_summary_only = tk.BooleanVar(value=False)
        self.validate_exit_code_on_issues = tk.BooleanVar(value=False)
        self.validate_warnings_as_errors = tk.BooleanVar(value=False)

        ttk.Label(
            frame,
            text="这里只检查 JSON 配置是否符合规则，不会加密、解密或验证口令和文件内容。通过后仍要到“文件加密”或“文件解密”执行任务。",
            wraplength=900,
            justify=tk.LEFT,
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

        self._add_choice_row(frame, 1, "配置用途", self.validate_kind, _choice_label_values(CONFIG_KIND_LABELS))
        self._add_path_row(frame, 2, "配置文件", self.validate_config, self._browse_validate_config)
        self._add_choice_row(frame, 3, "结果格式", self.validate_format, _choice_label_values(REPORT_FORMAT_LABELS))
        self._add_path_row(frame, 4, "结果保存到", self.validate_output, self._browse_validate_output, save=True)

        options = ttk.Frame(frame)
        options.grid(row=5, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Checkbutton(options, text="高级检查", variable=self.validate_strict).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(options, text="显示检查结果", variable=self.validate_report).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(options, text="只看摘要", variable=self.validate_summary_only).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(
            options,
            text="发现异常后退出检查",
            variable=self.validate_exit_code_on_issues,
        ).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(
            options,
            text="出现警告后退出检查",
            variable=self.validate_warnings_as_errors,
        ).pack(side=tk.LEFT)

        ttk.Button(frame, text="检查配置", command=self._run_validate).grid(row=6, column=0, sticky="w", pady=(14, 0))

    def _build_encrypt_tab(self, notebook: ttk.Notebook) -> None:
        frame = ttk.Frame(notebook, padding=12)
        self.encrypt_tab = frame
        notebook.add(frame, text="文件加密")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)

        inner = ttk.Notebook(frame)
        self.encrypt_notebook = inner
        inner.grid(row=0, column=0, sticky="nsew")

        run_frame = ttk.Frame(inner, padding=10)
        inner.add(run_frame, text="运行已有配置")
        run_frame.columnconfigure(1, weight=1)
        self.encrypt_config = tk.StringVar()
        self._add_path_row(run_frame, 0, "加密配置", self.encrypt_config, self._browse_encrypt_config)
        ttk.Label(
            run_frame,
            text=f"{PASSWORD_PROVIDER_HINT}\n多个文件或需要单独密码时，请切换到“多文件配置”。",
        ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Button(run_frame, text="开始加密", command=self._run_encrypt).grid(
            row=2,
            column=0,
            sticky="w",
            pady=(14, 0),
        )
        self.encrypt_multi_tab = self._build_file_encrypt_config_tab(inner, tab_text="多文件配置")

    def _build_decrypt_tab(self, notebook: ttk.Notebook) -> None:
        frame = ttk.Frame(notebook, padding=12)
        self.decrypt_tab = frame
        notebook.add(frame, text="文件解密")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)

        inner = ttk.Notebook(frame)
        self.decrypt_notebook = inner
        inner.grid(row=0, column=0, sticky="nsew")

        run_frame = ttk.Frame(inner, padding=10)
        inner.add(run_frame, text="运行已有配置")
        run_frame.columnconfigure(1, weight=1)
        self.decrypt_config = tk.StringVar()
        self._add_path_row(run_frame, 0, "解密配置", self.decrypt_config, self._browse_decrypt_config)
        ttk.Label(
            run_frame,
            text=f"{PASSWORD_PROVIDER_HINT}\n多个文件或副产物不在同一目录时，请切换到“多文件解密配置”。",
        ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Button(run_frame, text="开始解密", command=self._run_decrypt).grid(
            row=2,
            column=0,
            sticky="w",
            pady=(14, 0),
        )
        self.decrypt_multi_tab = self._build_file_decrypt_config_tab(inner, tab_text="多文件解密配置")

    def _build_examples_tab(self, notebook: ttk.Notebook) -> None:
        frame = ttk.Frame(notebook, padding=12)
        notebook.add(frame, text="生成配置")
        frame.columnconfigure(1, weight=1)

        self.example_mode = tk.StringVar(value=SECURITY_MODE_LABELS["hardened"])
        self.example_kind = tk.StringVar(value=CONFIG_KIND_LABELS["encrypt"])
        self.example_output = tk.StringVar()

        ttk.Label(
            frame,
            text="这里只会写出可编辑的 JSON 模板，不会加密或解密。模板中的路径和密码来源是示例；修改后先到“检查配置”检查，再到对应的文件加密/解密页签执行。不要把真实口令直接写进配置文件。",
            wraplength=900,
            justify=tk.LEFT,
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

        self._add_choice_row(frame, 1, "密码表保存方式", self.example_mode, _choice_label_values(SECURITY_MODE_LABELS))
        self._add_choice_row(frame, 2, "配置用途", self.example_kind, _choice_label_values(CONFIG_KIND_LABELS))
        self._add_path_row(frame, 3, "保存为", self.example_output, self._browse_example_output, save=True)
        ttk.Button(frame, text="生成配置文件", command=self._run_init_example).grid(
            row=4,
            column=0,
            sticky="w",
            pady=(14, 0),
        )
    def _open_beginner_guide(self) -> None:
        try:
            open_path_in_file_manager(get_gui_resource_base_dir() / "docs" / "beginner_gui_usage.md")
        except OSError as exc:
            messagebox.showerror("打开失败", f"无法打开新手说明：{exc}")

    def _open_beginner_examples(self) -> None:
        try:
            open_path_in_file_manager(get_gui_resource_base_dir() / "examples")
        except OSError as exc:
            messagebox.showerror("打开失败", f"无法打开示例文件夹：{exc}")

    def _open_beginner_glossary(self) -> None:
        try:
            open_path_in_file_manager(get_gui_resource_base_dir() / "docs" / "beginner" / "glossary.md")
        except OSError as exc:
            messagebox.showerror("打开失败", f"无法打开术语表：{exc}")

    def _build_help_tab(self, notebook: ttk.Notebook) -> None:
        frame = ttk.Frame(notebook, padding=12)
        notebook.add(frame, text="说明")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        action_row = ttk.Frame(frame)
        action_row.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        ttk.Button(action_row, text="打开新手说明", command=self._open_beginner_guide).pack(side=tk.LEFT)
        ttk.Button(action_row, text="打开示例文件夹", command=self._open_beginner_examples).pack(
            side=tk.LEFT,
            padx=(8, 0),
        )
        ttk.Button(action_row, text="打开术语表", command=self._open_beginner_glossary).pack(
            side=tk.LEFT,
            padx=(8, 0),
        )

        help_text = scrolledtext.ScrolledText(frame, wrap=tk.WORD)
        help_text.grid(row=1, column=0, sticky="nsew")
        help_text.insert("1.0", HELP_TEXT)
        help_text.configure(state="disabled")

    def _build_log(self) -> None:
        log_frame = ttk.Frame(self, padding=(0, 10, 0, 0))
        log_frame.grid(row=1, column=0, sticky="nsew")
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(2, weight=1)

        button_row = ttk.Frame(log_frame)
        button_row.grid(row=0, column=0, sticky="ew")
        ttk.Label(button_row, text="运行结果").pack(side=tk.LEFT)
        self.job_status = tk.StringVar(value="作业：空闲")
        ttk.Label(button_row, textvariable=self.job_status).pack(side=tk.LEFT, padx=(12, 0))
        ttk.Button(button_row, text="清空结果", command=self._clear_log).pack(side=tk.RIGHT)
        self.cancel_job_button = ttk.Button(button_row, text="取消当前作业", command=self._cancel_active_job, state=tk.DISABLED)
        self.cancel_job_button.pack(side=tk.RIGHT, padx=(0, 8))
        self.retry_job_button = ttk.Button(
            button_row, text="准备重试选中作业", command=self._prepare_quick_retry, state=tk.DISABLED
        )
        self.retry_job_button.pack(side=tk.RIGHT, padx=(0, 8))

        history_frame = ttk.LabelFrame(log_frame, text="最近作业（仅保存在内存中）", padding=(6, 4))
        history_frame.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        history_frame.columnconfigure(0, weight=1)
        self.job_tree = ttk.Treeview(
            history_frame,
            columns=("title", "state", "progress", "item"),
            show="headings",
            height=4,
            selectmode="browse",
        )
        for key, title, width in (
            ("title", "任务", 130),
            ("state", "状态", 100),
            ("progress", "进度", 70),
            ("item", "当前项目", 180),
        ):
            self.job_tree.heading(key, text=title)
            self.job_tree.column(key, width=width, minwidth=60, stretch=(key == "item"))
        self.job_tree.grid(row=0, column=0, sticky="ew")
        history_scrollbar = ttk.Scrollbar(history_frame, orient=tk.VERTICAL, command=self.job_tree.yview)
        history_scrollbar.grid(row=0, column=1, sticky="ns")
        self.job_tree.configure(yscrollcommand=history_scrollbar.set)
        self.job_tree.bind("<<TreeviewSelect>>", self._show_selected_job_detail)
        self.job_detail = tk.StringVar(value="选择一项作业可查看最近状态说明。")
        ttk.Label(history_frame, textvariable=self.job_detail, wraplength=900, justify=tk.LEFT).grid(
            row=1, column=0, columnspan=2, sticky="ew", pady=(4, 0)
        )

        self.log_text = scrolledtext.ScrolledText(log_frame, height=16, wrap=tk.WORD)
        self.log_text.grid(row=2, column=0, sticky="nsew", pady=(6, 0))

    def _add_choice_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        variable: tk.StringVar,
        values: tuple[str, ...],
    ) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=4)
        combo = ttk.Combobox(parent, textvariable=variable, values=values, state="readonly")
        combo.grid(row=row, column=1, sticky="ew", pady=4)

    def _add_path_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        variable: tk.StringVar,
        browse_command: Any,
        *,
        save: bool = False,
    ) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=4)
        ttk.Entry(parent, textvariable=variable).grid(row=row, column=1, sticky="ew", padx=(8, 8), pady=4)
        button_text = "保存到" if save else "选择"
        ttk.Button(parent, text=button_text, command=browse_command).grid(row=row, column=2, pady=4)

    def _add_secret_row(self, parent: ttk.Frame, row: int, label: str, variable: tk.StringVar) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=4)
        ttk.Entry(parent, textvariable=variable, show="*").grid(
            row=row,
            column=1,
            sticky="ew",
            padx=(8, 8),
            pady=4,
        )

    def _browse_validate_config(self) -> None:
        self._browse_json_file(self.validate_config)

    def _browse_quick_file(self) -> None:
        path = filedialog.askopenfilename(
            title="选择要处理的文件",
            filetypes=[("加密文件", "*.hse"), ("所有文件", "*.*")],
        )
        if path:
            self.quick_source.set(path)

    def _browse_quick_folder(self) -> None:
        path = filedialog.askdirectory(title="选择要加密的文件夹")
        if path:
            self.quick_source.set(path)

    def _enable_drop_target(self, widget: tk.Widget, callback: Any) -> None:
        if DND_FILES is None:
            return
        try:
            widget.drop_target_register(DND_FILES)
            widget.dnd_bind("<<Drop>>", callback)
        except (AttributeError, tk.TclError):
            return

    def _handle_quick_drop(self, event: Any) -> str:
        paths = split_drop_paths(str(getattr(event, "data", "")), self.master.tk.splitlist)
        if not paths:
            return "break"
        if len(paths) > 1:
            workflow = choose_multi_file_workflow(paths, self.quick_action.get())
            if workflow == "decrypt":
                self._open_decrypt_multi_file_setup(paths)
                self._append_log("已拖入多个项目，已转到“文件解密”的多文件配置。\n")
            else:
                self._open_encrypt_multi_file_setup(paths)
                self._append_log("已拖入多个项目，已转到“文件加密”的多文件配置。\n")
            return "break"
        selected_path = paths[0]
        self.quick_source.set(selected_path)
        if selected_path.lower().endswith(".hse"):
            self.quick_action.set(QUICK_ACTION_LABELS["decrypt"])
        else:
            self.quick_action.set(QUICK_ACTION_LABELS["encrypt"])
        self._append_log(f"已拖入：{selected_path}\n")
        return "break"

    def _browse_validate_output(self) -> None:
        self._browse_save_file(self.validate_output, default_extension=".json")

    def _browse_encrypt_config(self) -> None:
        self._browse_json_file(self.encrypt_config)

    def _browse_decrypt_config(self) -> None:
        self._browse_json_file(self.decrypt_config)

    def _browse_example_output(self) -> None:
        self._browse_save_file(self.example_output, default_extension=".json")

    def _add_config_encrypt_files(self) -> None:
        paths = filedialog.askopenfilenames(title="选择要加密的文件")
        self._append_lines(self.config_encrypt_sources, paths)

    def _add_config_encrypt_folder(self) -> None:
        path = filedialog.askdirectory(title="选择要加密的文件夹")
        if path:
            self._append_lines(self.config_encrypt_sources, [path])

    def _add_config_decrypt_files(self) -> None:
        paths = filedialog.askopenfilenames(
            title="选择要解密的 .hse 文件",
            filetypes=[("HSE 文件", "*.hse"), ("所有文件", "*.*")],
        )
        self._append_lines(self.config_decrypt_files, paths)

    def _browse_config_encrypt_output_dir(self) -> None:
        self._browse_directory(self.config_encrypt_output_dir, "选择加密输出目录")

    def _browse_config_decrypt_output_dir(self) -> None:
        self._browse_directory(self.config_decrypt_output_dir, "选择解密输出目录")

    def _browse_config_encrypt_bundle(self) -> None:
        self._browse_save_file(self.config_encrypt_bundle_path, default_extension=".zip.hse")

    def _browse_config_encrypt_manifest(self) -> None:
        self._browse_save_file(self.config_encrypt_manifest_path, default_extension=".hsm")

    def _browse_config_encrypt_password_table(self) -> None:
        self._browse_save_file(self.config_encrypt_password_table_path, default_extension=".hsm")

    def _browse_config_encrypt_template(self) -> None:
        self._browse_save_file(self.config_encrypt_template_path, default_extension=".hsm")

    def _browse_config_encrypt_save(self) -> None:
        self._browse_save_file(self.config_encrypt_save_path, default_extension=".json")

    def _browse_config_decrypt_manifest(self) -> None:
        self._browse_hsm_file(self.config_decrypt_manifest_path)

    def _browse_config_decrypt_password_table(self) -> None:
        self._browse_hsm_file(self.config_decrypt_password_table_path)

    def _browse_config_decrypt_template(self) -> None:
        self._browse_hsm_file(self.config_decrypt_template_path)

    def _browse_config_decrypt_save(self) -> None:
        self._browse_save_file(self.config_decrypt_save_path, default_extension=".json")

    def _browse_hsm_file(self, variable: tk.StringVar) -> None:
        path = filedialog.askopenfilename(
            title="选择加密副产物文件",
            filetypes=[("HSM 文件", "*.hsm"), ("所有文件", "*.*")],
        )
        if path:
            variable.set(path)

    def _browse_json_file(self, variable: tk.StringVar) -> None:
        path = filedialog.askopenfilename(
            title="选择配置文件",
            filetypes=[("JSON 文件", "*.json"), ("所有文件", "*.*")],
        )
        if path:
            variable.set(path)

    def _browse_directory(self, variable: tk.StringVar, title: str) -> None:
        path = filedialog.askdirectory(title=title)
        if path:
            variable.set(path)

    def _browse_removable_recovery_dir(self) -> None:
        self._browse_directory(self.removable_recovery_dir, "选择恢复信息保存目录")

    def _browse_save_file(self, variable: tk.StringVar, *, default_extension: str) -> None:
        filetypes = [("所有文件", "*.*")]
        if default_extension == ".json":
            filetypes = [("JSON 文件", "*.json"), ("所有文件", "*.*")]
        elif default_extension == ".hsm":
            filetypes = [("HSM 文件", "*.hsm"), ("所有文件", "*.*")]
        elif default_extension == ".zip.hse":
            filetypes = [("加密文件夹/多文件包", "*.zip.hse"), ("所有文件", "*.*")]
        path = filedialog.asksaveasfilename(
            title="选择保存位置",
            defaultextension=default_extension,
            filetypes=filetypes,
        )
        if path:
            variable.set(path)

    def _handle_removable_tree_selection(self, _event: tk.Event[Any] | None = None) -> None:
        selection = self.removable_tree.selection()
        if not selection:
            self.removable_selected_mount.set("")
            return
        self.removable_selected_mount.set(selection[0])

    def _selected_removable_mount(self) -> str:
        mount_point = self.removable_selected_mount.get().strip()
        if not mount_point:
            raise ValueError("请先在设备列表中选择一个移动存储设备。")
        return mount_point

    def _selected_removable_device(self) -> RemovableStorageDevice:
        mount_point = self._selected_removable_mount()
        device = self._removable_devices_by_mount.get(mount_point)
        if device is None:
            raise ValueError("当前选择的移动存储设备已失效，请先刷新设备列表。")
        return device

    def _populate_removable_device_list(self, inventory: RemovableStorageInventory) -> None:
        self._removable_devices_by_mount = {device.mount_point: device for device in inventory.devices}
        existing_selection = self.removable_selected_mount.get().strip()
        for item_id in self.removable_tree.get_children():
            self.removable_tree.delete(item_id)

        for device in inventory.devices:
            progress = (
                f"{device.bitlocker_encryption_percentage}%"
                if device.bitlocker_encryption_percentage is not None
                else "-"
            )
            self.removable_tree.insert(
                "",
                tk.END,
                iid=device.mount_point,
                values=(
                    device.mount_point,
                    device.volume_label or device.friendly_name or "-",
                    device.file_system or "-",
                    format_size_bytes(device.size_bytes),
                    format_size_bytes(device.free_bytes),
                    device.bus_type or "-",
                    describe_removable_device_status(device),
                    device.bitlocker_lock_status or "-",
                    progress,
                ),
            )

        next_selection = existing_selection if existing_selection in self._removable_devices_by_mount else ""
        if not next_selection and inventory.devices:
            next_selection = inventory.devices[0].mount_point
        if next_selection:
            self.removable_tree.selection_set(next_selection)
            self.removable_tree.focus(next_selection)
            self.removable_selected_mount.set(next_selection)
        else:
            self.removable_selected_mount.set("")

    def _append_lines(self, text_widget: tk.Text, values: Any) -> None:
        for value in values:
            text_widget.insert(tk.END, f"{value}\n")

    def _open_encrypt_multi_file_setup(self, paths: list[str] | None = None, main_password: str = "") -> None:
        if paths:
            self._append_lines(self.config_encrypt_sources, paths)
        if main_password:
            self.config_encrypt_default_password.set(main_password)
            self.config_encrypt_metadata_password.set(main_password)
            if len(paths or []) == 1:
                self.config_encrypt_output_dir.set(str(Path(paths[0]).parent))
        self.main_notebook.select(self.encrypt_tab)
        self.encrypt_notebook.select(self.encrypt_multi_tab)
        if paths:
            self._append_log("已带入多文件加密列表，可继续填写密码和输出位置。\n")

    def _open_decrypt_multi_file_setup(self, paths: list[str] | None = None) -> None:
        if paths:
            self._append_lines(self.config_decrypt_files, paths)
        self.main_notebook.select(self.decrypt_tab)
        self.decrypt_notebook.select(self.decrypt_multi_tab)
        if paths:
            self._append_log("已带入多文件解密列表，可继续选择 manifest、密码表和 template。\n")

    def _build_file_encrypt_config_plan_from_ui(self) -> GeneratedConfigPlan:
        return build_file_encryption_config_plan(
            sources_text=self.config_encrypt_sources.get("1.0", tk.END),
            default_password=self.config_encrypt_default_password.get(),
            metadata_password=self.config_encrypt_metadata_password.get(),
            output_dir=self.config_encrypt_output_dir.get(),
            security_mode=self.config_encrypt_security_mode.get(),
            source_passwords_text=self.config_encrypt_source_passwords.get("1.0", tk.END),
            folder_inner_passwords_text=self.config_encrypt_folder_inner.get("1.0", tk.END),
            bundle_output_path=self.config_encrypt_bundle_path.get(),
            manifest_output_path=self.config_encrypt_manifest_path.get(),
            password_table_output_path=self.config_encrypt_password_table_path.get(),
            template_output_path=self.config_encrypt_template_path.get(),
            write_password_table=self.config_encrypt_write_password_table.get(),
            write_internal_password_tables=self.config_encrypt_write_internal_password_tables.get(),
        )

    def _build_file_encrypt_config_payload_from_ui(self) -> dict[str, Any]:
        return self._build_file_encrypt_config_plan_from_ui().payload

    def _build_file_decrypt_config_plan_from_ui(self) -> GeneratedConfigPlan:
        return build_file_decryption_config_plan(
            encrypted_files_text=self.config_decrypt_files.get("1.0", tk.END),
            manifest_path=self.config_decrypt_manifest_path.get(),
            password_table_path=self.config_decrypt_password_table_path.get(),
            template_path=self.config_decrypt_template_path.get(),
            metadata_password=self.config_decrypt_metadata_password.get(),
            output_dir=self.config_decrypt_output_dir.get(),
            security_mode=self.config_decrypt_security_mode.get(),
        )

    def _build_file_decrypt_config_payload_from_ui(self) -> dict[str, Any]:
        return self._build_file_decrypt_config_plan_from_ui().payload

    def _generate_file_encrypt_config(self) -> Path | None:
        try:
            plan = self._build_file_encrypt_config_plan_from_ui()
            payload = plan.payload
            path = write_json_config_file(payload, self.config_encrypt_save_path.get())
            self._last_generated_runtime_env = plan.runtime_env
        except ValueError as exc:
            self._show_input_error(exc)
            return None
        self._append_log(f"已生成加密配置：{path}\n")
        if payload.get("bundle_output_path"):
            self._append_log(f"多文件加密包将输出到：{payload['bundle_output_path']}\n")
        elif payload.get("package_as_bundle"):
            self._append_log("多文件会打包后用主加密密码加密，输出到所选目录。\n")
        if payload.get("password_table_output_path"):
            self._append_log(f"加密密码表将输出到：{payload['password_table_output_path']}\n")
        elif payload.get("package_as_bundle") and payload.get("write_password_table", True):
            self._append_log("加密密码表将输出到加密包所在目录。\n")
        self._append_log("\n")
        return path

    def _generate_file_decrypt_config(self) -> Path | None:
        try:
            plan = self._build_file_decrypt_config_plan_from_ui()
            payload = plan.payload
            path = write_json_config_file(payload, self.config_decrypt_save_path.get())
            self._last_generated_runtime_env = plan.runtime_env
        except ValueError as exc:
            self._show_input_error(exc)
            return None
        self._append_log(f"已生成解密配置：{path}\n")
        self._append_log(f"使用加密密码表：{payload['password_table_path']}\n\n")
        return path

    def _generate_and_run_file_encrypt_config(self) -> None:
        path = self._generate_file_encrypt_config()
        if path is None:
            return
        self._run_cli(
            ["encrypt-batch", "--config", str(path)],
            block_prompt_providers=True,
            runtime_env=self._last_generated_runtime_env,
        )

    def _generate_and_run_file_decrypt_config(self) -> None:
        path = self._generate_file_decrypt_config()
        if path is None:
            return
        self._run_cli(
            ["decrypt-batch", "--config", str(path)],
            block_prompt_providers=True,
            runtime_env=self._last_generated_runtime_env,
        )

    def _refresh_removable_devices(self, *_args: Any, show_message: bool = True, write_log: bool = True) -> None:
        if self._is_busy:
            if show_message:
                messagebox.showinfo("正在处理", "上一个任务还没结束，请稍后再试。")
            return

        self._is_busy = True
        self.removable_status_text.set("正在读取移动存储设备信息...")
        if write_log:
            self._append_log("刷新移动存储设备列表\n")
        worker = threading.Thread(
            target=self._execute_removable_inventory_worker,
            args=(show_message, write_log),
            daemon=True,
        )
        worker.start()

    def _execute_removable_inventory_worker(self, show_message: bool, write_log: bool) -> None:
        try:
            inventory = list_removable_storage_devices()
        except Exception as exc:  # noqa: BLE001 - GUI boundary reports unexpected failures.
            self.after(0, self._handle_removable_inventory_error, str(exc), show_message, write_log)
            return
        self.after(0, self._handle_removable_inventory_success, inventory, show_message, write_log)

    def _handle_removable_inventory_success(
        self,
        inventory: RemovableStorageInventory,
        show_message: bool,
        write_log: bool,
    ) -> None:
        self._is_busy = False
        self._populate_removable_device_list(inventory)
        status_text = describe_removable_inventory_status(inventory)
        self.removable_status_text.set(status_text)
        if write_log:
            self._append_log(f"{status_text}\n\n")
        if show_message and inventory.status_warning:
            messagebox.showinfo("移动存储加密", status_text)

    def _handle_removable_inventory_error(self, message: str, show_message: bool, write_log: bool) -> None:
        self._is_busy = False
        status_text = f"移动存储设备读取失败：{message}"
        self.removable_status_text.set(status_text)
        if write_log:
            self._append_log(f"{status_text}\n\n")
        if show_message:
            messagebox.showerror("移动存储加密", message)

    def _run_removable_encrypt(self) -> None:
        try:
            device = self._selected_removable_device()
            gate_message = describe_removable_encryption_gate(device)
            if gate_message:
                self.removable_status_text.set(gate_message)
                self._append_log(f"{gate_message}\n\n")
                self.after(100, lambda: self._refresh_removable_devices(show_message=False, write_log=False))
                return
            password = self.removable_password.get()
            confirm_password = self.removable_password_confirm.get()
            recovery_dir = _require_path(self.removable_recovery_dir.get(), "请选择恢复信息保存目录。")
            encryption_method = _require_choice(
                self.removable_encryption_method.get(),
                REMOVABLE_ENCRYPTION_METHODS,
                "请选择加密方式。",
                REMOVABLE_ENCRYPTION_METHOD_LABELS,
            )
            if not password:
                raise ValueError("请输入设备密码。")
            if not confirm_password:
                raise ValueError("加密前请再次输入设备密码。")
            if password != confirm_password:
                raise ValueError("两次输入的设备密码不一致。")
        except ValueError as exc:
            self._show_input_error(exc)
            return

        if self._is_busy:
            messagebox.showinfo("正在处理", "上一个任务还没结束，请稍后再试。")
            return

        self._is_busy = True
        self._append_log(f"开始对移动存储 {device.mount_point} 启用 BitLocker\n")
        worker = threading.Thread(
            target=self._execute_removable_encrypt_worker,
            args=(
                device.mount_point,
                password,
                recovery_dir,
                encryption_method,
                self.removable_used_space_only.get(),
                self.removable_disable_auto_unlock.get(),
            ),
            daemon=True,
        )
        worker.start()

    def _execute_removable_encrypt_worker(
        self,
        mount_point: str,
        password: str,
        recovery_dir: str,
        encryption_method: str,
        used_space_only: bool,
        disable_auto_unlock: bool,
    ) -> None:
        try:
            result = enable_removable_bitlocker(
                mount_point,
                password,
                recovery_directory=recovery_dir,
                encryption_method=encryption_method,
                used_space_only=used_space_only,
                disable_auto_unlock=disable_auto_unlock,
            )
        except BitLockerOperationError as exc:
            if "already has BitLocker protection or an active conversion state" in str(exc):
                self.after(0, self._handle_removable_encrypt_already_active, mount_point)
                return
            self.after(0, self._handle_removable_action_error, "移动存储加密", str(exc))
            return
        except Exception as exc:  # noqa: BLE001 - GUI boundary reports unexpected failures.
            self.after(0, self._handle_removable_action_error, "移动存储加密", str(exc))
            return
        self.after(0, self._handle_removable_action_success, "移动存储加密", result)

    def _run_removable_unlock(self) -> None:
        try:
            device = self._selected_removable_device()
            # Locking a removable BitLocker volume can make Windows report
            # ProtectionStatus as Unknown until the volume is unlocked again.
            # A locked volume can have ProtectionStatus=Unknown until unlocked;
            # let Unlock-BitLocker validate it while avoiding known no-op states.
            gate_message = describe_removable_unlock_gate(device)
            if gate_message:
                self.removable_status_text.set(gate_message)
                self._append_log(f"{gate_message}\n\n")
                self.after(100, lambda: self._refresh_removable_devices(show_message=False, write_log=False))
                return
            password = self.removable_password.get()
            if not password:
                raise ValueError("请输入设备密码。")
        except ValueError as exc:
            self._show_input_error(exc)
            return

        if self._is_busy:
            messagebox.showinfo("正在处理", "上一个任务还没结束，请稍后再试。")
            return

        self._is_busy = True
        self._append_log(f"尝试解锁移动存储 {device.mount_point}\n")
        worker = threading.Thread(
            target=self._execute_removable_unlock_worker,
            args=(device.mount_point, password, self.removable_disable_auto_unlock.get()),
            daemon=True,
        )
        worker.start()

    def _execute_removable_unlock_worker(
        self,
        mount_point: str,
        password: str,
        disable_auto_unlock: bool,
    ) -> None:
        try:
            result = unlock_removable_bitlocker(
                mount_point,
                password,
                disable_auto_unlock=disable_auto_unlock,
            )
        except Exception as exc:  # noqa: BLE001 - GUI boundary reports unexpected failures.
            self.after(0, self._handle_removable_action_error, "移动存储解锁", str(exc))
            return
        self.after(0, self._handle_removable_action_success, "移动存储解锁", result)

    def _run_removable_lock(self) -> None:
        try:
            device = self._selected_removable_device()
            gate_message = describe_removable_lock_gate(device)
            if gate_message:
                self.removable_status_text.set(gate_message)
                self._append_log(f"{gate_message}\n\n")
                self.after(100, lambda: self._refresh_removable_devices(show_message=False, write_log=False))
                return
        except ValueError as exc:
            self._show_input_error(exc)
            return

        if self._is_busy:
            messagebox.showinfo("正在处理", "上一个任务还没结束，请稍后再试。")
            return

        self._is_busy = True
        self._append_log(f"尝试上锁移动存储 {device.mount_point}\n")
        worker = threading.Thread(
            target=self._execute_removable_lock_worker,
            args=(device.mount_point,),
            daemon=True,
        )
        worker.start()

    def _execute_removable_lock_worker(self, mount_point: str) -> None:
        try:
            result = lock_removable_bitlocker(mount_point)
        except Exception as exc:  # noqa: BLE001 - GUI boundary reports unexpected failures.
            self.after(0, self._handle_removable_action_error, "移动存储上锁", str(exc))
            return
        self.after(0, self._handle_removable_action_success, "移动存储上锁", result)

    def _handle_removable_action_success(self, action: str, result: BitLockerActionResult) -> None:
        self._is_busy = False
        self.removable_status_text.set(f"{action}完成：{result.mount_point}")
        self.removable_password.set("")
        self.removable_password_confirm.set("")
        self._append_log(f"{build_removable_action_summary(action, result)}\n\n")
        self.after(100, lambda: self._refresh_removable_devices(show_message=False, write_log=False))

    def _handle_removable_encrypt_already_active(self, mount_point: str) -> None:
        message = f"{mount_point} 已启用 BitLocker 或正在转换中，请勿重复启动加密；刷新设备列表查看当前状态。"
        self._is_busy = False
        self.removable_status_text.set(message)
        self._append_log(f"{message}\n\n")
        self.after(100, lambda: self._refresh_removable_devices(show_message=False, write_log=False))

    def _handle_removable_action_error(self, action: str, message: str) -> None:
        self._is_busy = False
        self.removable_status_text.set(f"{action}失败：{message}")
        self._append_log(f"{action}失败：{message}\n\n")
        messagebox.showerror("移动存储加密", message)

    def _open_selected_removable_mount(self) -> None:
        try:
            mount_point = self._selected_removable_mount()
            open_mount_point(mount_point)
        except (ValueError, RemovableStorageError, OSError) as exc:
            messagebox.showerror("移动存储加密", str(exc))

    def _run_quick(self) -> None:
        if self._is_busy and not self._queue_job_ids:
            messagebox.showinfo("正在处理", "上一个任务还没结束，请稍后再试。")
            return

        try:
            action = _require_choice(self.quick_action.get(), QUICK_ACTIONS, "请选择加密或解密。", QUICK_ACTION_LABELS)
            source_path = _require_path(self.quick_source.get(), "请选择要处理的文件或文件夹。")
            password = self.quick_password.get()
            if not password:
                raise ValueError("请输入主加密密码。")
            if action == "encrypt":
                confirm_password = self.quick_password_confirm.get()
                if not confirm_password:
                    raise ValueError("加密前请再次输入主加密密码。")
                if password != confirm_password:
                    raise ValueError("两次输入的密码不一致。")
        except ValueError as exc:
            self._show_input_error(exc)
            return

        if action == "encrypt" and Path(source_path).is_dir():
            if messagebox.askyesno(
                "单独加密文件夹内文件",
                "是否需要给文件夹内的某些文件单独设置密码？\n\n"
                "选择“是”会转到文件加密的多文件配置页面，你可以指定要单独加密的文件并输入密码。\n"
                "选择“否”会直接用主加密密码加密整个文件夹。",
            ):
                self._open_encrypt_multi_file_setup([source_path], main_password=password)
                return

        source = Path(source_path)
        try:
            queue_safe = source.is_file()
            if queue_safe and action == "decrypt":
                with source.open("rb") as encrypted_file:
                    queue_safe = encrypted_file.read(len(HEADER_MAGIC)) == HEADER_MAGIC
        except OSError as exc:
            self._show_input_error(ValueError(str(exc)))
            return
        if self._is_busy and not queue_safe:
            messagebox.showinfo("队列正在处理", "当前队列包含不能安全取消的流程，请等它们结束后再开始此操作。")
            return

        try:
            plan = build_quick_action_plan(action, source_path)
        except (OSError, ValueError) as exc:
            self._show_input_error(ValueError(str(exc)))
            return
        if not messagebox.askyesno("确认操作计划", format_quick_action_plan(plan)):
            self._append_log("已取消；尚未开始处理文件。\n\n")
            return

        if queue_safe:
            self._is_busy = True
            self._append_log(f"快速{QUICK_ACTION_LABELS[action]}：{source_path}\n")

            def execute(context: JobContext) -> str:
                context.report_progress(0, Path(source_path).name)
                result = run_quick_action(
                    action,
                    source_path,
                    password,
                    cancel_check=context.check_cancelled,
                    planned_output_path=plan.output_path,
                )
                context.report_progress(1, Path(source_path).name)
                return f"{result.detail} 输出位置：{result.output_path}"

            try:
                job_id = self._job_controller.submit(
                    f"快速{QUICK_ACTION_LABELS[action]}",
                    execute,
                    total_items=1,
                    listener=self._queue_job_update,
                )
                self._queue_job_ids.append(job_id)
                self._quick_job_sources[job_id] = (action, source_path)
                if self._active_job_id is None:
                    self._active_job_id = job_id
                self.quick_password.set("")
                self.quick_password_confirm.set("")
                self._refresh_queue_status()
            except Exception:
                self._is_busy = bool(self._queue_job_ids)
                raise
            return

        self._is_busy = True
        self._append_log(f"快速{QUICK_ACTION_LABELS[action]}：{source_path}\n")
        worker = threading.Thread(
            target=self._execute_quick_worker,
            args=(action, source_path, password),
            daemon=True,
        )
        worker.start()

    def _queue_job_update(self, snapshot: JobSnapshot) -> None:
        self.after(0, self._show_queue_job_update, snapshot)

    def _show_queue_job_update(self, snapshot: JobSnapshot) -> None:
        if snapshot.state in {JobState.CANCELLED, JobState.SUCCEEDED, JobState.PARTIAL, JobState.FAILED}:
            if snapshot.job_id in self._queue_job_ids:
                self._queue_job_ids.remove(snapshot.job_id)
            retry_source = self._quick_job_sources.pop(snapshot.job_id, None)
            batch_source = self._batch_job_sources.pop(snapshot.job_id, None)
            if snapshot.item_results:
                for item_result in snapshot.item_results:
                    self._append_log(f"  {item_result.name}：{item_result.state}\n")
            if snapshot.state == JobState.SUCCEEDED:
                self._append_log(f"{snapshot.message}\n\n")
            elif snapshot.state == JobState.CANCELLED:
                self._append_log(f"{snapshot.message}\n\n")
            elif snapshot.state == JobState.FAILED and retry_source is not None:
                self._failed_quick_sources[snapshot.job_id] = retry_source
                self.retry_job_button.configure(state=tk.NORMAL)
                self._append_log(
                    f"{snapshot.message} 选择失败作业后可重新输入密码并确认新计划。\n\n"
                )
            elif snapshot.state in {JobState.FAILED, JobState.PARTIAL} and batch_source is not None:
                self._failed_batch_sources[snapshot.job_id] = batch_source
                self.retry_job_button.configure(state=tk.NORMAL)
                self._append_log(
                    f"{snapshot.message} 可选择该作业恢复配置路径；先仅保留未成功输入，再重新预检并确认批量输出计划。"
                    "已完成输出会保留，不会保留配置内容或密码。\n\n"
                )
            else:
                self._append_log(f"{snapshot.message} 请检查输入文件、密码和目标磁盘空间。\n\n")
        if self._active_job_id == snapshot.job_id:
            self._active_job_id = self._queue_job_ids[0] if self._queue_job_ids else None
        self._is_busy = bool(self._queue_job_ids)
        self._refresh_job_history()
        self._refresh_queue_status()

    def _refresh_job_history(self) -> None:
        snapshots = self._job_controller.list_snapshots()
        visible_ids = {snapshot.job_id for snapshot in snapshots}
        self._failed_quick_sources = {
            job_id: source for job_id, source in self._failed_quick_sources.items() if job_id in visible_ids
        }
        self._failed_batch_sources = {
            job_id: source for job_id, source in self._failed_batch_sources.items() if job_id in visible_ids
        }
        for job_id in self.job_tree.get_children(""):
            if job_id not in visible_ids:
                self.job_tree.delete(job_id)
        for snapshot in snapshots:
            row = format_job_snapshot_row(snapshot)
            values = row[1:]
            if self.job_tree.exists(snapshot.job_id):
                self.job_tree.item(snapshot.job_id, values=values)
            else:
                self.job_tree.insert("", tk.END, iid=snapshot.job_id, values=values)
        children = self.job_tree.get_children("")
        if children and not self.job_tree.selection():
            self.job_tree.selection_set(children[-1])
        self._show_selected_job_detail()

    def _show_selected_job_detail(self, _event: Any = None) -> None:
        if not hasattr(self, "job_tree") or not hasattr(self, "job_detail"):
            return
        selection = self.job_tree.selection()
        snapshot = None if not selection else self._job_controller.get(selection[0])
        if snapshot is None:
            self.job_detail.set("选择一项作业可查看最近状态说明。")
            self.retry_job_button.configure(state=tk.DISABLED)
            return
        state = JOB_STATE_LABELS.get(snapshot.state, "未知状态")
        detail = snapshot.message or "没有附加说明。"
        current_item = "" if not snapshot.current_item else f" 当前项目：{snapshot.current_item}。"
        completed_items = ""
        if snapshot.item_results:
            names = "、".join(result.name for result in snapshot.item_results[-5:])
            completed_items = f" 最近完成：{names}。"
        self.job_detail.set(f"{state}。{detail}{current_item}{completed_items}")
        self.retry_job_button.configure(
            state=tk.NORMAL
            if snapshot.job_id in self._failed_quick_sources or snapshot.job_id in self._failed_batch_sources
            else tk.DISABLED
        )

    def _refresh_queue_status(self) -> None:
        job_id = self._active_job_id
        snapshot = None if job_id is None else self._job_controller.get(job_id)
        if snapshot is None:
            self.job_status.set("作业队列：空闲")
            self.cancel_job_button.configure(state=tk.DISABLED)
            return
        progress = "" if snapshot.progress_percent is None else f" · {snapshot.progress_percent}%"
        current_item = "" if not snapshot.current_item else f" · {snapshot.current_item}"
        self.job_status.set(
            f"队列 {len(self._queue_job_ids)} 项：{snapshot.title} · {JOB_STATE_LABELS.get(snapshot.state, '未知状态')}"
            f"{progress}{current_item} · {snapshot.message}"
        )
        self.cancel_job_button.configure(state=tk.NORMAL)

    def _cancel_active_job(self) -> None:
        if self._active_job_id is not None:
            self._job_controller.cancel(self._active_job_id)

    def _prepare_quick_retry(self) -> None:
        selection = self.job_tree.selection()
        if not selection:
            return
        job_id = selection[0]
        source = self._failed_quick_sources.pop(job_id, None)
        if source is not None:
            action, source_path = source
            self.quick_action.set(QUICK_ACTION_LABELS[action])
            self.quick_source.set(source_path)
            self.quick_password.set("")
            self.quick_password_confirm.set("")
            self.retry_job_button.configure(state=tk.DISABLED)
            self._select_main_tab("快速使用")
            self.quick_password_entry.focus_set()
            self._append_log("已恢复失败项的操作和来源；请重新输入密码，点击“一键开始”并核对新计划。\n\n")
            return

        batch_source = self._failed_batch_sources.get(job_id)
        if batch_source is None:
            return
        command, config_path = batch_source
        if command == "encrypt-batch":
            self.encrypt_config.set(config_path)
            self._select_main_tab("文件加密")
        else:
            self.decrypt_config.set(config_path)
            self._select_main_tab("文件解密")
        self.job_detail.set(
            f"已恢复失败批量任务配置：{Path(config_path).name}。尚未执行；请仅保留未成功输入并重新预检。"
        )
        self.job_status.set("重试配置已准备，尚未执行；请重新预检并确认。")
        self._append_log(
            "已恢复失败批量任务的配置文件路径。请先编辑配置，只保留尚未成功的输入并保存；"
            "再点击对应的开始按钮。程序会重新读取配置、生成全新输出计划并要求确认，不会自动重复处理已成功项目。\n\n"
        )

    def _close_app(self) -> None:
        if self._is_busy and self._active_job_id is None:
            messagebox.showinfo("正在处理", "当前流程没有安全取消点。请等待操作完成后再关闭窗口。")
            return
        if self._active_job_id is not None:
            self._close_requested = True
            for job_id in tuple(self._queue_job_ids):
                self._job_controller.cancel(job_id)
            self.after(100, self._finish_close_when_idle)
            return
        self._job_controller.shutdown(wait=False)
        self.master.destroy()

    def _finish_close_when_idle(self) -> None:
        if not self._close_requested:
            return
        snapshots = [self._job_controller.get(job_id) for job_id in self._queue_job_ids]
        if any(
            snapshot is not None and snapshot.state not in {
                JobState.CANCELLED,
                JobState.SUCCEEDED,
                JobState.PARTIAL,
                JobState.FAILED,
            }
            for snapshot in snapshots
        ):
            self.after(100, self._finish_close_when_idle)
            return
        self._job_controller.shutdown(wait=False)
        self.master.destroy()

    def _execute_quick_worker(self, action: str, source_path: str, password: str) -> None:
        try:
            result = run_quick_action(action, source_path, password)
        except Exception as exc:  # noqa: BLE001 - GUI boundary reports unexpected failures.
            self.after(0, self._handle_quick_error, str(exc))
            return
        self.after(0, self._handle_quick_success, result)

    def _handle_quick_success(self, result: QuickActionResult) -> None:
        self._is_busy = False
        self._append_log("处理完成\n")
        self._append_log(f"输出位置：{result.output_path}\n")
        self._append_log(f"{result.detail}\n\n")

    def _handle_quick_error(self, message: str) -> None:
        self._is_busy = False
        self._append_log("快速处理失败\n")
        self._append_log(f"异常信息：{message}\n")
        self._append_log(
            "解决建议：确认密码正确、文件存在且未被占用；解密时请选择 .hse 或 .zip.hse 文件。\n\n"
        )
        messagebox.showerror("快速处理失败", message)

    def _run_validate(self) -> None:
        try:
            args = build_validate_config_args(
                kind=self.validate_kind.get(),
                config_path=self.validate_config.get(),
                strict=self.validate_strict.get(),
                report=self.validate_report.get(),
                report_format=self.validate_format.get(),
                output_path=self.validate_output.get(),
                summary_only=self.validate_summary_only.get(),
                exit_code_on_issues=self.validate_exit_code_on_issues.get(),
                warnings_as_errors=self.validate_warnings_as_errors.get(),
            )
        except ValueError as exc:
            self._show_input_error(exc)
            return
        self._run_cli(args)

    def _run_encrypt(self) -> None:
        try:
            args = build_batch_args(command="encrypt-batch", config_path=self.encrypt_config.get())
        except ValueError as exc:
            self._show_input_error(exc)
            return
        self._run_cli(args, block_prompt_providers=True, queue_batch=True)

    def _run_decrypt(self) -> None:
        try:
            args = build_batch_args(command="decrypt-batch", config_path=self.decrypt_config.get())
        except ValueError as exc:
            self._show_input_error(exc)
            return
        self._run_cli(args, block_prompt_providers=True, queue_batch=True)

    def _run_init_example(self) -> None:
        try:
            args = build_init_example_args(
                mode=self.example_mode.get(),
                kind=self.example_kind.get(),
                output_path=self.example_output.get(),
            )
        except ValueError as exc:
            self._show_input_error(exc)
            return
        self._run_cli(args)

    def _run_cli(
        self,
        args: list[str],
        *,
        block_prompt_providers: bool = False,
        runtime_env: dict[str, str] | None = None,
        queue_batch: bool = False,
    ) -> None:
        if self._is_busy and (not queue_batch or not self._queue_job_ids):
            messagebox.showinfo("正在处理", "上一个任务还没结束，请稍后再试。")
            return
        if block_prompt_providers and config_uses_prompt_provider(_config_path_from_args(args)):
            messagebox.showerror(
                "这种密码输入方式暂不支持",
                "配置里使用了运行时手动输入密码（prompt），图形界面无法接收这类控制台输入。\n\n"
                "请改用直接填写、环境变量、本地文件或命令输出。",
            )
            return

        if queue_batch:
            command = args[0] if args else ""
            title = "批量加密" if command == "encrypt-batch" else "批量解密"
            try:
                preflight = build_batch_preflight_plan(args)
            except ValueError as exc:
                messagebox.showerror("无法预检批量输出", str(exc))
                return
            preflight_summary = format_batch_preflight_plan(preflight)
            if preflight.conflicts:
                messagebox.showerror("批量输出存在冲突", preflight_summary)
                self._append_log(f"批量任务未加入队列：输出预检发现冲突。\n{preflight_summary}\n\n")
                return
            if not messagebox.askokcancel("确认批量任务计划", preflight_summary):
                self._append_log(f"批量任务未开始：用户取消输出计划确认。\n{preflight_summary}\n\n")
                return
            total_items = _batch_config_item_count(args)

            def execute(context: JobContext) -> str:
                try:
                    with _temporary_environment(dict(runtime_env or {})), batch_job_hooks(
                        BatchJobHooks(
                            context.report_progress,
                            context.check_cancelled,
                            context.report_item_completed,
                            context.report_item_failed,
                        )
                    ):
                        result = invoke_cli_command(args)
                except Exception:
                    context.check_cancelled()
                    raise
                # The CLI boundary turns cooperative cancellation into an exit code.
                # Let the job controller report cancellation without a failure dialog.
                context.check_cancelled()
                self.after(0, self._show_cli_result, args, result)
                if result.exit_code != 0:
                    context.check_cancelled()
                    raise RuntimeError(f"批量命令退出码 {result.exit_code}")
                return "批量任务完成。"

            self._append_log(f"$ high-security-encryptor {shlex.join(args)}\n")
            try:
                job_id = self._job_controller.submit(
                    title,
                    execute,
                    total_items=total_items,
                    listener=self._queue_job_update,
                )
            except Exception as exc:  # noqa: BLE001 - report queue submission failures in the GUI.
                messagebox.showerror("无法加入队列", str(exc))
                return
            self._queue_job_ids.append(job_id)
            self._batch_job_sources[job_id] = (command, _config_path_from_args(args))
            if self._active_job_id is None:
                self._active_job_id = job_id
            self._is_busy = True
            self._refresh_job_history()
            self._refresh_queue_status()
            return

        self._is_busy = True
        self._append_log(f"$ high-security-encryptor {shlex.join(args)}\n")
        worker = threading.Thread(
            target=self._execute_cli_worker,
            args=(args, dict(runtime_env or {})),
            daemon=True,
        )
        worker.start()

    def _execute_cli_worker(self, args: list[str], runtime_env: dict[str, str]) -> None:
        try:
            with _temporary_environment(runtime_env):
                result = invoke_cli_command(args)
        except Exception as exc:  # noqa: BLE001 - GUI boundary reports unexpected failures.
            result = GuiCommandResult(exit_code=1, stdout="", stderr=f"错误：{exc}")
        self.after(0, self._handle_cli_result, args, result)

    def _handle_cli_result(self, args: list[str], result: GuiCommandResult) -> None:
        self._is_busy = False
        self._show_cli_result(args, result)

    def _show_cli_result(self, args: list[str], result: GuiCommandResult) -> None:
        if result.stdout:
            self._append_log(result.stdout)
            if not result.stdout.endswith("\n"):
                self._append_log("\n")
        if result.stderr:
            self._append_log(result.stderr)
            if not result.stderr.endswith("\n"):
                self._append_log("\n")
        guidance = build_validation_result_guidance(args, result)
        if guidance:
            self._append_log(f"{guidance}\n")
        self._append_log(f"退出码：{result.exit_code}\n\n")
        if result.exit_code == 0:
            return
        details = result.stderr.strip() or result.stdout.strip()
        if details:
            max_details = 1600
            if len(details) > max_details:
                details = f"{details[:max_details].rstrip()}\n…（详细信息已截断，请查看运行结果区）"
            message = f"这次操作没有完成，退出码：{result.exit_code}。\n\n详细信息：\n{details}"
        else:
            message = f"这次操作没有完成，退出码：{result.exit_code}。请查看运行结果区的详细日志和失败项目。"
        messagebox.showerror("操作失败", message)

    def _append_log(self, text: str) -> None:
        self.log_text.insert(tk.END, text)
        self.log_text.see(tk.END)

    def _clear_log(self) -> None:
        self.log_text.delete("1.0", tk.END)

    def _show_input_error(self, exc: ValueError) -> None:
        messagebox.showerror("缺少必要信息", str(exc))


def main(argv: list[str] | None = None) -> int:
    """Run the GUI application."""

    parser = argparse.ArgumentParser(prog="high-security-encryptor-gui")
    parser.add_argument("--smoke-test", action="store_true", help="验证 GUI 依赖并退出。")
    args = parser.parse_args(argv)
    if args.smoke_test:
        smoke_test()
        return 0

    root = create_gui_root()
    HighSecurityEncryptorApp(root)
    root.mainloop()
    return 0


def _secret_spec_for_gui_password(
    password: str,
    env_name: str,
    runtime_env: dict[str, str],
    password_output: str,
) -> str | dict[str, str]:
    if password_output == PASSWORD_OUTPUT_LITERAL:
        return password
    if password_output != PASSWORD_OUTPUT_ENV:
        raise ValueError(f"unsupported password output mode: {password_output}")
    runtime_env[env_name] = password
    return {"type": "env", "name": env_name}


@contextmanager
def _temporary_environment(updates: dict[str, str]):
    original = {key: os.environ.get(key) for key in updates}
    os.environ.update(updates)
    try:
        yield
    finally:
        for key, value in original.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _require_path(value: str, message: str) -> str:
    normalized = value.strip()
    if not normalized:
        raise ValueError(message)
    return normalized


def _require_choice(
    value: str,
    allowed: tuple[str, ...],
    message: str,
    labels: dict[str, str] | None = None,
) -> str:
    normalized = value.strip()
    if normalized not in allowed:
        if labels:
            for raw_value, display_label in labels.items():
                if normalized == display_label:
                    return raw_value
        raise ValueError(message)
    return normalized


def _choice_label_values(labels: dict[str, str]) -> tuple[str, ...]:
    return tuple(labels[raw_value] for raw_value in labels)


def _config_path_from_args(args: list[str]) -> str:
    try:
        index = args.index("--config")
    except ValueError:
        return ""
    try:
        return args[index + 1]
    except IndexError:
        return ""


def _batch_config_item_count(args: list[str]) -> int | None:
    """Return a display-only item estimate for a batch config, if readable."""

    command = args[0] if args else ""
    config_path = _config_path_from_args(args)
    if not config_path or command not in {"encrypt-batch", "decrypt-batch"}:
        return None
    try:
        payload = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    if command == "encrypt-batch" and payload.get("package_as_bundle") is True:
        return 1
    key = "sources" if command == "encrypt-batch" else "encrypted_files"
    items = payload.get(key)
    return len(items) if isinstance(items, list) else None


@dataclass(frozen=True)
class BatchPreflightPlan:
    """Read-only estimate of a batch operation's top-level outputs."""

    command: str
    output_dir: Path
    output_paths: tuple[Path, ...]
    conflicts: tuple[Path, ...]
    estimated_input_bytes: int | None
    available_bytes: int | None


def build_batch_preflight_plan(args: list[str]) -> BatchPreflightPlan:
    """Build a path-only batch preflight without resolving or exposing secrets."""

    command = args[0] if args else ""
    config_path = _config_path_from_args(args)
    if command not in {"encrypt-batch", "decrypt-batch"} or not config_path:
        raise ValueError("无法读取批量任务配置，无法进行输出预检。")
    try:
        payload = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("无法读取批量任务配置，无法进行输出预检。") from exc
    if not isinstance(payload, dict):
        raise ValueError("批量任务配置必须是 JSON 对象。")

    output_dir_value = payload.get("output_dir")
    if not isinstance(output_dir_value, str) or not output_dir_value.strip():
        raise ValueError("批量任务配置缺少输出目录，无法进行输出预检。")
    output_dir = Path(output_dir_value).expanduser()
    output_paths: list[Path] = []
    estimated_input_bytes: int | None = 0

    def add_path(value: str | Path) -> None:
        output_paths.append(Path(value).expanduser())

    if command == "encrypt-batch":
        sources = payload.get("sources")
        if not isinstance(sources, list) or not sources or not all(isinstance(item, str) for item in sources):
            raise ValueError("批量加密配置中的来源列表无效，无法进行输出预检。")
        for source_value in sources:
            source = Path(source_value).expanduser()
            try:
                if source.is_file():
                    if estimated_input_bytes is not None:
                        estimated_input_bytes += source.stat().st_size
                elif source.is_dir():
                    estimated_input_bytes = None
                else:
                    estimated_input_bytes = None
            except OSError:
                estimated_input_bytes = None
        if payload.get("package_as_bundle") is True:
            bundle_path = payload.get("bundle_output_path")
            add_path(bundle_path.strip() if isinstance(bundle_path, str) and bundle_path.strip()
                     else output_dir / "multi_file_bundle.zip.hse")
            if payload.get("manifest_output_path"):
                add_path(payload["manifest_output_path"])
            if payload.get("template_output_path"):
                add_path(payload["template_output_path"])
            if payload.get("write_password_table") is True:
                value = payload.get("password_table_output_path")
                add_path(value if isinstance(value, str) and value.strip()
                         else output_dir / "batch_password_table.hsm")
        else:
            for source_value in sources:
                source = Path(source_value).expanduser()
                if source.is_dir():
                    add_path(get_folder_package_target_path(source, output_dir))
                else:
                    add_path(get_encrypted_target_path(source, output_dir))
            add_path(payload.get("manifest_output_path") or output_dir / "batch_manifest.hsm")
            if payload.get("write_password_table") is True:
                add_path(payload.get("password_table_output_path") or output_dir / "batch_password_table.hsm")
            add_path(payload.get("template_output_path") or output_dir / "batch_template.hsm")
    else:
        encrypted_files = payload.get("encrypted_files")
        if not isinstance(encrypted_files, list) or not encrypted_files or not all(
            isinstance(item, str) for item in encrypted_files
        ):
            raise ValueError("批量解密配置中的来源列表无效，无法进行输出预检。")
        for encrypted_value in encrypted_files:
            encrypted = Path(encrypted_value).expanduser()
            try:
                if encrypted.is_file():
                    if estimated_input_bytes is not None:
                        estimated_input_bytes += encrypted.stat().st_size
                else:
                    estimated_input_bytes = None
            except OSError:
                estimated_input_bytes = None
            if encrypted.name.endswith(".zip.hse"):
                add_path(output_dir / encrypted.name[:-8])
            elif encrypted.name.endswith(".hse"):
                add_path(output_dir / encrypted.name[:-4])
            else:
                estimated_input_bytes = None

    normalized_paths = [path.resolve(strict=False) for path in output_paths]
    conflicts = [path for path in normalized_paths if path.exists()]
    if len(set(normalized_paths)) != len(normalized_paths):
        duplicates = {path for path in normalized_paths if normalized_paths.count(path) > 1}
        conflicts.extend(sorted(duplicates, key=str))
    output_roots = {path.anchor.casefold() for path in normalized_paths}
    try:
        if len(output_roots) > 1:
            available_bytes = None
        else:
            existing_output_dir = output_dir.resolve(strict=False)
            while not existing_output_dir.exists() and existing_output_dir != existing_output_dir.parent:
                existing_output_dir = existing_output_dir.parent
            available_bytes = shutil.disk_usage(existing_output_dir).free
    except OSError:
        available_bytes = None
    return BatchPreflightPlan(
        command=command,
        output_dir=output_dir,
        output_paths=tuple(normalized_paths),
        conflicts=tuple(dict.fromkeys(conflicts)),
        estimated_input_bytes=estimated_input_bytes,
        available_bytes=available_bytes,
    )


def format_batch_preflight_plan(plan: BatchPreflightPlan) -> str:
    """Format a concise plan with explicit estimate and conflict limitations."""

    operation = "批量加密" if plan.command == "encrypt-batch" else "批量解密"
    lines = [f"操作：{operation}", f"目标目录：{plan.output_dir}", f"计划输出：{len(plan.output_paths)} 项"]
    lines.extend(f"  • {path}" for path in plan.output_paths[:8])
    if len(plan.output_paths) > 8:
        lines.append(f"  …另有 {len(plan.output_paths) - 8} 项")
    if plan.estimated_input_bytes is None:
        lines.append("输入大小：无法可靠估算（包含目录、缺失来源或压缩归档）；解密后体积可能不同。")
    else:
        lines.append(f"输入大小：{format_size_bytes(plan.estimated_input_bytes)}（输出大小可能不同）。")
    lines.append(
        "目标磁盘可用空间：无法读取。" if plan.available_bytes is None
        else f"目标磁盘可用空间：{format_size_bytes(plan.available_bytes)}（执行时可能变化）。"
    )
    if plan.conflicts:
        lines.append("发现已存在或计划内重名输出，任务不会启动：")
        lines.extend(f"  • {path}" for path in plan.conflicts[:8])
        if len(plan.conflicts) > 8:
            lines.append(f"  …另有 {len(plan.conflicts) - 8} 项")
    else:
        lines.append("未发现当前已存在或计划内重名的目标；批次会逐项写出，故障时可能保留已完成输出。")
    return "\n".join(lines)


def _extract_json_summary(stdout: str) -> dict[str, Any] | None:
    payload = stdout.strip()
    if "###SUMMARY###" in payload:
        payload = payload.rsplit("###SUMMARY###", 1)[1].strip()
    if not payload:
        return None
    try:
        summary = json.loads(payload)
    except json.JSONDecodeError:
        return None
    return summary if isinstance(summary, dict) else None


def _contains_prompt_provider(value: Any) -> bool:
    if isinstance(value, dict):
        if str(value.get("type", "")).strip().lower() == "prompt":
            return True
        return any(_contains_prompt_provider(child) for child in value.values())
    if isinstance(value, list):
        return any(_contains_prompt_provider(child) for child in value)
    return False


if __name__ == "__main__":
    raise SystemExit(main())
