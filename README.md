# High Security Encryptor

**本地文件与文件夹加密工具，面向 Windows 日常使用和批量工作流。** 提供一个统一的 Windows 启动程序、图形化任务导航、命令行入口，以及配置检查和恢复核对工具。

**A local file and folder encryption tool for Windows and repeatable batch workflows.** It brings a guided task hub, command-line entry points, configuration checks, and recovery verification together in one Windows application.

| 项目 | Project |
|---|---|
| 当前版本 / Current version | `1.0.0` |
| Windows 发行包 / Windows release | [下载最新 Windows x64 ZIP / Download latest Windows x64 ZIP](https://github.com/Vendetta-86/high-security-encryptor/releases/latest) |
| 源码 / Source | [GitHub repository](https://github.com/Vendetta-86/high-security-encryptor) |
| 新手教程 / Beginner guide | [从这里开始 / Start here](docs/beginner/README.md) |
| 问题反馈 / Issues | [GitHub Issues](https://github.com/Vendetta-86/high-security-encryptor/issues) |

## 适合谁 / Who it is for

新手可以从“快速加密与恢复”卡片开始，不需要先编写 JSON 或使用命令行。需要重复处理多个文件、配置任务或使用高级归档功能时，再进入相应模块。程序会在执行前展示操作计划；使用者仍需核对输入、目标位置和凭据。

New users can begin with the **Quick Encrypt and Restore** card without writing JSON or using a terminal. Batch, configuration, and archive tools are available as separate modules. The app previews operations, while users remain responsible for checking inputs, destinations, and credentials.

## 功能模块 / Modules

| 模块 / Module | 用途 / Purpose | 难度 / Level |
|---|---|---|
| 快速加密与恢复 / Quick encrypt and restore | 加密或恢复单个文件、文件夹包；先用可丢弃样例练习。 / Encrypt or restore one file or a folder package; practice with disposable samples first. | 入门 / Beginner |
| 批量文件处理 / Batch processing | 用配置处理多个文件和文件夹；适合重复任务。 / Process multiple files and folders from a config; suited to repeatable work. | 进阶 / Intermediate |
| 配置与完整性检查 / Configuration and validation | 生成配置示例、检查配置规则、查看教程与术语。 / Create config examples, validate rules, and open guides and glossary. | 入门至进阶 / Beginner to intermediate |
| 移动存储设备保护 / Removable storage | 查看 Windows 卷状态，并通过 BitLocker 管理加密、解锁和锁定。 / Inspect Windows volume status and manage BitLocker encryption, unlock, and lock actions. | 进阶 / Intermediate |
| HSE2 归档与密钥管理 / HSE2 archives and key management | 归档校验与恢复，以及 keyfile、wrapper 和 header backup 工作流。 / Archive validation and restore, plus keyfile, wrapper, and header-backup workflows. | 高级、实验功能 / Advanced, experimental |
| 命令行与自动化 / CLI and automation | 使用 CLI 运行加密、解密、检查和维护任务。 / Run encryption, decryption, validation, and maintenance tasks from a CLI. | 高级 / Advanced |

## Windows 使用 / Windows quick start

1. 从 [GitHub Releases](https://github.com/Vendetta-86/high-security-encryptor/releases/latest) 下载 Windows x64 ZIP。
2. **完整解压 ZIP** 到一个文件夹；不要只把 EXE 单独移出。教程、术语表和示例配置随包放在 EXE 旁边。
3. 双击 `high-security-encryptor.exe`，从图形化模块导航页选择任务。
4. 第一次使用先完成[单文件入门练习](docs/beginner/first-run.md)，并用临时样例确认恢复结果。

1. Download the Windows x64 ZIP from [GitHub Releases](https://github.com/Vendetta-86/high-security-encryptor/releases/latest).
2. **Extract the entire ZIP** into one folder. Keep the EXE with the bundled guides, glossary, and example configs.
3. Run `high-security-encryptor.exe` and choose a task from the module hub.
4. For a first run, follow the [single-file beginner exercise](docs/beginner/first-run.md) with disposable sample data and verify the restored result.

The release ZIP contains one main executable. CLI commands are available from PowerShell through that executable, for example:

```powershell
.\high-security-encryptor.exe --help
.\high-security-encryptor.exe hse2-create --help
```

## 从源码运行 / Run from source

需要 Python 3.11 或更新版本。安装后可运行 CLI 和图形界面入口：

Python 3.11 or newer is required. Install the project, then use its CLI and GUI entry points:

```powershell
python -m pip install -e .
high-security-encryptor --help
high-security-encryptor-gui
```

开发依赖与测试命令见下方“开发与验证 / Development and checks”。

Install development dependencies and run checks as described in **Development and checks** below.

## 安全边界 / Security boundaries

- 密码或解锁材料丢失后，程序不能替你恢复它们。加密前确认凭据保管方式，并用副本验证恢复流程。
- 批量任务中断时，已成功生成的输出会保留；检查任务结果，只重试未完成项目。
- 配置文件、密码表、manifest、template、keyfile 和 DPAPI blob 可能是敏感材料，应按其用途妥善保管。
- HSE2 v4/v5 及部分维护操作属于实验功能；它们**不承诺可否认性，也不提供抗胁迫能力**。
- 当前用户 DPAPI 保护依赖 Windows 用户环境。跨账户或跨设备 DPAPI 创建、迁移和恢复暂缓，不作为已验证能力。
- BitLocker 操作会影响整卷。操作前备份数据，并独立保存恢复信息；先确认目标盘符和当前状态。

- Lost passwords or unlock material cannot be recovered by the application. Decide how to protect credentials and verify restore from a copy before relying on encrypted data.
- If a batch is interrupted, successful outputs remain. Review the job results and retry only unfinished items.
- Configs, password tables, manifests, templates, keyfiles, and DPAPI blobs may contain sensitive material; protect them according to their purpose.
- HSE2 v4/v5 and some maintenance operations are experimental. They **do not claim deniability or coercion resistance**.
- Current-user DPAPI protection depends on the Windows user context. Cross-account and cross-device DPAPI creation, migration, and recovery are suspended and are not presented as verified capabilities.
- BitLocker actions affect an entire volume. Back up data, keep recovery information separately, and verify the drive letter and current state first.

## 新手与技术文档 / Guides and technical docs

- [新手教程总览 / Beginner tutorial index](docs/beginner/README.md)
- [图形界面使用说明 / GUI guide](docs/beginner_gui_usage.md)
- [术语表 / Glossary](docs/beginner/glossary.md)
- [Windows ZIP 使用说明 / Windows package guide](docs/windows_exe.md)
- [安全模型 / Security model](docs/security_model.md)
- [操作建议 / Operational guidance](docs/operations.md)
- [HSE2 CLI 工作流 / HSE2 CLI workflows](docs/hse2_cli_workflows.md)
- [HSE2 威胁模型 / HSE2 threat model](docs/hse2_threat_model.md)
- [版本发布记录 / Release notes](docs/releases/v1.0.0.md)

## 开发与验证 / Development and checks

```powershell
python -m pip install -e ".[dev]"
python -m compileall -q src tests
python -m unittest discover -s tests -p "test*.py"
pre-commit run --all-files
python -m pip_audit . --progress-spinner off
```

The test suite covers encryption workflows, HSE2 operations, CLI behavior, GUI wiring, package resources, and documentation checks. Pre-commit runs committed-secret scanning; `pip-audit` checks Python dependencies.

## 项目简介 / About

High Security Encryptor is a Windows-first local encryption application that combines beginner-friendly file and folder workflows, batch processing, configuration validation, removable-drive BitLocker controls, and experimental HSE2 archive tools. It is intended for users who want a guided GUI as well as a scriptable CLI.

High Security Encryptor 是一款以 Windows 为主的本地加密应用，整合新手友好的文件与文件夹工作流、批量处理、配置校验、可移动存储 BitLocker 管理，以及实验性的 HSE2 归档工具。它同时提供图形界面和可脚本化的命令行入口。
