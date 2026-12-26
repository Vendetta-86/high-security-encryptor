# 零基础使用指南

这组指南按“先完成一次安全的本地练习，再逐项学习功能”的顺序编写。你不需要先懂密码学或命令行。每次操作前先看清输入、输出、密码和覆盖提示；练习只使用临时样例文件与虚构密码。

## 从这里开始

1. [第一次使用：加密、解密并核对一个练习文件](first-run.md)（约 10 分钟；需要 Windows 图形界面和一个可删除的文本文件）。
2. [术语索引](glossary.md)：按屏幕和文档中出现的词查含义、用途、程序的大致处理方式和限制。
3. [文件夹加密与恢复](folder-practice.md)：用快速使用将目录加密为 `.zip.hse`，再恢复到新目录。
4. [v5 双视图入门练习](v5-practice.md)：创建归档、分别完整校验两个视图、预览并恢复。
5. [批量加密与解密练习](batch-practice.md)：用 GUI 创建一个兼容模式批次并按配套材料恢复。
6. [单独文件口令与文件夹内口令练习](password-practice.md)：给指定文件和文件夹内文件设置不同口令，再恢复并核对。
7. [独立 .hse 批次练习](independent-batch.md)：检查 JSON、生成多个独立密文并通过批量配置恢复。
8. [生成并检查配置](config-practice.md)：生成 JSON 模板、认识字段，再用 GUI 检查且不执行任务。
9. [HSE2 归档 GUI 练习](hse2-archive-practice.md)：创建普通 v2 归档、完整校验、检查元数据并恢复核对。
10. [HSE2 keyfile GUI 练习](hse2-keyfile-practice.md)：生成 keyfile、用它创建归档、校验并恢复。
11. [HSE2 header backup 演练](hse2-header-backup-practice.md)：导出备份、模拟副本头部损坏并恢复到新归档。
12. [HSE2 keyfile 轮换练习](hse2-keyfile-rotation-practice.md)：为配置式加密单文件密文更换 keyfile 并验证新副本。
13. [HSE2 DPAPI 练习](hse2-dpapi-practice.md)：在当前 Windows 用户下创建、校验并恢复临时归档。
14. [HSE2 DPAPI keyfile 练习](hse2-dpapi-keyfile-practice.md)：保护单文件解锁材料，并通过 DPAPI provider 加密和解密。
15. [HSE2 wrapper 管理练习](hse2-wrapper-practice.md)：查看、添加备用 keyfile，并在新副本上移除旧 wrapper。
16. [HSE2 wrapper 更换练习](hse2-wrapper-rewrap-practice.md)：用新 keyfile 替换归档副本中的旧解锁方式。
17. [HSE2 永久禁用访问练习](hse2-access-destroy-practice.md)：只对可丢弃的 v2 样例生成禁用访问的新副本，并验证源档仍可用。
18. [HSE2 命令行练习](hse2-cli-practice.md)：在 Windows ZIP 或源码环境中创建、完整校验并恢复临时归档。
19. [图形界面使用说明](../beginner_gui_usage.md)：多文件配置、密码来源与安全模式。
20. [Windows ZIP 说明](../windows_exe.md)：下载、解压、运行及发布包内容。
21. [BitLocker To Go 可移动存储练习](bitlocker-removable-practice.md)：识别目标设备、理解恢复材料，并学习 GUI 的加密、解锁和上锁流程；实体设备操作需自行确认。
22. [CLI 密码来源与自动化练习](cli-password-provider-practice.md)：配置 JSON provider，练习报告和退出码，并学习 HSE2 stdin 的固定行协议。
23. [DPAPI local-machine scope 范围说明（实操暂缓）](dpapi-local-machine-practice.md)：了解同机共享范围和风险；本次不执行 local_machine、跨账户或跨设备操作。
24. [新手错误恢复](error-recovery-practice.md)：按日志和退出码分类问题，判断安全的下一步，并练习处理一个只读配置错误。
25. [v5 维护练习](v5-maintenance-practice.md)：用临时样例练习单视图口令更新、内容替换、compact 和 v4→v5 导出，并逐项恢复核对。
26. [HSE2 v4 实验练习](v4-practice.md)：用临时样例创建固定容量归档、替换一个视图、恢复两视图并比较 SHA-256。

## 功能教程地图

功能清单记录单 EXE 中的主 GUI 模块、HSE2 工具窗口和命令行入口。教程按模块逐项补齐；“已有深入说明”不等于已完成零基础跟练。

| 学习主题 | 当前入口 | 教程进度 |
|---|---|---|
| 主 GUI：单文件/文件夹加解密 | [第一次使用](first-run.md)、[文件夹练习](folder-practice.md)、[GUI 说明](../beginner_gui_usage.md)、[错误恢复](error-recovery-practice.md) | 单文件与文件夹加解密、样例人工核对和通用错误定位已提供；特殊操作仍需查对应教程 |
| 主 GUI：批量任务、配置检查、配置生成 | [批量练习](batch-practice.md)、[单独口令练习](password-practice.md)、[独立 .hse 批次练习](independent-batch.md)、[生成并检查配置](config-practice.md)、[错误恢复](error-recovery-practice.md)、[GUI 说明](../beginner_gui_usage.md)、[功能清单](../progress/20261103-hse2-roadmap-3.0-phase3-feature-inventory.md) | 已提供主要工作流与通用错误恢复教程；格式和凭据专属问题仍需查对应练习 |
| 主 GUI：BitLocker 可移动存储 | [BitLocker To Go 入门练习](bitlocker-removable-practice.md)、[功能清单](../progress/20261103-hse2-roadmap-3.0-phase3-feature-inventory.md) | 已写明设备辨认、卷状态检查、恢复文件、恢复密码解锁、自动解锁与上锁限制及常见故障；真实设备加密、普通/恢复密码解锁与重新插拔由用户报告通过，中断场景也由用户确认通过 |
| HSE2 工具窗口：归档创建、打开、校验、检查 | [HSE2 归档 GUI 练习](hse2-archive-practice.md)、[错误恢复](error-recovery-practice.md)、[功能清单](../progress/20261103-hse2-roadmap-3.0-phase3-feature-inventory.md)、[HSE2 CLI 工作流](../hse2_cli_workflows.md) | 普通 v2 归档的创建、完整校验、元数据检查、恢复和通用错误定位已有独立样例跟练；格式专属问题仍需查对应教程 |
| HSE2 工具窗口：配置式单文件加解密 | [DPAPI keyfile 练习](hse2-dpapi-keyfile-practice.md)、[HSE2 配置说明](../hse2_config.md)、[CLI 密码来源练习](cli-password-provider-practice.md) | 已说明何时运行加密/解密 JSON、密码 provider 如何引用解锁材料，以及配置 JSON 不会在 GUI 中编辑；配置字段和入口有自动化覆盖，关键 GUI 路径有源码版与干净解压包操作记录 |
| HSE2 工具窗口：keyfile、DPAPI、wrapper、header backup | [HSE2 keyfile GUI 练习](hse2-keyfile-practice.md)、[HSE2 keyfile 轮换练习](hse2-keyfile-rotation-practice.md)、[HSE2 DPAPI 练习](hse2-dpapi-practice.md)、[DPAPI keyfile 练习](hse2-dpapi-keyfile-practice.md)、[HSE2 wrapper 管理练习](hse2-wrapper-practice.md)、[HSE2 wrapper 更换练习](hse2-wrapper-rewrap-practice.md)、[HSE2 永久禁用访问练习](hse2-access-destroy-practice.md)、[HSE2 header backup 演练](hse2-header-backup-practice.md)、[术语索引](glossary.md)、[功能清单](../progress/20261103-hse2-roadmap-3.0-phase3-feature-inventory.md) | 当前用户范围的 DPAPI、keyfile、wrapper 与 header backup 操作均有跟练说明；关键 GUI 路径和字段有操作/自动化记录，禁用访问另有 CLI 临时样例端到端验证。跨账户/设备 DPAPI 实操暂缓，见下方范围说明 |
| HSE2 v5 创建、校验和维护 | [v5 双视图练习](v5-practice.md)、[v5 维护练习](v5-maintenance-practice.md)、[术语索引](glossary.md) | CLI 操作练习、GUI 八种操作字段对照和 2026-11-07 桌面字段走查均已记录；字段走查不代表所有 GUI 业务流程都重新端到端执行 |
| HSE2 v4/v5 其他实验操作 | [v4 实验练习](v4-practice.md)、[v5 维护练习](v5-maintenance-practice.md)、[术语索引](glossary.md) | v4 创建/打开/替换与容量限制已用临时样例跟练；v5 维护操作已有独立教程；两者都是实验格式，不承诺可否认性 |
| CLI、自动化、密码 provider | [HSE2 命令行练习](hse2-cli-practice.md)、[CLI 密码来源与自动化练习](cli-password-provider-practice.md)、[错误恢复](error-recovery-practice.md)、[DPAPI keyfile 练习](hse2-dpapi-keyfile-practice.md)、[DPAPI local-machine scope 范围说明](dpapi-local-machine-practice.md)、[CLI 工作流](../hse2_cli_workflows.md) | 已覆盖 JSON 环境变量 provider、配置报告/退出码、HSE2 固定行 stdin 协议、当前用户 DPAPI 与通用错误恢复；local_machine/跨账户/跨设备 DPAPI 仅保留范围说明，实操暂缓 |

所有面向用户的功能入口及逐项教程状态见[阶段 3 功能清单](../progress/20261103-hse2-roadmap-3.0-phase3-feature-inventory.md)。本页的本地教程链接由文档测试逐项检查，发布 ZIP 也有教程资源打包检查。

### 暂缓范围

- 跨账户或跨设备 DPAPI 的创建、迁移、解锁和恢复实操暂缓。本地 DPAPI 教程只覆盖当前 Windows 用户范围；[local-machine scope 页面](dpapi-local-machine-practice.md)保留为风险和边界说明，不把同机跨账户行为列为已验收功能。
- 其他教程按页面所写范围完成；真实设备或真实敏感数据的操作不纳入本次教程验收。

## 练习安全规则

- 使用临时目录和可删除的虚构资料，不要拿唯一副本或真实敏感资料练习。
- 练习口令必须是虚构口令，不要复用真实账户密码。
- 先确认解密目标目录和输出文件名。程序提示覆盖、替换、永久禁用访问或删除时，先停止并查阅对应教程。
- 本地校验结果只说明该次操作达到了对应检查条件，不构成独立密码学审计、认证或安全保证。
