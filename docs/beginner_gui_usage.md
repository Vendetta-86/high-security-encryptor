# 新手图形界面使用说明

这份说明面向第一次使用 High Security Encryptor 图形界面的用户。

从零开始请先看[新手指南首页](beginner/README.md)、[首次单文件练习](beginner/first-run.md)和[文件夹加密练习](beginner/folder-practice.md)；要生成、检查并理解 JSON 配置，请跟做[配置生成练习](beginner/config-practice.md)；术语解释见[术语索引](beginner/glossary.md)。

批量 GUI 若要给输入文件或文件夹内指定文件设置不同口令，请先完成[单独口令跟练](beginner/password-practice.md)，再用于自己的批次。

## 推荐新手流程

### 只加密一个文件或文件夹

1. 双击发行包中的 `high-security-encryptor.exe`，默认进入“开始”页。发行包只提供这一个 EXE；命令行功能也由它承载。
2. 在“文件加密”任务卡点击“快速使用”，进入“快速使用”页。
3. 选择“加密”，再点“选择文件”或“选择文件夹”；也可以把文件或文件夹拖入路径框。
4. 输入两次相同的主加密密码。
5. 点击“一键开始”，仔细核对随后出现的来源、输出位置和空间预估，再确认。

这种方式不需要手写 JSON 配置。文件输出为同目录的 `.hse` 文件，文件夹会先打包再加密；若目标已存在，程序会选择新的名称，不覆盖原文件。

### 解密一个文件或文件夹

1. 在“开始”页的“单个文件或文件夹”任务卡点击“解密/恢复”。
2. 选择“解密”，指定 `.hse` 或 `.zip.hse` 文件并输入创建时使用的主加密密码。
3. 点击“一键开始”，核对恢复计划和目标位置后确认。
4. 普通文件恢复到原文件旁边；文件夹包恢复到新目录。完成后按运行结果中的位置打开文件。

HSE1 流式单文件任务可以在运行结果区请求取消，也可以依次提交多个这类任务。每次提交后密码框会清空；要提交下一项或重试失败项，需重新输入密码。取消会等当前数据块到达安全点，并清理尚未提交的暂存输出；旧版文件和文件夹包不会显示可取消能力。其他 GUI 流程若提示正在处理，请等当前操作结束后再关闭程序。

### 失败或部分完成后如何继续

1. 在“最近作业”中选中状态为失败或部分完成的任务，再点击“准备重试选中作业”。
2. 单文件任务会恢复操作和来源；重新输入密码，再点击“一键开始”并确认新计划。
3. 批量任务会恢复加密/解密页和配置文件路径。先编辑配置，只保留尚未成功的输入并保存；然后照常点击开始，重新核对输出计划。

程序不会自动再次运行失败批次，也不会保存密码、配置内容或旧的输出计划。已经生成的成功输出会保留；开始前请确认输出目录，只重试确实未完成的项目。

### 需要批量或高级配置

1. 打开 `examples/beginner_encrypt_config.json`。
2. 复制一份到自己的工作目录。
3. 修改里面的文件路径、输出目录和密码。
4. 回到 GUI，先用“检查配置”。
5. 检查通过后，在“文件加密”里选择这个 JSON 配置开始加密。

## 加密 JSON 示例

随包附带两个新手示例：

- `examples/beginner_encrypt_config.json`：单文件加密配置示例。
- `examples/beginner_multi_file_encrypt_config.json`：多文件加密配置示例。

示例里的路径和密码都必须改成自己的实际内容。

## 密码来源示例

图形界面不支持 `prompt` 密码来源。不要在 GUI 的批量任务里使用这种写法：

```json
{"type": "prompt", "prompt": "Password: "}
```

GUI 支持下面几种密码来源。

### 直接填写

适合新手测试和临时使用。密码会直接写在 JSON 文件里，请不要把这种配置文件发给别人。

```json
{
  "type": "literal",
  "value": "change-this-password"
}
```

### 环境变量

适合日常使用。JSON 里只保存环境变量名称，真正密码放在系统环境变量里。

```json
{
  "type": "env",
  "name": "HSE_FILE_PASSWORD"
}
```

PowerShell 示例：

```powershell
$env:HSE_FILE_PASSWORD = "your-real-password"
```

### 本地文件

适合脚本或批量任务。密码放在本地文本文件中，JSON 里只保存文件路径。

```json
{
  "type": "file",
  "path": "C:/Users/your-name/secrets/file_password.txt"
}
```

注意保护这个密码文件，不要和加密文件一起公开备份。

### 命令输出

适合高级用户。程序会运行命令，并把命令标准输出作为密码。

```json
{
  "type": "command",
  "argv": ["python", "C:/Users/your-name/scripts/get_password.py"]
}
```

命令 provider 不会调用 shell，但被调用的程序本身必须可信。

## 密码表/清单密码是什么

GUI 中的“密码表/清单密码”对应配置里的 `metadata_password`。

它不是单个文件的加密密码，而是用来保护批量任务产生的元数据文件，例如：

- `batch_password_table.hsm`
- `batch_manifest.hsm`
- `batch_template.hsm`

区别如下：

| 名称 | 作用 |
| --- | --- |
| 文件密码 | 保护具体文件内容 |
| 密码表/清单密码 | 保护批量任务的清单、模板和密码表 |

新手可以先让两者不同但都记住。高价值资料建议使用更强的密码，并避免长期保存明文密码。

## 密码表如何创建

如果使用 `compatible` 模式，程序会在加密时自动生成加密后的密码表文件。

示例配置：

```json
{
  "security_mode": "compatible",
  "metadata_password": {
    "type": "literal",
    "value": "change-this-metadata-password"
  },
  "password_table_path": "C:/Users/your-name/Documents/encrypted-output/batch_password_table.hsm",
  "manifest_path": "C:/Users/your-name/Documents/encrypted-output/batch_manifest.hsm",
  "template_path": "C:/Users/your-name/Documents/encrypted-output/batch_template.hsm"
}
```

加密完成后，`batch_password_table.hsm`、`batch_manifest.hsm` 和 `batch_template.hsm` 会由程序生成。解密时需要使用同一批次的这些文件。

## 文件夹内子文件单独加密示例

GUI 的多文件配置里，如果需要给某个文件夹内的子文件单独设置密码，使用格式：

```text
文件夹路径|子文件相对路径|密码
```

示例：

```text
D:/资料包|合同/合同正文.docx|contract-password
D:/资料包|身份证/正面.png|id-card-password
D:/资料包|财务/2026.xlsx|finance-password
```

含义：

- 左边：要打包的文件夹路径。
- 中间：这个文件夹内部的子文件相对路径。
- 右边：这个子文件单独使用的密码。

没有单独写出的子文件，会使用主加密密码。

## 不知道选哪个安全模式

| 目标 | 推荐模式 |
| --- | --- |
| 第一次学习流程 | `compatible` |
| 想减少长期保存的密码材料 | `hardened` |
| 高价值资料长期保存 | `no-password-tables` |

`compatible` 最容易上手，但会生成加密密码表。密码表仍然是敏感文件。

`no-password-tables` 更适合高价值资料，但要求你自己保存好密码来源、manifest 和 template。
