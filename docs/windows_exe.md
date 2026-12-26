# Windows EXE Distribution

The Windows release ZIP provides exactly one executable: `high-security-encryptor.exe`. Double-click it to open the module catalog. The same program accepts CLI commands when run from PowerShell; HSE2 helper commands are available as aliases such as `hse2-create`, `hse2-open`, `hse2-wrapper`, and `hse2-access`.

The module catalog opens six large cards:

- **Quick encrypt and recover:** one file or folder; beginner level.
- **Batch file processing:** configuration-driven multiple files; intermediate level.
- **HSE2 archives and key management:** archive creation, recovery, validation and credential maintenance; advanced and experimental.
- **Removable storage protection:** Windows BitLocker for removable drives; intermediate level and recovery-material preparation required.
- **Configuration and learning:** examples, config checks, tutorials and terms; beginner to intermediate.
- **Command line and automation:** CLI workflows and scripts; advanced level.

Each card explains its use, audience, prerequisites and cautions. HSE2 v4/v5 remain experimental and do not provide deniability or coercion resistance.

## Build Locally

Use a supported Python version, preferably the same Python version used by the release workflow.

```powershell
python -m pip install -e ".[build]"
python -m PyInstaller --clean --noconfirm --onefile --console --name high-security-encryptor --paths src --distpath dist\hse-windows-x64 --workpath build\hse-unified-pyinstaller --specpath build\hse-unified-spec build_tools\pyinstaller_unified_entry.py
dist\hse-windows-x64\high-security-encryptor.exe --help
dist\hse-windows-x64\high-security-encryptor.exe --smoke-test
dist\hse-windows-x64\high-security-encryptor.exe hse2-create --help
```

When launched without arguments from Explorer, the executable opens the GUI and hides its allocated console. When launched from a terminal with CLI arguments, it keeps console output available. `--gui` explicitly opens the module catalog.

## Release Asset

The GitHub Actions workflow builds a zip asset named:

```text
high-security-encryptor-<tag>-windows-x64.zip
```

The ZIP contains the single `high-security-encryptor.exe`, `README.md`, `windows_exe.md`, the complete `docs/` tree, and beginner examples. Build-only workflow runs do not publish a public Release by default.

The `Windows EXE` workflow is safe to run as a build-only check: `publish_release` defaults to `false`, and push-to-tag runs only upload a workflow artifact. To publish, dispatch the workflow from the exact release tag and set `publish_release` to `true`; the publish job verifies the selected ref and tag match, downloads the successfully built artifact, and then creates or updates the GitHub Release. A manual dispatch from a branch cannot publish.

## Release Verification

Before publishing or announcing the Windows ZIP:

- confirm the build-only workflow artifact was produced from the intended tag and contains the expected ZIP;
- verify the ZIP contains exactly one `.exe`, named `high-security-encryptor.exe`;
- run `high-security-encryptor.exe --help` and `high-security-encryptor.exe --smoke-test`;
- run `high-security-encryptor.exe hse2-create --help`, `hse2-open --help`, `hse2-header-backup --help`, `hse2-inspect --help`, `hse2-archive-validate --help`, `hse2-wrapper --help`, and `hse2-access --help`;
- confirm the build workflow exercised packaged v4 create, primary/secondary restore, and single-view replacement with byte-for-byte comparisons;
- launch the executable without arguments and confirm that the module catalog and HSE2 tool window open;
- confirm beginner materials, CLI references, glossary and examples remain in the extracted ZIP.

The beginner materials start at `docs/beginner/README.md` and cover first-run, folder, config-generation, batch/password mapping, HSE2 archive, keyfile/rotation, DPAPI, wrapper management, header backup, v4/v5, error recovery and CLI exercises. Read the exercises with disposable sample data before using valuable files.

Unsigned Windows executables may trigger browser, SmartScreen, or antivirus warnings. Code signing can be added later if the project needs broad public distribution.
