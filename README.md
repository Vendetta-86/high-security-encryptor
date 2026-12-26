# High Security Encryptor

High Security Encryptor is a local file-encryption tool for high-value data workflows. It supports streaming file encryption, batch sidecar artifacts, folder packages, runtime password providers, local brute-force throttling, and CLI-driven encryption/decryption plans.

## Install

```bash
python -m pip install -e .
high-security-encryptor --help
high-security-encryptor-gui
```

Python 3.11 or newer is required.

## Windows EXE

第一次使用请从[零基础使用指南](docs/beginner/README.md)开始；其中有逐步练习和术语解释。

Windows release assets are published as zip files on GitHub Releases. Download
the `high-security-encryptor-<tag>-windows-x64.zip` asset, extract it, and run:

```powershell
.\high-security-encryptor.exe --help
.\high-security-encryptor.exe
```

The ZIP contains one executable. Double-clicking it opens a Chinese module
catalog with large illustrated cards for quick encryption/recovery, batch work,
HSE2 archives, removable storage, configuration and learning, and command-line
workflows. Each card describes its difficulty, intended use, prerequisites, and
important cautions. CLI commands remain available from PowerShell; for example,
`high-security-encryptor.exe hse2-create --help` opens the HSE2 create command
help, while `high-security-encryptor.exe hse2 v4-create --help` shows the
versioned archive command help.

## Run Tests

```bash
python -m pip install -e ".[dev]"
python -m compileall -q src tests
python -m unittest discover -s tests
pre-commit run --all-files
python -m pip_audit . --progress-spinner off
```

The test suite includes focused HSE1/HSE2 unit and CLI workflow coverage, plus installation smoke tests for console and GUI scripts. The install smoke tests are skipped when the package has not been installed. The dev checks also run committed-secret scanning and Python dependency auditing.

## CLI

```bash
python -m high_security_encryptor encrypt-batch --config examples/compatible_encrypt.json
python -m high_security_encryptor decrypt-batch --config examples/compatible_decrypt.json
python -m high_security_encryptor init-example --mode hardened --kind decrypt --output decrypt.json
python -m high_security_encryptor init-example --mode compatible --kind encrypt --print
python -m high_security_encryptor validate-config --kind encrypt --config examples/hardened_encrypt.json
python -m high_security_encryptor validate-config --kind decrypt --config examples/no_password_tables_decrypt.json --strict
```

After installation, the console script is equivalent:

```bash
high-security-encryptor validate-config --kind encrypt --config examples/compatible_encrypt.json --report
high-security-encryptor-gui --smoke-test
high-security-encryptor-hse2-gui
```

## Password Sources

Password fields can be written as direct strings or provider objects:

```json
"metadata_password": "direct-password"
"metadata_password": {"type": "literal", "value": "direct-password"}
"metadata_password": {"type": "env", "name": "HSE_METADATA_PASSWORD"}
"metadata_password": {"type": "prompt", "prompt": "Metadata password: "}
"metadata_password": {"type": "file", "path": "C:/protected/metadata.txt"}
"metadata_password": {"type": "command", "argv": ["python", "-c", "print('example-pass')"]}
```

The `command` provider accepts only an explicit `argv` array and does not invoke a shell.
GUI-generated configs use `env` providers by default so typed passwords are not saved as JSON literals.

## HSE2 CLI Workflows

HSE2 remains experimental, but focused CLI entry points now cover create/open, header backup/restore, metadata-assisted body-offset recovery, and explicit Windows DPAPI create/open workflows.

The archive-create CLI defaults to the compatible v2 container format. Opt into the streaming v3 format with `--format-version 3`; open detects either version automatically. Wrapper list/remove and access destruction remain CLI workflows. Adding or destroying access requires an existing unlock factor; destruction also requires the exact confirmation phrase shown by `high-security-encryptor-hse2-access destroy --help`. The standalone HSE2 GUI supports wrapper add/rewrap with localized KDF profiles; archive create/open and header backup remain CLI-only.

Create and open a keyfile-backed archive:

```bash
high-security-encryptor hse2 keyfile inspect --input <KEYFILE_PATH>

high-security-encryptor-hse2-create \
  --root <ROOT_PATH> \
  --output <ARCHIVE_PATH> \
  --keyfile <KEYFILE_PATH> \
  --format-version 3  # pragma: allowlist secret

high-security-encryptor-hse2-open \
  --input <ARCHIVE_PATH> \
  --output-dir <RESTORE_DIR> \
  --keyfile <KEYFILE_PATH>  # pragma: allowlist secret
```

The inspect command reports the keyfile byte length, whether it meets HSE2's 32-byte minimum, and a SHA-256 fingerprint. It reads in bounded blocks and never prints keyfile contents. Treat the fingerprint as identifying metadata, not as a secret or a backup. Create/open/wrapper CLI commands warn on stderr when a keyfile and `.hse2` archive share a directory.

Create and open a current-user Windows DPAPI-backed archive:

```bash
high-security-encryptor-hse2-create \
  --root <ROOT_PATH> \
  --output <ARCHIVE_PATH> \
  --dpapi

high-security-encryptor-hse2-open \
  --input <ARCHIVE_PATH> \
  --output-dir <RESTORE_DIR> \
  --dpapi
```

Export and restore a header backup:

```bash
high-security-encryptor-hse2-header-backup export \
  --input <ARCHIVE_PATH> \
  --output <HEADER_BACKUP_PATH>

high-security-encryptor-hse2-header-backup restore \
  --input <DAMAGED_ARCHIVE_PATH> \
  --backup <HEADER_BACKUP_PATH> \
  --output <RESTORED_ARCHIVE_PATH>
```

See [HSE2 CLI Workflows](docs/hse2_cli_workflows.md) for detailed usage, recovery metadata, body-offset restore behavior, and safety boundaries.

## Security Modes

Three named modes are supported:

- `compatible`: writes top-level and internal password-table sidecars.
- `hardened`: omits the top-level password table but keeps internal folder password tables.
- `no-password-tables`: omits all password tables and relies on templates plus runtime providers.

Explicit `write_password_table` or `write_internal_password_tables` values override the named mode defaults.

When `security_mode` is omitted, new encryption configs default to `no-password-tables`. If an encryption config explicitly asks for a password table path or explicitly enables password-table output, it is treated as compatible intent. For decryption configs without `security_mode`, a present `password_table_path` keeps legacy compatible behavior; otherwise the config defaults to `no-password-tables`.

For decrypt configs in `hardened` or `no-password-tables` mode, omit `password_table_path` and provide passwords through `template_passwords_by_encrypted_name`, `template_passwords_by_source_name`, or folder runtime template mappings.

## Brute-force Guard

`decrypt-batch` enables local failed-attempt throttling by default. Integrity or authentication failures are counted per decryption plan. After 5 failures within 15 minutes, the same plan is locked for 30 minutes. Successful decryption clears that plan's failure history.

Useful options:

```bash
high-security-encryptor decrypt-batch --config decrypt.json \
  --brute-force-max-failures 5 \
  --brute-force-window-seconds 900 \
  --brute-force-lock-seconds 1800
```

Additional controls:

- `--brute-force-guard-state PATH`: use a specific local guard-state file.
- `--disable-brute-force-guard`: disable local throttling for one run.
- `HSE_BRUTE_FORCE_GUARD_STATE`: environment override for the default state path.

This is a local online-attack throttle. It does not make a copied encrypted file impossible to attack offline, so strong passwords and hardened/no-password-table workflows remain necessary.

## Security and Operations

- [Security Model](docs/security_model.md): protection goals, non-goals, sidecar sensitivity, and provider risks.
- [Operational Guidance](docs/operations.md): recommended modes, backup handling, password handling, rotation, and failure response.
- [KDF Profiles](docs/kdf_profiles.md): Argon2id profile compatibility, hardened/paranoid roadmap, and HSE2 direction.
- [HSE2 Wrapper Providers](docs/hse2_wrapper_providers.md): wrapper provider matrix for literal, env, file, keyfile, DPAPI, command, and prompt workflows.
- [HSE2 CLI Workflows](docs/hse2_cli_workflows.md): create/open, header backup/restore, body-offset recovery, and DPAPI CLI usage.
- [HSE2 Threat Model](docs/hse2_threat_model.md): HSE2 assets, boundaries, wrapper material handling, header backup risks, DPAPI limits, and quickstart guidance.
- [HSE2 Roadmap 2.0](docs/progress/20261101-hse2-roadmap-2.0.md): post-v0.8.0 priorities for alternate-view usability, compact containers, durability, and Windows release quality.
- [HSE2 Roadmap 3.0](docs/progress/20261102-hse2-roadmap-3.0.md): proposed v5 verification, recovery preview, beginner tutorials for all user-facing features, GUI usability, and local release gates.
- [HSE2 Roadmap 6.0](docs/progress/20261114-hse2-roadmap-6.0.md): proposed unified task workbench, guided workflows, job center, safer restore planning, and scale benchmarks.
- [HSE2 GUI Integration](docs/hse2_gui_integration.md): command-builder boundary, reusable tab component, and standalone HSE2 GUI launcher.
- [HSE2 v3 Interoperability Test Kit](docs/hse2_v3_interop_test_kit.md): fixed test vector and two-way acceptance steps for an independent v3 implementation.
- [Phase 3 Completion](docs/phase3_completion.md): hardening, modularization, verification baseline, and compatibility notes.
- [Phase 4 Completion](docs/phase4_completion.md): release readiness scope and verification baseline.
- [Phase 5 Completion](docs/phase5_completion.md): GUI quick-use improvements and Windows removable-storage encryption support.
- [Phase 6 Completion](docs/phase6_completion.md): HSE2 wrapper providers, Windows DPAPI support, standalone HSE2 GUI, and Windows EXE packaging.
- [Release Checklist](docs/release_checklist.md): final verification steps before tagging or publishing.
- [Windows EXE Distribution](docs/windows_exe.md): PyInstaller build and release-asset notes.

Folder encryption streams ZIP data directly into encrypted output instead of writing a temporary plaintext ZIP. Folder decryption still needs a temporary plaintext ZIP for standard ZIP extraction; set `HSE_TEMP_DIR` to place those temporary files on a controlled local volume.

## Exit Codes

CLI failures are normalized into stable exit codes:

- `0`: command completed successfully
- `1`: runtime workflow failure
- `2`: `validate-config --report --exit-code-on-issues` found report issues
- `3`: command input or config file error
- `4`: password-source provider error
- `5`: integrity or authentication failure
- `6`: brute-force guard lockout

By default, CLI errors are printed as concise `error: ...` messages without Python tracebacks. Use `--debug` before the subcommand, or set `HSE_DEBUG=1`, to print full tracebacks:

```bash
high-security-encryptor --debug validate-config --kind encrypt --config config.json
```

## Troubleshooting

- `error: ... config file not found`: check the `--config` path.
- `error: ... config is not valid JSON`: validate the config file syntax.
- `error: environment variable not set`: set the named password-provider environment variable before running the command.
- `error: chunk authentication failed` or another integrity error: verify the password, encrypted file, manifest, template, and password table all belong to the same batch.
- `error: too many failed decryption attempts`: wait for the displayed retry interval, verify that the config and encrypted artifacts belong together, then retry with the correct password.

## Project Layout

- `src/high_security_encryptor/`: implementation package
- `tests/`: unit and integration tests
- `examples/`: example JSON configs for each security mode
- `docs/`: format and batch-binding notes
- `.pre-commit-config.yaml` and `.secrets.baseline`: local committed-secret scanning
- `.github/workflows/ci.yml`: Windows CI for Python 3.11, 3.12, and 3.13

## Current Status

- Streaming file encryption format is implemented.
- Legacy `GCM1` decryption compatibility is implemented.
- Batch binding, encrypted sidecars, and mixed file/folder workflows are implemented.
- Mixed batch decryption and folder auto-decryption are implemented.
- Runtime password providers and no-password-table flows are implemented.
- JSON config validation and report output are implemented.
- Local brute-force throttling is enabled for CLI batch decryption.
- Argon2id KDF profiles are documented for HSE1 compatibility and future HSE2 self-describing containers.
- Third-stage hardening, modularization cleanup, and focused helper coverage are complete.
- Fourth-stage release readiness work is complete for version `0.2.0`.
- Windows executable release automation is available for version `0.2.1`.
- Windows double-click help behavior is fixed for version `0.2.2`.
- GUI release automation is available for version `0.3.0`.
- Chinese GUI text is available for version `0.3.1`.
- GUI function names now use clearer task-oriented Chinese labels.
- GUI quick-use mode is available for no-config one-click encryption and decryption.
- GUI quick-use mode supports dragging files or folders into the path field.
- GUI file encryption/decryption tabs include easy multi-file setup, bundled multi-file encryption, and per-file or per-folder-inner passwords.
- Windows removable-storage encryption is available for version `0.4.0` through a dedicated BitLocker To Go GUI tab.
- Windows DPAPI wrapper provider and standalone HSE2 experimental GUI are available for version `0.5.0`.
- HSE2 create/open CLI archive workflows are available.
- HSE2 header backup export/restore with metadata-assisted body-offset recovery is available.
- HSE2 create/open supports explicit Windows DPAPI mode from the CLI.
- Windows executable release automation now includes CLI, main GUI, and standalone HSE2 GUI executables.
