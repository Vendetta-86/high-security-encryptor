from __future__ import annotations

from pathlib import Path
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
HELPER_NAME = "high-security-encryptor-hse2-archive-validate"


class WindowsExeWorkflowContractTests(unittest.TestCase):
    def test_archive_validation_helper_alias_is_smoke_tested_in_the_single_executable(self) -> None:
        workflow = (REPO_ROOT / ".github" / "workflows" / "windows-exe.yml").read_text(encoding="utf-8")
        documentation = (REPO_ROOT / "docs" / "windows_exe.md").read_text(encoding="utf-8")
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        unified_entry = (REPO_ROOT / "src" / "high_security_encryptor" / "unified_entry.py").read_text(encoding="utf-8")

        self.assertIn('"hse2-archive-validate": hse2_archive_validate_main', unified_entry)
        self.assertIn('& $exe hse2-archive-validate --help', workflow)
        self.assertIn('"high-security-encryptor.exe"', workflow)
        self.assertIn('hse2-archive-validate --help', documentation)
        self.assertIn(f"{HELPER_NAME} =", pyproject)

    def test_release_upload_requires_explicit_dispatch_on_matching_tag(self) -> None:
        workflow = (REPO_ROOT / ".github" / "workflows" / "windows-exe.yml").read_text(encoding="utf-8")
        build_job, downstream_jobs = workflow.split("\n  verify_artifact:\n", maxsplit=1)
        verify_job, publish_job = downstream_jobs.split("\n  publish:\n", maxsplit=1)

        self.assertIn("contents: read", workflow)
        self.assertIn("type: boolean\n        default: false", workflow)
        self.assertIn("^[0-9A-Za-z][0-9A-Za-z._-]*$", build_job)
        self.assertNotIn("gh release", build_job)
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.publish_release", publish_job)
        self.assertIn("contents: write", publish_job)
        self.assertIn('"$GITHUB_REF_TYPE" != "tag" || "$RELEASE_TAG" != "$GITHUB_REF_NAME"', publish_job)
        self.assertIn("name: Check out release notes from the selected tag", publish_job)
        self.assertIn("actions/checkout@v7", publish_job)
        self.assertIn("ref: ${{ github.ref }}", publish_job)
        self.assertIn("actions/download-artifact@v8", verify_job)
        self.assertIn("needs: [build, verify_artifact]", publish_job)
        self.assertIn("name: Download build artifact for release upload", publish_job)
        self.assertLess(
            publish_job.index("name: Download build artifact for release upload"),
            publish_job.index("name: Upload release asset"),
        )
        self.assertIn('test -s "dist/$ASSET_NAME"', verify_job)
        self.assertIn('unzip -t "dist/$ASSET_NAME"', verify_job)
        self.assertIn('unzip -Z1 "dist/$ASSET_NAME"', verify_job)
        self.assertIn('"docs/beginner/README.md"', verify_job)
        self.assertIn('"docs/beginner/glossary.md"', verify_job)
        self.assertIn('"docs/beginner/first-run.md"', verify_job)
        self.assertIn('"docs/beginner_gui_usage.md"', verify_job)
        self.assertIn('"docs/progress/20261103-hse2-roadmap-3.0-phase3-feature-inventory.md"', verify_job)
        self.assertIn('release_notes="docs/releases/$RELEASE_TAG.md"', publish_job)
        self.assertIn('[[ "$RELEASE_TAG" =~ -(alpha|beta|rc)([.-]|$) ]]', publish_job)
        self.assertEqual(publish_job.count('"${release_flags[@]}"'), 2)
        self.assertIn("release_flags+=(--prerelease)", publish_job)
        self.assertIn('--notes-file "$release_notes"', publish_job)

    def test_workflow_actions_use_node24_compatible_majors(self) -> None:
        workflows = "\n".join(
            path.read_text(encoding="utf-8")
            for path in (REPO_ROOT / ".github" / "workflows").glob("*.yml")
        )
        for action in (
            "actions/checkout@v7",
            "actions/setup-python@v7",
            "actions/upload-artifact@v7",
            "actions/download-artifact@v8",
        ):
            with self.subTest(action=action):
                self.assertIn(action, workflows)

    def test_release_smokes_unified_gui_cli_and_v4_workflows_without_publishing(self) -> None:
        workflow = (REPO_ROOT / ".github" / "workflows" / "windows-exe.yml").read_text(encoding="utf-8")
        build_job = workflow.split("\n  publish:\n", maxsplit=1)[0]

        for command in ("v4-create", "v4-open", "v4-replace"):
            self.assertIn(f"hse2 {command} --help", build_job)
        self.assertIn("& $exe --smoke-test", build_job)
        self.assertIn("exactly one packaged executable", build_job)
        self.assertIn("Packaged v4-create smoke failed", build_job)
        self.assertIn("Packaged v4-replace smoke failed", build_job)
        self.assertIn("secondary-restored", build_job)
        self.assertIn("--passwords-stdin", build_job)
        self.assertIn("--password-stdin", build_job)
        self.assertIn("peer-restored-after-update", build_job)

    def test_release_includes_beginner_resources_opened_by_main_gui(self) -> None:
        workflow = (REPO_ROOT / ".github" / "workflows" / "windows-exe.yml").read_text(encoding="utf-8")
        self.assertIn('Copy-Item "docs\\*" "$staging\\docs" -Recurse', workflow)
        self.assertTrue((REPO_ROOT / "docs" / "beginner_gui_usage.md").is_file())
        for resource in (
            'Copy-Item "examples\\beginner_encrypt_config.json"',
            'Copy-Item "examples\\beginner_multi_file_encrypt_config.json"',
        ):
            with self.subTest(resource=resource):
                self.assertIn(resource, workflow)


if __name__ == "__main__":
    unittest.main()
