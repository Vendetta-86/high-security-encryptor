from pathlib import Path
import re
import unittest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
README_PATH = PROJECT_ROOT / "README.md"


class DocumentationTests(unittest.TestCase):
    def test_gui_guide_describes_safe_retry_for_failed_and_partial_jobs(self) -> None:
        guide = (PROJECT_ROOT / "docs" / "beginner_gui_usage.md").read_text(encoding="utf-8")

        self.assertIn("准备重试选中作业", guide)
        self.assertIn("只保留尚未成功的输入", guide)
        self.assertIn("不会自动再次运行失败批次", guide)
        self.assertIn("已经生成的成功输出会保留", guide)

    def test_readme_links_to_existing_docs(self) -> None:
        """README links to local docs should not go stale."""

        readme_text = README_PATH.read_text(encoding="utf-8")
        local_doc_links = re.findall(r"\]\((docs/[^)]+)\)", readme_text)

        self.assertIn("docs/security_model.md", local_doc_links)
        self.assertIn("docs/operations.md", local_doc_links)
        for link in local_doc_links:
            self.assertTrue((PROJECT_ROOT / link).is_file(), link)

    def test_beginner_index_links_to_existing_files(self) -> None:
        """Every local link in the beginner index must resolve in the checkout."""

        index_path = PROJECT_ROOT / "docs" / "beginner" / "README.md"
        index_text = index_path.read_text(encoding="utf-8")
        links = re.findall(r"\]\(([^)]+)\)", index_text)

        self.assertGreater(len(links), 20)
        for link in links:
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", link):
                continue
            target = (index_path.parent / link.split("#", maxsplit=1)[0]).resolve()
            self.assertTrue(target.is_file(), f"{link} -> {target}")

    def test_cross_account_and_device_dpapi_scope_is_explicitly_deferred(self) -> None:
        index = (PROJECT_ROOT / "docs" / "beginner" / "README.md").read_text(encoding="utf-8")
        scope_guide = (PROJECT_ROOT / "docs" / "beginner" / "dpapi-local-machine-practice.md").read_text(
            encoding="utf-8"
        )

        self.assertIn("跨账户或跨设备 DPAPI", index)
        self.assertIn("local_machine", scope_guide)
        self.assertIn("实操暂缓", scope_guide)
        self.assertIn("当前不要执行", scope_guide)


if __name__ == "__main__":
    unittest.main()
