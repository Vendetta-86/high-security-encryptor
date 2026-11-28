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


if __name__ == "__main__":
    unittest.main()
