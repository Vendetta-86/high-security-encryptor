from pathlib import Path
from dataclasses import replace
from itertools import product
import json
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from high_security_encryptor.gui import (
    CONFIG_KIND_LABELS,
    GuiCommandResult,
    HELP_TEXT,
    HighSecurityEncryptorApp,
    QUICK_ACTION_LABELS,
    REPORT_FORMAT_LABELS,
    SECURITY_MODE_LABELS,
    START_MODULES,
    START_TASK_GROUPS,
    build_removable_action_summary,
    build_file_decryption_config_payload,
    build_file_decryption_config_plan,
    build_file_encryption_config_payload,
    build_file_encryption_config_plan,
    build_quick_action_plan,
    build_validation_result_guidance,
    build_batch_args,
    build_batch_preflight_plan,
    _batch_config_item_count,
    format_batch_preflight_plan,
    build_quick_task_guidance,
    format_quick_action_plan,
    format_job_snapshot_row,
    build_init_example_args,
    build_validate_config_args,
    choose_multi_file_workflow,
    config_uses_prompt_provider,
    describe_removable_device_status,
    describe_removable_encryption_gate,
    describe_removable_inventory_status,
    describe_removable_lock_gate,
    describe_removable_unlock_gate,
    format_size_bytes,
    get_gui_resource_base_dir,
    make_available_path,
    main,
    open_path_in_file_manager,
    run_quick_action,
    split_drop_paths,
)
from high_security_encryptor.job_controller import JobCancellationRequested, JobSnapshot, JobState
from high_security_encryptor.removable_bitlocker import (
    BitLockerActionResult,
    BitLockerOperationError,
    RemovableStorageDevice,
    RemovableStorageInventory,
)


class GuiTests(unittest.TestCase):
    def test_cli_failure_dialog_includes_actionable_error_details(self) -> None:
        app = SimpleNamespace(_append_log=Mock())
        result = GuiCommandResult(exit_code=2, stdout="", stderr="口令错误，归档验证失败。")

        with patch("high_security_encryptor.gui.messagebox.showerror") as showerror:
            HighSecurityEncryptorApp._show_cli_result(app, ["hse2-open"], result)

        showerror.assert_called_once()
        self.assertIn("退出码：2", showerror.call_args.args[1])
        self.assertIn("口令错误，归档验证失败。", showerror.call_args.args[1])

    def test_cli_failure_dialog_points_to_log_when_details_are_empty(self) -> None:
        app = SimpleNamespace(_append_log=Mock())
        result = GuiCommandResult(exit_code=1, stdout="", stderr="")

        with patch("high_security_encryptor.gui.messagebox.showerror") as showerror:
            HighSecurityEncryptorApp._show_cli_result(app, ["decrypt-batch"], result)

        self.assertIn("运行结果区的详细日志和失败项目", showerror.call_args.args[1])

    def test_cli_failure_dialog_truncates_unusually_long_error_output(self) -> None:
        app = SimpleNamespace(_append_log=Mock())
        result = GuiCommandResult(exit_code=1, stdout="", stderr="x" * 2000)

        with patch("high_security_encryptor.gui.messagebox.showerror") as showerror:
            HighSecurityEncryptorApp._show_cli_result(app, ["decrypt-batch"], result)

        message = showerror.call_args.args[1]
        self.assertLess(len(message), 1800)
        self.assertIn("详细信息已截断", message)

    def test_close_requests_cooperative_cancel_for_every_queued_job(self) -> None:
        controller = Mock()
        finish_close = Mock()
        app = SimpleNamespace(
            _is_busy=True,
            _active_job_id="active",
            _close_requested=False,
            _queue_job_ids=["active", "queued"],
            _job_controller=controller,
            _finish_close_when_idle=finish_close,
            after=Mock(),
            master=Mock(),
        )

        HighSecurityEncryptorApp._close_app(app)

        self.assertTrue(app._close_requested)
        controller.cancel.assert_has_calls([unittest.mock.call("active"), unittest.mock.call("queued")])
        self.assertEqual(controller.cancel.call_count, 2)
        app.after.assert_called_once_with(100, finish_close)
        controller.shutdown.assert_not_called()
        app.master.destroy.assert_not_called()

    def test_close_waits_for_active_job_terminal_state_before_destroying(self) -> None:
        running = JobSnapshot(
            job_id="active", title="快速加密", state=JobState.RUNNING, completed_items=0, total_items=1,
            current_item="source.txt", message="处理中", submitted_at=1.0, finished_at=None,
        )
        cancelled = replace(running, state=JobState.CANCELLED, message="已取消", finished_at=2.0)
        controller = Mock()
        controller.get.side_effect = [running, cancelled]
        after = Mock()
        master = Mock()
        finish_close = lambda: HighSecurityEncryptorApp._finish_close_when_idle(app)
        app = SimpleNamespace(
            _close_requested=True,
            _queue_job_ids=["active"],
            _job_controller=controller,
            _finish_close_when_idle=finish_close,
            after=after,
            master=master,
        )

        HighSecurityEncryptorApp._finish_close_when_idle(app)

        after.assert_called_once_with(100, finish_close)
        controller.shutdown.assert_not_called()
        master.destroy.assert_not_called()

        HighSecurityEncryptorApp._finish_close_when_idle(app)

        controller.shutdown.assert_called_once_with(wait=False)
        master.destroy.assert_called_once_with()

    def test_close_does_not_claim_unsafe_legacy_work_can_be_cancelled(self) -> None:
        app = SimpleNamespace(
            _is_busy=True,
            _active_job_id=None,
            _job_controller=Mock(),
            master=Mock(),
        )

        with patch("high_security_encryptor.gui.messagebox.showinfo") as showinfo:
            HighSecurityEncryptorApp._close_app(app)

        showinfo.assert_called_once()
        self.assertIn("安全取消点", showinfo.call_args.args[1])
        app._job_controller.shutdown.assert_not_called()
        app.master.destroy.assert_not_called()

    def test_batch_config_item_count_supports_file_batches_and_single_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "batch.json"
            config_path.write_text(json.dumps({"sources": ["a", "b"]}), encoding="utf-8")
            self.assertEqual(_batch_config_item_count(["encrypt-batch", "--config", str(config_path)]), 2)

            config_path.write_text(
                json.dumps({"sources": ["a", "b"], "package_as_bundle": True}),
                encoding="utf-8",
            )
            self.assertEqual(_batch_config_item_count(["encrypt-batch", "--config", str(config_path)]), 1)

            config_path.write_text(json.dumps({"encrypted_files": ["a.hse"]}), encoding="utf-8")
            self.assertEqual(_batch_config_item_count(["decrypt-batch", "--config", str(config_path)]), 1)

    def test_batch_cli_uses_job_queue_hooks_and_reports_command_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "batch.json"
            config_path.write_text(
                json.dumps({"sources": ["a.txt", "b.txt"], "output_dir": temp_dir}),
                encoding="utf-8",
            )
            controller = Mock()
            controller.submit.return_value = "job-1"
            app = SimpleNamespace(
                _is_busy=False,
                _queue_job_ids=[],
                _batch_job_sources={},
                _active_job_id=None,
                _queue_job_update=Mock(),
                _job_controller=controller,
                _append_log=Mock(),
                _refresh_job_history=Mock(),
                _refresh_queue_status=Mock(),
                _show_cli_result=Mock(),
                after=Mock(),
            )
            args = ["encrypt-batch", "--config", str(config_path)]

            with patch("high_security_encryptor.gui.messagebox.askokcancel", return_value=True):
                HighSecurityEncryptorApp._run_cli(app, args, queue_batch=True)

            self.assertTrue(app._is_busy)
            self.assertEqual(app._queue_job_ids, ["job-1"])
            self.assertEqual(app._batch_job_sources, {"job-1": ("encrypt-batch", str(config_path))})
            self.assertEqual(controller.submit.call_args.args[0], "批量加密")
            queued_operation = controller.submit.call_args.args[1]
            submit_kwargs = controller.submit.call_args.kwargs
            self.assertEqual(submit_kwargs["total_items"], 2)
            context = SimpleNamespace(
                report_progress=Mock(),
                report_item_completed=Mock(),
                report_item_failed=Mock(),
                check_cancelled=Mock(),
            )
            with patch("high_security_encryptor.gui.invoke_cli_command") as invoke:
                invoke.return_value = GuiCommandResult(exit_code=0, stdout="ok", stderr="")

                def exercise_hooks(_args: list[str]) -> GuiCommandResult:
                    from high_security_encryptor.batch_job_hooks import (
                        report_batch_checkpoint,
                        report_batch_completion,
                    )

                    report_batch_checkpoint(0, "a.txt")
                    report_batch_completion(1, "a.txt")
                    return GuiCommandResult(exit_code=0, stdout="ok", stderr="")

                invoke.side_effect = exercise_hooks
                message = queued_operation(context)

            self.assertEqual(message, "批量任务完成。")
            self.assertEqual(context.check_cancelled.call_count, 2)
            context.report_progress.assert_any_call(0, "a.txt")
            context.report_item_completed.assert_called_once_with(1, "a.txt")
            app.after.assert_called_once()

    def test_batch_cancelled_cli_result_does_not_schedule_failure_dialog(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "batch.json"
            config_path.write_text(json.dumps({"sources": ["a.txt"], "output_dir": temp_dir}), encoding="utf-8")
            controller = Mock()
            controller.submit.return_value = "job-1"
            app = SimpleNamespace(
                _is_busy=False, _queue_job_ids=[], _batch_job_sources={}, _active_job_id=None,
                _queue_job_update=Mock(), _job_controller=controller, _append_log=Mock(),
                _refresh_job_history=Mock(), _refresh_queue_status=Mock(),
                _show_cli_result=Mock(), after=Mock(),
            )
            with patch("high_security_encryptor.gui.messagebox.askokcancel", return_value=True):
                HighSecurityEncryptorApp._run_cli(app, ["encrypt-batch", "--config", str(config_path)], queue_batch=True)
            context = SimpleNamespace(
                report_progress=Mock(), report_item_completed=Mock(), report_item_failed=Mock(),
                check_cancelled=Mock(side_effect=JobCancellationRequested("cancelled")),
            )
            with patch("high_security_encryptor.gui.invoke_cli_command", return_value=GuiCommandResult(1, "", "cancelled")):
                with self.assertRaises(JobCancellationRequested):
                    controller.submit.call_args.args[1](context)
            app.after.assert_not_called()

    def test_batch_preflight_lists_outputs_and_blocks_existing_targets_without_showing_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            output_dir = root / "out"
            output_dir.mkdir()
            source = root / "secret-source.txt"
            source.write_text("payload", encoding="utf-8")
            conflict = output_dir / "secret-source.txt.hse"
            conflict.write_bytes(b"existing")
            config = root / "batch.json"
            config.write_text(json.dumps({
                "sources": [str(source)],
                "source_passwords": {str(source): "do-not-display-this"},
                "metadata_password": "also-secret",
                "output_dir": str(output_dir),
                "write_password_table": True,
            }), encoding="utf-8")

            plan = build_batch_preflight_plan(["encrypt-batch", "--config", str(config)])
            summary = format_batch_preflight_plan(plan)

            self.assertIn(conflict.resolve(), plan.conflicts)
            self.assertEqual(plan.estimated_input_bytes, 7)
            self.assertIn("batch_manifest.hsm", summary)
            self.assertIn("发现已存在", summary)
            self.assertNotIn("do-not-display-this", summary)
            self.assertNotIn("also-secret", summary)

    def test_batch_decryption_preflight_estimates_file_output_and_folder_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            output_dir = root / "out"
            output_dir.mkdir()
            plain = root / "note.txt.hse"
            folder = root / "photos.zip.hse"
            plain.write_bytes(b"cipher")
            folder.write_bytes(b"folder-cipher")
            config = root / "decrypt.json"
            config.write_text(json.dumps({
                "encrypted_files": [str(plain), str(folder)],
                "output_dir": str(output_dir),
            }), encoding="utf-8")

            plan = build_batch_preflight_plan(["decrypt-batch", "--config", str(config)])

            self.assertEqual(plan.estimated_input_bytes, plain.stat().st_size + folder.stat().st_size)
            self.assertIn((output_dir / "note.txt").resolve(), plan.output_paths)
            self.assertIn((output_dir / "photos").resolve(), plan.output_paths)
            self.assertFalse(plan.conflicts)

    def test_batch_preflight_conflict_prevents_queue_submission(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            output_dir = root / "out"
            output_dir.mkdir()
            source = root / "data.bin"
            source.write_bytes(b"data")
            (output_dir / "data.bin.hse").write_bytes(b"keep")
            config_path = root / "batch.json"
            config_path.write_text(json.dumps({
                "sources": [str(source)], "output_dir": str(output_dir),
            }), encoding="utf-8")
            controller = Mock()
            app = SimpleNamespace(
                _is_busy=False, _queue_job_ids=[], _active_job_id=None,
                _job_controller=controller, _append_log=Mock(),
            )

            with patch("high_security_encryptor.gui.messagebox.showerror") as showerror:
                HighSecurityEncryptorApp._run_cli(
                    app, ["encrypt-batch", "--config", str(config_path)], queue_batch=True
                )

            controller.submit.assert_not_called()
            showerror.assert_called_once()
            self.assertFalse(app._is_busy)

    def test_batch_preflight_marks_size_unknown_after_unmeasurable_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            output_dir = root / "out"
            source_dir = root / "folder"
            output_dir.mkdir()
            source_dir.mkdir()
            later_file = root / "later.bin"
            later_file.write_bytes(b"12345")
            config = root / "batch.json"
            config.write_text(json.dumps({
                "sources": [str(source_dir), str(later_file)],
                "output_dir": str(output_dir),
            }), encoding="utf-8")

            plan = build_batch_preflight_plan(["encrypt-batch", "--config", str(config)])

            self.assertIsNone(plan.estimated_input_bytes)

    def test_job_history_row_uses_human_state_and_item_progress(self) -> None:
        snapshot = JobSnapshot(
            job_id="job-1",
            title="快速加密",
            state=JobState.RUNNING,
            completed_items=2,
            total_items=5,
            current_item="report.txt",
            message="正在安全处理。",
            submitted_at=1.0,
            finished_at=None,
        )

        row = format_job_snapshot_row(snapshot)

        self.assertEqual(row, ("job-1", "快速加密", "进行中", "2/5", "report.txt"))

    def test_retry_restores_only_selected_failed_quick_source_without_password(self) -> None:
        action = Mock()
        source = Mock()
        password = Mock()
        confirmation = Mock()
        retry_button = Mock()
        app = SimpleNamespace(
            job_tree=SimpleNamespace(selection=lambda: ("failed-2",)),
            _failed_quick_sources={
                "failed-1": ("encrypt", "C:/private/first.hse"),
                "failed-2": ("decrypt", "C:/private/second.hse"),
            },
            quick_action=action,
            quick_source=source,
            quick_password=password,
            quick_password_confirm=confirmation,
            retry_job_button=retry_button,
            _select_main_tab=Mock(),
            quick_password_entry=Mock(),
            _append_log=Mock(),
        )

        HighSecurityEncryptorApp._prepare_quick_retry(app)

        action.set.assert_called_once_with(QUICK_ACTION_LABELS["decrypt"])
        source.set.assert_called_once_with("C:/private/second.hse")
        password.set.assert_called_once_with("")
        confirmation.set.assert_called_once_with("")
        self.assertEqual(app._failed_quick_sources, {"failed-1": ("encrypt", "C:/private/first.hse")})
        retry_button.configure.assert_called_once_with(state="disabled")

    def test_retry_selected_failed_batch_restores_config_for_manual_review(self) -> None:
        encrypt_config = Mock()
        select_tab = Mock()
        append_log = Mock()
        app = SimpleNamespace(
            job_tree=SimpleNamespace(selection=lambda: ("failed-batch",)),
            _failed_quick_sources={},
            _failed_batch_sources={"failed-batch": ("encrypt-batch", "C:/private/batch.json")},
            encrypt_config=encrypt_config,
            _select_main_tab=select_tab,
            job_detail=Mock(),
            job_status=Mock(),
            _append_log=append_log,
        )

        HighSecurityEncryptorApp._prepare_quick_retry(app)

        encrypt_config.set.assert_called_once_with("C:/private/batch.json")
        select_tab.assert_called_once_with("文件加密")
        self.assertIn("只保留尚未成功的输入", append_log.call_args.args[0])
        self.assertIn("全新输出计划", append_log.call_args.args[0])
        self.assertIn("尚未执行", app.job_detail.set.call_args.args[0])
        self.assertIn("batch.json", app.job_detail.set.call_args.args[0])
        self.assertIn("尚未执行", app.job_status.set.call_args.args[0])
        self.assertIn("重新预检并确认", app.job_status.set.call_args.args[0])
        self.assertEqual(
            app._failed_batch_sources,
            {"failed-batch": ("encrypt-batch", "C:/private/batch.json")},
        )

    def test_retry_selected_failed_decrypt_batch_restores_decrypt_tab(self) -> None:
        app = SimpleNamespace(
            job_tree=SimpleNamespace(selection=lambda: ("failed-batch",)),
            _failed_quick_sources={},
            _failed_batch_sources={"failed-batch": ("decrypt-batch", "C:/private/decrypt.json")},
            decrypt_config=Mock(),
            _select_main_tab=Mock(),
            job_detail=Mock(),
            job_status=Mock(),
            _append_log=Mock(),
        )

        HighSecurityEncryptorApp._prepare_quick_retry(app)

        app.decrypt_config.set.assert_called_once_with("C:/private/decrypt.json")
        app._select_main_tab.assert_called_once_with("文件解密")

    def test_partial_batch_job_retains_only_command_and_config_path_for_retry(self) -> None:
        snapshot = JobSnapshot(
            job_id="failed-batch",
            title="批量加密",
            state=JobState.PARTIAL,
            completed_items=1,
            total_items=2,
            current_item="second.txt",
            message="批量任务失败。",
            submitted_at=1.0,
            finished_at=2.0,
        )
        retry_button = Mock()
        app = SimpleNamespace(
            _queue_job_ids=["failed-batch"],
            _quick_job_sources={},
            _batch_job_sources={"failed-batch": ("decrypt-batch", "C:/private/decrypt.json")},
            _failed_batch_sources={},
            _active_job_id="failed-batch",
            _is_busy=True,
            retry_job_button=retry_button,
            _append_log=Mock(),
            _refresh_job_history=Mock(),
            _refresh_queue_status=Mock(),
        )

        HighSecurityEncryptorApp._show_queue_job_update(app, snapshot)

        self.assertEqual(app._failed_batch_sources, {"failed-batch": ("decrypt-batch", "C:/private/decrypt.json")})
        self.assertEqual(app._batch_job_sources, {})
        self.assertFalse(app._is_busy)
        retry_button.configure.assert_called_once_with(state="normal")
        self.assertIn("仅保留未成功输入", app._append_log.call_args.args[0])
        self.assertIn("已完成输出会保留", app._append_log.call_args.args[0])

    def test_start_page_lists_core_user_tasks(self) -> None:
        targets = {target for _, _, actions in START_TASK_GROUPS for target, _ in actions}
        self.assertTrue(
            {
                "quick_encrypt",
                "quick_decrypt",
                "encrypt_many",
                "decrypt_many",
                "validate",
                "examples",
                "removable",
                "help",
            }.issubset(targets)
        )
        self.assertIn("开始页以卡片展示", HELP_TEXT)

    def test_start_module_catalog_has_user_guidance_and_valid_actions(self) -> None:
        self.assertEqual(len(START_MODULES), 6)
        for module in START_MODULES:
            self.assertTrue(module.title)
            self.assertTrue(module.summary)
            self.assertTrue(module.difficulty)
            self.assertTrue(module.audience)
            self.assertTrue(module.prerequisites)
            self.assertTrue(module.caution)
            self.assertTrue(module.actions)
            self.assertTrue(all(target and label for target, label in module.actions))

    def test_start_page_routes_hse2_card_to_embedded_tool(self) -> None:
        app = SimpleNamespace(_open_hse2_experimental_gui=Mock())
        HighSecurityEncryptorApp._navigate_start_task(app, "hse2")
        app._open_hse2_experimental_gui.assert_called_once_with()

    def test_start_page_routes_single_file_tasks_to_the_expected_action(self) -> None:
        notebook = Mock()
        notebook.tabs.return_value = ["quick-tab"]
        notebook.tab.return_value = "快速使用"
        app = SimpleNamespace(
            quick_action=Mock(),
            main_notebook=notebook,
        )
        app._select_main_tab = lambda label: HighSecurityEncryptorApp._select_main_tab(app, label)

        HighSecurityEncryptorApp._navigate_start_task(app, "quick_decrypt")

        app.quick_action.set.assert_called_once_with(QUICK_ACTION_LABELS["decrypt"])
        notebook.select.assert_called_once_with("quick-tab")

    def test_start_page_routes_existing_multi_file_and_help_workflows(self) -> None:
        app = SimpleNamespace(
            _open_encrypt_multi_file_setup=Mock(),
            _open_decrypt_multi_file_setup=Mock(),
        )

        HighSecurityEncryptorApp._navigate_start_task(app, "encrypt_many")
        HighSecurityEncryptorApp._navigate_start_task(app, "decrypt_many")

        app._open_encrypt_multi_file_setup.assert_called_once_with()
        app._open_decrypt_multi_file_setup.assert_called_once_with()

    def test_start_page_routes_example_generation(self) -> None:
        notebook = Mock()
        notebook.tabs.return_value = ["examples-tab"]
        notebook.tab.return_value = "生成配置"
        app = SimpleNamespace(main_notebook=notebook)
        app._select_main_tab = lambda label: HighSecurityEncryptorApp._select_main_tab(app, label)

        HighSecurityEncryptorApp._navigate_start_task(app, "examples")

        notebook.select.assert_called_once_with("examples-tab")

    def test_start_page_rejects_unknown_task_keys(self) -> None:
        with self.assertRaises(ValueError):
            HighSecurityEncryptorApp._navigate_start_task(SimpleNamespace(), "unknown")

    def test_quick_task_guidance_explains_inputs_and_outputs(self) -> None:
        encrypt = build_quick_task_guidance("encrypt")
        decrypt = build_quick_task_guidance("decrypt")

        self.assertIn("主加密密码", encrypt)
        self.assertIn("来源旁边", encrypt)
        self.assertIn("不覆盖原文件", encrypt)
        self.assertIn("相同的主加密密码", decrypt)
        self.assertIn("新目录", decrypt)
        self.assertIn("不会被覆盖", decrypt)
        with self.assertRaises(ValueError):
            build_quick_task_guidance("unknown")

    def test_quick_action_plan_shows_non_overwriting_file_destination_and_space(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "notes.txt"
            source.write_bytes(b"example")

            plan = build_quick_action_plan("encrypt", source)
            summary = format_quick_action_plan(plan)

            self.assertEqual(plan.source_path, source)
            self.assertEqual(plan.output_path, source.with_name("notes.txt.hse"))
            self.assertEqual(plan.source_size_bytes, len(b"example"))
            self.assertIsNotNone(plan.available_bytes)
            self.assertIn("预计输出：", summary)
            self.assertIn("来源大小：7 B", summary)
            self.assertIn("不会覆盖来源", summary)

    def test_quick_action_plan_selects_new_destination_when_output_exists(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "notes.txt"
            source.write_bytes(b"example")
            source.with_name("notes.txt.hse").write_bytes(b"existing")

            plan = build_quick_action_plan("encrypt", source)

            self.assertEqual(plan.output_path, source.with_name("notes.txt (1).hse"))
            self.assertTrue(source.exists())

    def test_quick_action_plan_does_not_scan_folder_for_size(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "folder"
            source.mkdir()
            (source / "file.txt").write_bytes(b"example")

            plan = build_quick_action_plan("encrypt", source)
            summary = format_quick_action_plan(plan)

            self.assertIsNone(plan.source_size_bytes)
            self.assertIn("不统计总大小", summary)

    def test_cancelled_quick_preflight_does_not_start_worker(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "notes.txt"
            source.write_bytes(b"example")
            app = SimpleNamespace(
                _is_busy=False,
                quick_action=SimpleNamespace(get=lambda: QUICK_ACTION_LABELS["encrypt"]),
                quick_source=SimpleNamespace(get=lambda: str(source)),
                quick_password=SimpleNamespace(get=lambda: "secret"),
                quick_password_confirm=SimpleNamespace(get=lambda: "secret"),
                _append_log=Mock(),
            )
            with patch("high_security_encryptor.gui.messagebox.askyesno", return_value=False), patch(
                "high_security_encryptor.gui.threading.Thread"
            ) as thread:
                HighSecurityEncryptorApp._run_quick(app)

            thread.assert_not_called()
            app._append_log.assert_called_once_with("已取消；尚未开始处理文件。\n\n")

    def test_quick_guidance_refreshes_when_task_changes(self) -> None:
        label = Mock()
        app = SimpleNamespace(
            quick_action=SimpleNamespace(get=lambda: QUICK_ACTION_LABELS["decrypt"]),
            quick_guidance=label,
        )

        HighSecurityEncryptorApp._refresh_quick_guidance(app)

        label.configure.assert_called_once_with(text=build_quick_task_guidance("decrypt"))

    def test_beginner_guide_and_example_resources_exist_at_gui_resource_root(self) -> None:
        base_dir = get_gui_resource_base_dir()
        self.assertTrue((base_dir / "docs" / "beginner_gui_usage.md").is_file())
        self.assertTrue((base_dir / "docs" / "beginner" / "folder-practice.md").is_file())
        self.assertTrue((base_dir / "docs" / "beginner" / "config-practice.md").is_file())
        self.assertTrue((base_dir / "docs" / "beginner" / "password-practice.md").is_file())
        self.assertTrue((base_dir / "docs" / "beginner" / "glossary.md").is_file())
        self.assertTrue((base_dir / "examples" / "beginner_encrypt_config.json").is_file())
        self.assertTrue((base_dir / "examples" / "beginner_multi_file_encrypt_config.json").is_file())

    def test_beginner_resource_button_handlers_open_the_packaged_paths(self) -> None:
        base_dir = get_gui_resource_base_dir()
        expected_paths = [
            base_dir / "docs" / "beginner_gui_usage.md",
            base_dir / "examples",
            base_dir / "docs" / "beginner" / "glossary.md",
        ]
        with patch("high_security_encryptor.gui.open_path_in_file_manager") as open_resource:
            HighSecurityEncryptorApp._open_beginner_guide(None)
            HighSecurityEncryptorApp._open_beginner_examples(None)
            HighSecurityEncryptorApp._open_beginner_glossary(None)
        self.assertEqual([call.args[0] for call in open_resource.call_args_list], expected_paths)

    def test_resource_opener_uses_windows_file_association(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir)
            with patch("high_security_encryptor.gui.sys.platform", "win32"), patch(
                "high_security_encryptor.gui.os.startfile", create=True
            ) as startfile:
                open_path_in_file_manager(path)
            startfile.assert_called_once_with(path)

    def test_resource_opener_rejects_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            missing_path = Path(temp_dir) / "missing"
            with self.assertRaises(FileNotFoundError):
                open_path_in_file_manager(missing_path)

    def test_gui_smoke_test_does_not_open_window(self) -> None:
        """The GUI smoke path should validate imports without starting mainloop."""

        self.assertEqual(main(["--smoke-test"]), 0)

    def test_build_validate_config_args(self) -> None:
        """GUI validation controls should map to the existing CLI arguments."""

        args = build_validate_config_args(
            kind="decrypt",
            config_path="config.json",
            strict=True,
            report=True,
            report_format="text",
            output_path="report.txt",
            summary_only=True,
            exit_code_on_issues=True,
            warnings_as_errors=True,
        )

        self.assertEqual(
            args,
            [
                "validate-config",
                "--kind",
                "decrypt",
                "--config",
                "config.json",
                "--strict",
                "--report",
                "--format",
                "text",
                "--output",
                "report.txt",
                "--exit-code-on-issues",
                "--warnings-as-errors",
            ],
        )

    def test_validate_config_exit_options_force_report_details(self) -> None:
        """Exit-on-warning should request a full report so GUI can show advice."""

        args = build_validate_config_args(
            kind="encrypt",
            config_path="config.json",
            strict=False,
            report=False,
            report_format="json",
            output_path="",
            summary_only=True,
            exit_code_on_issues=False,
            warnings_as_errors=True,
        )

        self.assertEqual(
            args,
            [
                "validate-config",
                "--kind",
                "encrypt",
                "--config",
                "config.json",
                "--report",
                "--format",
                "json",
                "--exit-code-on-issues",
                "--warnings-as-errors",
            ],
        )

    def test_build_validation_result_guidance_includes_issue_suggestions(self) -> None:
        """Failed validation reports should be summarized in user-facing Chinese."""

        result = GuiCommandResult(
            exit_code=2,
            stdout=json.dumps(
                {
                    "issues": [
                        {
                            "code": "missing-template-runtime-passwords",
                            "severity": "error",
                            "message": "strict mode requires template runtime password mappings",
                            "suggestion": "Provide template_passwords_by_encrypted_name.",
                        },
                        {
                            "code": "top-level-password-table-enabled",
                            "severity": "warning",
                            "message": "top-level password table generation is enabled",
                            "suggestion": "Consider hardened mode.",
                        },
                    ]
                },
                ensure_ascii=False,
            ),
            stderr="",
        )

        guidance = build_validation_result_guidance(["validate-config"], result)

        self.assertIn("检查发现的问题和处理建议", guidance)
        self.assertIn("异常信息：strict mode requires template runtime password mappings", guidance)
        self.assertIn("解决建议：Provide template_passwords_by_encrypted_name.", guidance)
        self.assertIn("警告 top-level-password-table-enabled", guidance)

    def test_help_text_explains_gui_workflows(self) -> None:
        """The explanation tab should cover all GUI workflows."""

        self.assertIn("快速使用", HELP_TEXT)
        self.assertIn("检查配置", HELP_TEXT)
        self.assertIn("文件加密", HELP_TEXT)
        self.assertIn("文件解密", HELP_TEXT)
        self.assertIn("生成配置", HELP_TEXT)
        self.assertIn("folder-practice.md", HELP_TEXT)
        self.assertIn("config-practice.md", HELP_TEXT)
        self.assertIn("password-practice.md", HELP_TEXT)
        self.assertIn("glossary.md", HELP_TEXT)
        self.assertIn("出现警告后退出检查", HELP_TEXT)

    def test_help_text_mentions_removable_storage_encryption(self) -> None:
        """The help page should describe the dedicated removable-storage tab."""

        self.assertIn("移动存储加密", HELP_TEXT)
        self.assertIn("BitLocker To Go", HELP_TEXT)

    def test_removable_storage_helpers_produce_user_facing_labels(self) -> None:
        """The removable-storage tab should show concise device and action summaries."""

        device = RemovableStorageDevice(
            disk_number=7,
            mount_point="E:",
            friendly_name="USB SSD",
            bus_type="USB",
            partition_style="GPT",
            operational_status="Online",
            volume_label="WORK",
            file_system="NTFS",
            drive_type="Removable",
            health_status="Healthy",
            size_bytes=128000000000,
            free_bytes=64000000000,
            bitlocker_volume_status="EncryptionInProgress",
            bitlocker_protection_status="Off",
            bitlocker_lock_status="Unlocked",
            bitlocker_encryption_percentage=45,
            bitlocker_encryption_method="XtsAes256",
            auto_unlock_enabled=False,
        )
        inventory = RemovableStorageInventory(
            devices=(device,),
            is_admin=True,
            bitlocker_module_available=True,
            status_warning=None,
        )
        result = BitLockerActionResult(
            mount_point="E:",
            volume_status="EncryptionInProgress",
            protection_status="On",
            lock_status="Unlocked",
            encryption_percentage=45,
            encryption_method="XtsAes256",
            auto_unlock_enabled=False,
            recovery_file=Path("C:/Recovery/BitLockerRecovery-E-guid.txt"),
        )

        self.assertEqual(format_size_bytes(1024), "1.0 KB")
        self.assertEqual(describe_removable_device_status(device), "正在加密 45%")
        self.assertEqual(
            describe_removable_encryption_gate(device),
            "E: 正在进行 BitLocker 加密（45%），请勿重复启动；保持设备连接并刷新查看进度。",
        )
        fully_encrypted = replace(
            device,
            bitlocker_volume_status="FullyEncrypted",
            bitlocker_protection_status="On",
        )
        self.assertIn("已启用 BitLocker", describe_removable_encryption_gate(fully_encrypted) or "")
        fully_decrypted = replace(device, bitlocker_volume_status="FullyDecrypted", bitlocker_protection_status="Off")
        self.assertIsNone(describe_removable_encryption_gate(fully_decrypted))
        decrypting = replace(device, bitlocker_volume_status="DecryptionInProgress", bitlocker_protection_status="On")
        self.assertEqual(describe_removable_device_status(decrypting), "正在解密")
        self.assertIn("正在进行 BitLocker 解密", describe_removable_encryption_gate(decrypting) or "")
        fully_encrypted_protection_off = replace(
            device, bitlocker_volume_status="FullyEncrypted", bitlocker_protection_status="Off"
        )
        self.assertEqual(describe_removable_device_status(fully_encrypted_protection_off), "已加密（保护关闭）")
        self.assertIn(
            "保护状态为关闭",
            describe_removable_encryption_gate(fully_encrypted_protection_off) or "",
        )
        fully_encrypted_protection_unknown = replace(
            fully_encrypted_protection_off, bitlocker_protection_status="Unknown"
        )
        self.assertEqual(
            describe_removable_device_status(fully_encrypted_protection_unknown),
            "已加密（保护状态未知）",
        )
        self.assertIn(
            "保护状态未知",
            describe_removable_encryption_gate(fully_encrypted_protection_unknown) or "",
        )
        fully_decrypted_protection_unknown = replace(
            fully_decrypted, bitlocker_protection_status="Unknown"
        )
        self.assertEqual(
            describe_removable_device_status(fully_decrypted_protection_unknown),
            "未加密（保护状态未知）",
        )
        self.assertIn(
            "状态不一致",
            describe_removable_encryption_gate(fully_decrypted_protection_unknown) or "",
        )
        self.assertIn("已检测到 1 个可移动存储卷", describe_removable_inventory_status(inventory))
        summary = build_removable_action_summary("移动存储加密", result)
        self.assertIn("移动存储加密完成：E:", summary)
        self.assertIn(f"恢复信息：{Path('C:/Recovery/BitLockerRecovery-E-guid.txt')}", summary)

    def test_removable_encrypt_gate_reports_in_progress_without_starting_worker(self) -> None:
        device = RemovableStorageDevice(
            disk_number=7,
            mount_point="F:",
            friendly_name="USB",
            bus_type="USB",
            partition_style="GPT",
            operational_status="Online",
            volume_label="",
            file_system="FAT32",
            drive_type="Removable",
            health_status="Healthy",
            size_bytes=30_000_000_000,
            free_bytes=10_000_000_000,
            bitlocker_volume_status="EncryptionInProgress",
            bitlocker_protection_status="Off",
            bitlocker_lock_status="Unlocked",
            bitlocker_encryption_percentage=57,
            bitlocker_encryption_method="XtsAes256",
            auto_unlock_enabled=False,
        )
        status = Mock()
        log = Mock()
        after = Mock()
        app = SimpleNamespace(
            _selected_removable_device=lambda: device,
            removable_status_text=status,
            _append_log=log,
            after=after,
        )

        HighSecurityEncryptorApp._run_removable_encrypt(app)

        status.set.assert_called_once_with(
            "F: 正在进行 BitLocker 加密（57%），请勿重复启动；保持设备连接并刷新查看进度。"
        )
        log.assert_called_once()
        after.assert_called_once()

    def test_removable_encrypt_gate_blocks_unknown_or_missing_state(self) -> None:
        device = RemovableStorageDevice(
            disk_number=7,
            mount_point="F:",
            friendly_name="USB",
            bus_type="USB",
            partition_style="GPT",
            operational_status="Online",
            volume_label="",
            file_system="FAT32",
            drive_type="Removable",
            health_status="Healthy",
            size_bytes=30_000_000_000,
            free_bytes=10_000_000_000,
            bitlocker_volume_status="Unknown",
            bitlocker_protection_status="Unknown",
            bitlocker_lock_status="Unlocked",
            bitlocker_encryption_percentage=None,
            bitlocker_encryption_method=None,
            auto_unlock_enabled=None,
        )
        self.assertIn("无法确认", describe_removable_encryption_gate(device) or "")
        self.assertEqual(describe_removable_device_status(device), "未知")

        missing_state = replace(device, bitlocker_volume_status=None, bitlocker_protection_status=None)
        self.assertIn("无法确认", describe_removable_encryption_gate(missing_state) or "")

    def test_removable_encrypt_gate_blocks_decryption_conversion_without_start(self) -> None:
        device = RemovableStorageDevice(
            disk_number=7,
            mount_point="F:",
            friendly_name="USB",
            bus_type="USB",
            partition_style="GPT",
            operational_status="Online",
            volume_label="",
            file_system="FAT32",
            drive_type="Removable",
            health_status="Healthy",
            size_bytes=30_000_000_000,
            free_bytes=10_000_000_000,
            bitlocker_volume_status="DecryptionInProgress",
            bitlocker_protection_status="On",
            bitlocker_lock_status="Unlocked",
            bitlocker_encryption_percentage=42,
            bitlocker_encryption_method="XtsAes256",
            auto_unlock_enabled=False,
        )
        status = Mock()
        after = Mock()
        app = SimpleNamespace(
            _selected_removable_device=lambda: device,
            removable_status_text=status,
            _append_log=Mock(),
            after=after,
        )

        HighSecurityEncryptorApp._run_removable_encrypt(app)

        status.set.assert_called_once()
        self.assertIn("正在进行 BitLocker 解密", status.set.call_args.args[0])
        after.assert_called_once()

    def test_removable_unlock_and_lock_gates_cover_safe_states(self) -> None:
        device = RemovableStorageDevice(
            disk_number=7,
            mount_point="F:",
            friendly_name="USB",
            bus_type="USB",
            partition_style="GPT",
            operational_status="Online",
            volume_label="",
            file_system="FAT32",
            drive_type="Removable",
            health_status="Healthy",
            size_bytes=30_000_000_000,
            free_bytes=10_000_000_000,
            bitlocker_volume_status="FullyEncrypted",
            bitlocker_protection_status="On",
            bitlocker_lock_status="Unlocked",
            bitlocker_encryption_percentage=100,
            bitlocker_encryption_method="XtsAes256",
            auto_unlock_enabled=False,
        )

        self.assertIsNone(describe_removable_lock_gate(device))
        self.assertIn("已解锁", describe_removable_unlock_gate(device) or "")
        auto_unlock_enabled = replace(device, auto_unlock_enabled=True)
        self.assertIn("Disable-BitLockerAutoUnlock", describe_removable_lock_gate(auto_unlock_enabled) or "")

        locked_with_unknown_protection = replace(
            device,
            bitlocker_volume_status="Unknown",
            bitlocker_protection_status="Unknown",
            bitlocker_lock_status="Locked",
        )
        self.assertIsNone(describe_removable_unlock_gate(locked_with_unknown_protection))
        self.assertIn("已上锁", describe_removable_lock_gate(locked_with_unknown_protection) or "")

        unknown_unlocked = replace(locked_with_unknown_protection, bitlocker_lock_status="Unlocked")
        self.assertIn("无法确认", describe_removable_lock_gate(unknown_unlocked) or "")

        already_locked = replace(device, bitlocker_lock_status="Locked")
        self.assertIn("已上锁", describe_removable_lock_gate(already_locked) or "")

        transitioning = replace(
            device,
            bitlocker_volume_status="DecryptionInProgress",
            bitlocker_lock_status="Unlocked",
        )
        self.assertIn("转换", describe_removable_lock_gate(transitioning) or "")

        decrypted = replace(
            device,
            bitlocker_volume_status="FullyDecrypted",
            bitlocker_protection_status="Off",
        )
        self.assertIn("尚未启用", describe_removable_unlock_gate(decrypted) or "")
        self.assertIn("尚未启用", describe_removable_lock_gate(decrypted) or "")

    def test_removable_bitlocker_action_gates_cover_state_matrix(self) -> None:
        device = RemovableStorageDevice(
            disk_number=7,
            mount_point="F:",
            friendly_name="USB",
            bus_type="USB",
            partition_style="GPT",
            operational_status="Online",
            volume_label="",
            file_system="FAT32",
            drive_type="Removable",
            health_status="Healthy",
            size_bytes=30_000_000_000,
            free_bytes=10_000_000_000,
            bitlocker_volume_status=None,
            bitlocker_protection_status=None,
            bitlocker_lock_status=None,
            bitlocker_encryption_percentage=None,
            bitlocker_encryption_method=None,
            auto_unlock_enabled=None,
        )
        statuses = (
            "FullyDecrypted",
            "EncryptionInProgress",
            "FullyEncrypted",
            "DecryptionInProgress",
            "EncryptionPaused",
            "DecryptionPaused",
            "Unknown",
            None,
        )
        protections = ("On", "Off", "Unknown", None)
        lock_states = ("Locked", "Unlocked", "Unknown", None)

        for status, protection, lock_status in product(statuses, protections, lock_states):
            candidate = replace(
                device,
                bitlocker_volume_status=status,
                bitlocker_protection_status=protection,
                bitlocker_lock_status=lock_status,
            )
            with self.subTest(status=status, protection=protection, lock_status=lock_status):
                encryption_allowed = status == "FullyDecrypted" and protection == "Off"
                self.assertEqual(describe_removable_encryption_gate(candidate) is None, encryption_allowed)

                locking_allowed = (
                    status == "FullyEncrypted"
                    and protection == "On"
                    and lock_status != "Locked"
                )
                self.assertEqual(describe_removable_lock_gate(candidate) is None, locking_allowed)

                unlocking_allowed = status != "FullyDecrypted" and lock_status != "Unlocked"
                self.assertEqual(describe_removable_unlock_gate(candidate) is None, unlocking_allowed)

    @patch("high_security_encryptor.gui.threading.Thread")
    def test_removable_unlock_allows_locked_volume_with_unknown_protection(self, thread_mock) -> None:
        device = RemovableStorageDevice(
            disk_number=7,
            mount_point="F:",
            friendly_name="USB",
            bus_type="USB",
            partition_style="GPT",
            operational_status="Online",
            volume_label="",
            file_system="FAT32",
            drive_type="Removable",
            health_status="Healthy",
            size_bytes=30_000_000_000,
            free_bytes=10_000_000_000,
            bitlocker_volume_status="Unknown",
            bitlocker_protection_status="Unknown",
            bitlocker_lock_status="Locked",
            bitlocker_encryption_percentage=None,
            bitlocker_encryption_method="XtsAes256",
            auto_unlock_enabled=False,
        )
        app = SimpleNamespace(
            _selected_removable_device=lambda: device,
            removable_password=Mock(return_value="test-password"),
            removable_disable_auto_unlock=Mock(return_value=True),
            _is_busy=False,
            _append_log=Mock(),
            _show_input_error=Mock(),
            _execute_removable_unlock_worker=Mock(),
        )

        HighSecurityEncryptorApp._run_removable_unlock(app)

        app._show_input_error.assert_not_called()
        thread_mock.return_value.start.assert_called_once()
        self.assertTrue(app._is_busy)

    @patch("high_security_encryptor.gui.threading.Thread")
    def test_removable_unlock_blocks_explicitly_decrypted_volume(self, thread_mock) -> None:
        device = RemovableStorageDevice(
            disk_number=7,
            mount_point="F:",
            friendly_name="USB",
            bus_type="USB",
            partition_style="GPT",
            operational_status="Online",
            volume_label="",
            file_system="FAT32",
            drive_type="Removable",
            health_status="Healthy",
            size_bytes=30_000_000_000,
            free_bytes=10_000_000_000,
            bitlocker_volume_status="FullyDecrypted",
            bitlocker_protection_status="Off",
            bitlocker_lock_status="Unlocked",
            bitlocker_encryption_percentage=0,
            bitlocker_encryption_method="None",
            auto_unlock_enabled=False,
        )
        status = Mock()
        log = Mock()
        after = Mock()
        app = SimpleNamespace(
            _selected_removable_device=lambda: device,
            removable_password=Mock(return_value="test-password"),
            removable_status_text=status,
            _is_busy=False,
            _show_input_error=Mock(),
            _append_log=log,
            after=after,
            _refresh_removable_devices=Mock(),
        )

        HighSecurityEncryptorApp._run_removable_unlock(app)

        status.set.assert_called_once()
        self.assertIn("尚未启用 BitLocker", status.set.call_args.args[0])
        log.assert_called_once()
        after.assert_called_once()
        thread_mock.assert_not_called()

    @patch(
        "high_security_encryptor.gui.enable_removable_bitlocker",
        side_effect=BitLockerOperationError(
            "The drive F: already has BitLocker protection or an active conversion state."
        ),
    )
    def test_removable_encrypt_race_uses_informational_handler(self, _enable_mock) -> None:
        after = Mock()
        info_handler = Mock()
        app = SimpleNamespace(after=after, _handle_removable_encrypt_already_active=info_handler)

        HighSecurityEncryptorApp._execute_removable_encrypt_worker(
            app, "F:", "test-only", "C:/Recovery", "XtsAes256", False, True
        )

        callback = after.call_args.args
        self.assertEqual(callback[0], 0)
        self.assertEqual(callback[1], info_handler)
        self.assertEqual(callback[2], "F:")

    def test_make_available_path_keeps_existing_output(self) -> None:
        """Quick workflows should not overwrite existing files."""

        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.txt"
            target.write_text("existing", encoding="utf-8")

            self.assertEqual(make_available_path(target), Path(temp_dir) / "sample (1).txt")

    def test_split_drop_paths_handles_tkinterdnd_file_lists(self) -> None:
        """Drag-and-drop file payloads should preserve paths containing spaces."""

        self.assertEqual(
            split_drop_paths("{C:/temp/a file.txt} C:/temp/b.txt"),
            ["C:/temp/a file.txt", "C:/temp/b.txt"],
        )

    def test_choose_multi_file_workflow_keeps_quick_page_simple(self) -> None:
        """Multi-file quick entries should route to the later file tabs."""

        self.assertEqual(
            choose_multi_file_workflow(["C:/temp/a.txt", "C:/temp/b.txt"], "加密"),
            "encrypt",
        )
        self.assertEqual(
            choose_multi_file_workflow(["C:/temp/a.txt.hse", "C:/temp/b.txt.hse"], "加密"),
            "decrypt",
        )
        self.assertEqual(
            choose_multi_file_workflow(["C:/temp/a.txt.hse", "C:/temp/b.txt.hse"], "解密"),
            "decrypt",
        )

    def test_build_file_encryption_config_payload_supports_inner_passwords_and_sidecar_paths(self) -> None:
        """The file-encryption multi-file setup should generate full batch configs."""

        plan = build_file_encryption_config_plan(
            sources_text="C:/docs\nC:/plain.txt\n",
            default_password="default-pass",
            metadata_password="",
            output_dir="D:/encrypted",
            security_mode=SECURITY_MODE_LABELS["compatible"],
            source_passwords_text="C:/plain.txt=file-pass",
            folder_inner_passwords_text="C:/docs|private/secret.txt|inner-pass",
            bundle_output_path="D:/encrypted/bundle.zip.hse",
            manifest_output_path="E:/sidecars/manifest.hsm",
            password_table_output_path="E:/sidecars/passwords.hsm",
            template_output_path="E:/sidecars/template.hsm",
        )
        payload = plan.payload

        self.assertTrue(payload["package_as_bundle"])
        self.assertEqual(payload["metadata_password"], {"type": "env", "name": "HSE_GUI_METADATA_PASSWORD"})
        self.assertEqual(payload["bundle_output_path"], "D:/encrypted/bundle.zip.hse")
        self.assertEqual(payload["source_passwords"]["C:/docs"], {"type": "env", "name": "HSE_GUI_SOURCE_PASSWORD_1"})
        self.assertEqual(
            payload["source_passwords"]["C:/plain.txt"],
            {"type": "env", "name": "HSE_GUI_SOURCE_PASSWORD_2"},
        )
        self.assertEqual(payload["individually_encrypted_files_by_folder"], {"C:/docs": ["private/secret.txt"]})
        self.assertEqual(
            payload["folder_inner_passwords"],
            {"C:/docs": {"private/secret.txt": {"type": "env", "name": "HSE_GUI_FOLDER_INNER_PASSWORD_1_1"}}},
        )
        self.assertEqual(payload["password_table_output_path"], "E:/sidecars/passwords.hsm")
        self.assertEqual(plan.runtime_env["HSE_GUI_METADATA_PASSWORD"], "default-pass")
        self.assertEqual(plan.runtime_env["HSE_GUI_SOURCE_PASSWORD_1"], "default-pass")
        self.assertEqual(plan.runtime_env["HSE_GUI_SOURCE_PASSWORD_2"], "file-pass")
        self.assertEqual(plan.runtime_env["HSE_GUI_FOLDER_INNER_PASSWORD_1_1"], "inner-pass")

    def test_build_file_encryption_config_payload_keeps_single_folder_as_folder_encryption(self) -> None:
        """A single folder from quick-use should not be forced into multi-file bundle mode."""

        payload = build_file_encryption_config_payload(
            sources_text="C:/docs\n",
            default_password="main-pass",
            metadata_password="",
            output_dir="D:/encrypted",
            security_mode=SECURITY_MODE_LABELS["compatible"],
            folder_inner_passwords_text="C:/docs|private/secret.txt|inner-pass",
            bundle_output_path="D:/encrypted/bundle.zip.hse",
        )

        self.assertFalse(payload["package_as_bundle"])
        self.assertNotIn("bundle_output_path", payload)
        self.assertEqual(payload["metadata_password"], {"type": "env", "name": "HSE_GUI_METADATA_PASSWORD"})

    def test_build_file_decryption_config_payload_accepts_manual_password_table_path(self) -> None:
        """The file-decryption multi-file setup should allow sidecars from different directories."""

        plan = build_file_decryption_config_plan(
            encrypted_files_text="D:/encrypted/a.txt.hse\n",
            manifest_path="E:/sidecars/manifest.hsm",
            password_table_path="F:/passwords/passwords.hsm",
            template_path="G:/templates/template.hsm",
            metadata_password="meta-pass",
            output_dir="D:/restored",
            security_mode=SECURITY_MODE_LABELS["compatible"],
        )
        payload = plan.payload

        self.assertEqual(payload["password_table_path"], "F:/passwords/passwords.hsm")
        self.assertEqual(payload["manifest_path"], "E:/sidecars/manifest.hsm")
        self.assertEqual(payload["metadata_password"], {"type": "env", "name": "HSE_GUI_METADATA_PASSWORD"})
        self.assertEqual(plan.runtime_env["HSE_GUI_METADATA_PASSWORD"], "meta-pass")

    def test_run_quick_action_encrypts_and_decrypts_file_without_config(self) -> None:
        """The one-click file path should work without JSON configs."""

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_root = Path(temp_dir)
            source = temp_root / "sample.txt"
            source.write_text("secret", encoding="utf-8")

            encrypted = run_quick_action("encrypt", source, "password")
            decrypted = run_quick_action("decrypt", encrypted.output_path, "password")

            self.assertTrue(encrypted.output_path.name.endswith(".hse"))
            self.assertEqual(source.read_text(encoding="utf-8"), "secret")
            self.assertEqual(decrypted.output_path.name, "sample (1).txt")
            self.assertEqual(decrypted.output_path.read_text(encoding="utf-8"), "secret")

    def test_quick_file_commit_race_preserves_competing_target(self) -> None:
        """A target appearing after preflight must survive either quick file action."""

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "sample.txt"
            source.write_bytes(b"disposable sample")
            encrypted = run_quick_action("encrypt", source, "test password").output_path

            for action, input_path, target, final_check in (
                ("encrypt", source, root / "new.hse", 3),
                ("decrypt", encrypted, root / "restored.txt", 2),
            ):
                with self.subTest(action=action):
                    checks = 0

                    def competing_writer() -> None:
                        nonlocal checks
                        checks += 1
                        if checks == final_check:
                            target.write_bytes(b"other writer")

                    with self.assertRaises(FileExistsError):
                        run_quick_action(
                            action, input_path, "test password",
                            cancel_check=competing_writer,
                            planned_output_path=target,
                        )

                    self.assertEqual(checks, final_check)
                    self.assertEqual(target.read_bytes(), b"other writer")
                    self.assertEqual(list(root.glob(f".{target.name}.*.tmp")), [])
                    self.assertEqual(source.read_bytes(), b"disposable sample")

    def test_run_quick_action_encrypts_and_decrypts_folder_without_config(self) -> None:
        """The one-click folder path should create and restore a .zip.hse package."""

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_root = Path(temp_dir)
            folder = temp_root / "docs"
            folder.mkdir()
            (folder / "note.txt").write_text("secret", encoding="utf-8")

            encrypted = run_quick_action("encrypt", folder, "password")
            decrypted = run_quick_action("decrypt", encrypted.output_path, "password")

            self.assertEqual(encrypted.output_path.name, "docs.zip.hse")
            self.assertEqual(decrypted.output_path.name, "docs")
            self.assertEqual((decrypted.output_path / "note.txt").read_text(encoding="utf-8"), "secret")

    def test_build_validate_config_args_accepts_friendly_labels(self) -> None:
        """Chinese GUI labels should still map to the stable CLI arguments."""

        args = build_validate_config_args(
            kind=CONFIG_KIND_LABELS["decrypt"],
            config_path="config.json",
            strict=False,
            report=True,
            report_format=REPORT_FORMAT_LABELS["text"],
            output_path="",
            summary_only=False,
            exit_code_on_issues=False,
            warnings_as_errors=False,
        )

        self.assertEqual(
            args,
            [
                "validate-config",
                "--kind",
                "decrypt",
                "--config",
                "config.json",
                "--report",
                "--format",
                "text",
            ],
        )

    def test_build_batch_args(self) -> None:
        """Batch GUI actions should preserve the CLI command contract."""

        self.assertEqual(
            build_batch_args(command="encrypt-batch", config_path="encrypt.json"),
            ["encrypt-batch", "--config", "encrypt.json"],
        )

    def test_build_init_example_args(self) -> None:
        """Example generation controls should map to init-example."""

        self.assertEqual(
            build_init_example_args(
                mode="no-password-tables",
                kind="decrypt",
                output_path="decrypt.json",
            ),
            [
                "init-example",
                "--mode",
                "no-password-tables",
                "--kind",
                "decrypt",
                "--output",
                "decrypt.json",
            ],
        )

    def test_build_init_example_args_accepts_friendly_labels(self) -> None:
        """Example generation should accept the labels shown in the GUI."""

        self.assertEqual(
            build_init_example_args(
                mode=SECURITY_MODE_LABELS["no-password-tables"],
                kind=CONFIG_KIND_LABELS["decrypt"],
                output_path="decrypt.json",
            ),
            [
                "init-example",
                "--mode",
                "no-password-tables",
                "--kind",
                "decrypt",
                "--output",
                "decrypt.json",
            ],
        )

    def test_gui_input_errors_are_chinese(self) -> None:
        """GUI input validation messages should be user-facing Chinese text."""

        with self.assertRaisesRegex(ValueError, "请选择配置文件"):
            build_batch_args(command="encrypt-batch", config_path="")

    def test_config_uses_prompt_provider_finds_nested_provider(self) -> None:
        """GUI should detect prompt providers before launching batch workflows."""

        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "metadata_password": {"type": "env", "name": "META"},
                        "template_passwords_by_encrypted_name": {
                            "file.hse": {"type": "prompt", "prompt": "Password: "}
                        },
                    }
                ),
                encoding="utf-8",
            )

            self.assertTrue(config_uses_prompt_provider(str(config_path)))

    def test_config_uses_prompt_provider_allows_non_prompt_sources(self) -> None:
        """Non-interactive password providers should be accepted by the GUI."""

        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "metadata_password": {"type": "env", "name": "META"},
                        "source_passwords": {
                            "file.txt": {"type": "file", "path": "secret.txt"}
                        },
                    }
                ),
                encoding="utf-8",
            )

            self.assertFalse(config_uses_prompt_provider(str(config_path)))


if __name__ == "__main__":
    unittest.main()
