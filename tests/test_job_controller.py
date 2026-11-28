from __future__ import annotations

import threading
import unittest

from high_security_encryptor.job_controller import JobController, JobState


class JobControllerTests(unittest.TestCase):
    def test_item_results_are_basename_only_and_bounded(self) -> None:
        controller = JobController()
        try:
            job_id = controller.submit(
                "batch",
                lambda context: [
                    context.report_item_completed(index, rf"C:\private\item-{index}.bin")
                    for index in range(1, 36)
                ]
                and "done",
                total_items=35,
            )
            result = controller.wait_for_terminal(job_id, timeout=5)
            self.assertEqual(result.state, JobState.SUCCEEDED)
            self.assertEqual(len(result.item_results), 30)
            self.assertEqual(result.item_results[0].name, "item-6.bin")
            self.assertEqual(result.item_results[-1].name, "item-35.bin")
            self.assertTrue(all(item.state == "已完成" for item in result.item_results))
            self.assertNotIn("private", repr(result.item_results))
        finally:
            controller.shutdown()

    def test_failed_item_result_keeps_only_basename_and_error_class(self) -> None:
        controller = JobController()

        def fail_item(context) -> None:
            context.report_item_failed(r"C:\private\source.txt", "FileNotFoundError")
            raise FileNotFoundError("secret path details")

        try:
            job_id = controller.submit("batch", fail_item)
            result = controller.wait_for_terminal(job_id, timeout=5)
            self.assertEqual(result.state, JobState.FAILED)
            self.assertEqual(result.item_results[0].name, "source.txt")
            self.assertEqual(result.item_results[0].state, "失败（FileNotFoundError）")
            self.assertNotIn("private", repr(result.item_results))
            self.assertNotIn("secret path details", result.message)
        finally:
            controller.shutdown()

    def test_runs_jobs_serially_and_keeps_progress_snapshots_in_memory(self) -> None:
        controller = JobController()
        order: list[str] = []
        try:
            first = controller.submit(
                "first",
                lambda context: (order.append("first"), context.report_progress(1, r"C:\private\name.bin"), "done")[2],
                total_items=1,
            )
            second = controller.submit("second", lambda _context: (order.append("second"), "done")[1])
            first_result = controller.wait_for_terminal(first, timeout=5)
            second_result = controller.wait_for_terminal(second, timeout=5)

            self.assertEqual(first_result.state, JobState.SUCCEEDED)
            self.assertEqual(first_result.current_item, "name.bin")
            self.assertEqual(first_result.progress_percent, 100)
            self.assertEqual(second_result.state, JobState.SUCCEEDED)
            self.assertEqual(order, ["first", "second"])
        finally:
            controller.shutdown()

    def test_cancel_queued_job_never_runs_operation(self) -> None:
        controller = JobController()
        gate = threading.Event()
        try:
            active = controller.submit("active", lambda _context: (gate.wait(2), "done")[1])
            self.assertTrue(controller.get(active))
            # Hold the first job until the worker has entered it.
            for _ in range(100):
                snapshot = controller.get(active)
                if snapshot and snapshot.state == JobState.RUNNING:
                    break
                threading.Event().wait(0.01)
            ran: list[bool] = []
            queued = controller.submit("queued", lambda _context: (ran.append(True), "done")[1])
            self.assertTrue(controller.cancel(queued))
            result = controller.wait_for_terminal(queued, timeout=5)
            self.assertEqual(result.state, JobState.CANCELLED)
            self.assertEqual(ran, [])
            gate.set()
            self.assertEqual(controller.wait_for_terminal(active, timeout=5).state, JobState.SUCCEEDED)
        finally:
            gate.set()
            controller.shutdown()

    def test_cooperative_cancel_and_partial_result(self) -> None:
        controller = JobController()
        entered = threading.Event()
        continue_work = threading.Event()

        def operation(context):
            context.report_progress(1, "done.bin")
            entered.set()
            continue_work.wait(5)
            context.check_cancelled()

        try:
            job_id = controller.submit("cancel me", operation, total_items=2)
            self.assertTrue(entered.wait(5))
            self.assertTrue(controller.cancel(job_id))
            continue_work.set()
            result = controller.wait_for_terminal(job_id, timeout=5)
            self.assertEqual(result.state, JobState.PARTIAL)
            self.assertEqual(result.completed_items, 1)
        finally:
            continue_work.set()
            controller.shutdown()

    def test_failure_is_terminal_and_listener_failure_does_not_break_worker(self) -> None:
        controller = JobController()

        def broken_listener(_snapshot) -> None:
            raise RuntimeError("view closed")

        try:
            job_id = controller.submit(
                "broken operation",
                lambda _context: (_ for _ in ()).throw(ValueError("private error text")),
                listener=broken_listener,
            )
            result = controller.wait_for_terminal(job_id, timeout=5)
            self.assertEqual(result.state, JobState.FAILED)
            self.assertIn("ValueError", result.message)
            self.assertNotIn("private error text", result.message)
        finally:
            controller.shutdown()

    def test_terminal_history_is_bounded_without_evicting_active_job(self) -> None:
        controller = JobController(history_limit=2)
        entered = threading.Event()
        release = threading.Event()
        try:
            active = controller.submit("active", lambda _context: (entered.set(), release.wait(5), "done")[2])
            self.assertTrue(entered.wait(5))
            completed = [controller.submit(f"done-{index}", lambda _context: "done") for index in range(3)]
            self.assertIsNotNone(controller.get(active))
            release.set()
            self.assertEqual(controller.wait_for_terminal(completed[-1], timeout=5).state, JobState.SUCCEEDED)
            snapshots = controller.list_snapshots()
            self.assertLessEqual(len(snapshots), 2)
            self.assertEqual([snapshot.title for snapshot in snapshots], ["done-1", "done-2"])
        finally:
            release.set()
            controller.shutdown()


if __name__ == "__main__":
    unittest.main()
