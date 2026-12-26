import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mcprush_release as m


def tool(name, **fields):
    return {"name": name, "description": "Read a fixture", "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": True}, **fields}


def release(number, **fields):
    return {"id": number, "published_at": f"2026-01-{number:02}T00:00:00Z",
            "draft": False, "prerelease": False, "tag_name": f"v1.0.{number}",
            "assets": [], "body": "Original notes", **fields}


class CatalogTests(unittest.TestCase):
    @patch.object(m.time, "sleep")
    @patch.object(m, "api")
    def test_wait_for_verification_of_release_commit(self, api, sleep):
        run = {"path": ".github/workflows/publish.yml", "head_sha": "tagged",
               "conclusion": "success", "status": "completed"}
        api.side_effect = [
            {"workflow_runs": [dict(run, head_sha="different"), dict(run, path="other.yml")]},
            {"workflow_runs": [run]},
        ]
        m.wait_for_verification("tagged")
        sleep.assert_called_once_with(30)
        api.side_effect = [{"workflow_runs": [dict(run, conclusion="failure")]}] * 2
        with self.assertRaisesRegex(RuntimeError, "No successful CI"):
            m.wait_for_verification("tagged")

    def test_compare_every_definition_field_by_name(self):
        old = [tool(n) for n in ("removed", "schema", "description", "reach", "same")]
        new = [tool("same"), tool("new"), tool("schema", inputSchema={"required": ["id"]}),
               tool("description", description="Updated"), tool("reach", annotations={})]
        report = m.summary(m.catalog(new), release(1), m.catalog(old))
        self.assertIn("Manual MCPRush update required", report)
        self.assertIn("Added (1) — `new`", report)
        self.assertIn("Removed (1) — `removed`", report)
        self.assertIn("Changed (3) — `description`, `reach`, `schema`", report)

    def test_order_does_not_change_the_catalog(self):
        old = [tool("a"), tool("b")]
        current = [dict(reversed(list(t.items()))) for t in reversed(old)]
        report = m.summary(m.catalog(current), release(1), m.catalog(old))
        self.assertIn("No manual MCPRush update required", report)

    def test_missing_baseline_needs_review(self):
        self.assertIn("Manual review required", m.summary(m.catalog([tool("a")]), None, None))
        self.assertIsNone(m.baseline(release(1)))

    def test_reject_incomplete_or_duplicate_tools(self):
        for tools in ([], {}, [{"name": "a"}], [tool("a"), tool("a")]):
            with self.assertRaises(ValueError):
                m.catalog(tools)

    def test_previous_stable_uses_publication_date_across_pages(self):
        pages = [[release(6), release(5), release(4, prerelease=True)],
                 [release(1), release(3, draft=True, published_at=None), release(2)]]
        self.assertEqual(m.previous_stable(release(5), pages), release(2))
        self.assertIsNone(m.previous_stable(release(1), pages))

    def test_preserve_notes_and_reject_broken_markers(self):
        body = m.update_notes("Overview", "old") + "\nFooter"
        self.assertEqual(m.update_notes(body, "new"), body.replace("old", "new"))
        with self.assertRaises(ValueError):
            m.update_notes("Overview" + m.START, "new")


class PublishTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.summary = Path(directory.name) / "summary"
        self.enterContext(patch.dict(os.environ, GITHUB_REPOSITORY="example/repo",
                                     GITHUB_SHA="commit", GITHUB_STEP_SUMMARY=str(self.summary)))
        self.api = self.enterContext(patch.object(m, "api"))
        self.verify = self.enterContext(patch.object(m, "wait_for_verification"))
        self.upload = self.enterContext(patch.object(m.subprocess, "run"))
        self.current = release(2)
        self.tools = [tool("a")]

    def test_first_upload_uses_default_array_and_preserves_fresh_notes(self):
        previous = release(1, tag_name="v5.0.1")
        self.api.side_effect = [self.current, {"sha": "commit"}, [[previous]],
                                {"tools": self.tools}, release(2, body="Edited notes"), {}]

        def check_upload(command, check):
            self.assertTrue(check)
            self.assertEqual(command[:-1], ["gh", "release", "upload", "--repo", "example/repo",
                                            "--", "v1.0.2"])
            file = Path(command[-1])
            self.assertEqual(file.name, "mcprush-tools.json")
            self.assertEqual(json.loads(file.read_bytes()), self.tools)

        self.upload.side_effect = check_upload
        m.publish(self.current, self.tools)
        self.verify.assert_called_once_with("commit")
        self.upload.assert_called_once()
        report = self.summary.read_text().strip()
        self.assertIn("No tool changes", report)
        self.api.assert_called_with("releases/2", "--method", "PATCH", "--input", "-",
                                    body={"body": m.update_notes("Edited notes", report)})

    def test_retry_reuses_asset_and_notes_and_refuses_conflicts(self):
        self.current["assets"] = [{"name": m.ASSET, "id": 12}]
        report = m.summary(m.catalog(self.tools), None, None)
        self.current["body"] = m.update_notes("Notes", report)
        calls = [self.current, {"sha": "commit"}, [[]]]
        self.api.side_effect = calls + [self.tools, self.current]
        m.publish(self.current, self.tools)
        self.api.side_effect = calls + [[tool("different")]]
        with self.assertRaisesRegex(ValueError, "differs"):
            m.publish(self.current, self.tools)
        self.upload.assert_not_called()

    def test_moved_tag_stops_before_upload(self):
        self.api.side_effect = [self.current, {"sha": "different"}]
        with self.assertRaisesRegex(ValueError, "tag moved"):
            m.publish(self.current, self.tools)
        self.upload.assert_not_called()
