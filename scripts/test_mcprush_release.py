import json
import os
import tempfile
import unittest
from http.client import IncompleteRead
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

import mcprush_release as m


def tool(name, **fields):
    return {"name": name, "description": "Read a fixture", "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": True}, **fields}


def release(number, **fields):
    return {"id": number, "published_at": f"2026-01-{number:02}T00:00:00Z",
            "draft": False, "prerelease": False, "tag_name": f"v1.0.{number}",
            "assets": [], "body": "Original notes", **fields}


def response(data, links=""):
    result = BytesIO(json.dumps(data).encode() if data is not None else b"")
    result.headers = {"Link": links}
    return result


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
        self.assertIn("No tool changes", report)
        self.assertIn("Verify MCPRush Studio", report)
        self.assertIn("cannot confirm", report)
        self.assertIn("Paste tools/list output", report)
        self.assertNotIn("No manual MCPRush update required", report)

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


@patch.dict(os.environ, GITHUB_REPOSITORY="example/repo", GH_TOKEN="fixture")
class RequestTests(unittest.TestCase):
    @patch.object(m.OPENER, "open")
    def test_asset_cleanup_accepts_empty_github_response(self, send):
        send.return_value = response(None)
        self.assertIsNone(m.api("releases/assets/42", method="DELETE"))
        request, = send.call_args.args
        self.assertEqual(request.full_url, "https://api.github.com/repos/example/repo/releases/assets/42")
        self.assertEqual(request.get_method(), "DELETE")
        self.assertIsNone(request.data)

    @patch.object(m.OPENER, "open")
    def test_catalog_download_redirect_leaves_authorization_at_github(self, send):
        send.return_value = response([tool("a")])
        self.assertEqual(m.read_catalog(42), m.catalog([tool("a")]))
        request, = send.call_args.args
        self.assertEqual(request.get_header("Authorization"), "Bearer fixture")
        self.assertEqual(request.get_header("Accept"), "application/octet-stream")
        handler = next(h for h in m.OPENER.handlers if isinstance(h, m.DownloadRedirect))
        redirected = handler.redirect_request(request, None, 302, "", {}, "https://assets.example.test/file")
        self.assertFalse(redirected.has_header("Authorization"))
        self.assertIsNone(handler.redirect_request(request, None, 302, "", {}, "http://assets.example.test/"))

    @patch.object(m.OPENER, "open")
    def test_upload_does_not_follow_redirects(self, send):
        send.return_value = response({"id": 42, "name": "pending", "uploader": {"login": "github-actions[bot]"}})
        m.upload_catalog(2, "pending", [tool("a")])
        request, = send.call_args.args
        handler = next(h for h in m.OPENER.handlers if isinstance(h, m.DownloadRedirect))
        self.assertIsNone(handler.redirect_request(request, None, 302, "", {}, "https://assets.example.test/"))

    @patch.object(m.OPENER, "open")
    def test_pagination_follows_only_the_github_next_link(self, send):
        url = "https://api.github.com/repositories/123/releases?per_page=100&page=2"
        send.side_effect = [response([release(2)], f'<{url}>; rel="next", <{url}>; rel="last"'),
                            response([release(1)], f'<{url}>; rel="prev"')]
        self.assertEqual(m.release_pages(), [[release(2)], [release(1)]])
        self.assertEqual(send.call_args.args[0].full_url, url)
        self.assertEqual(send.call_args.args[0].get_header("Authorization"), "Bearer fixture")

    @patch.object(m.OPENER, "open")
    def test_refuse_pagination_to_another_host(self, send):
        send.return_value = response([], '<https://api.github.com.example.test/page>; rel="next"')
        with self.assertRaises(m.GitHubError):
            m.release_pages()
        send.assert_called_once()

    @patch.object(m.OPENER, "open")
    def test_failed_requests_do_not_print_download_details(self, send):
        for error in [HTTPError("https://assets.example.test/private", 403, "private", {}, None),
                      URLError("private"), TimeoutError("private"), IncompleteRead(b"private")]:
            send.side_effect = error
            with self.assertRaises(m.GitHubError) as caught:
                m.read_catalog(42)
            self.assertNotIn("private", str(caught.exception))
            self.assertNotIn("fixture", str(caught.exception))


class PublishTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.summary = Path(directory.name) / "summary"
        self.enterContext(patch.dict(os.environ, GITHUB_REPOSITORY="example/repo", GH_TOKEN="fixture",
                                     GITHUB_SHA="commit", GITHUB_STEP_SUMMARY=str(self.summary),
                                     GITHUB_RUN_ID="51", GITHUB_RUN_ATTEMPT="2"))
        self.verify = self.enterContext(patch.object(m, "wait_for_verification"))
        self.upload = Mock(side_effect=self.post)
        self.enterContext(patch.object(m.time, "sleep"))
        self.api = self.enterContext(patch.object(m.OPENER, "open", side_effect=self.request))
        self.event = release(2)
        self.current = release(2)
        self.sha = "commit"
        self.tools = [tool("a")]
        self.contents = self.tools
        self.pending = "mcprush-pending-2-51-2.json"
        self.run = {"id": 51, "run_attempt": 2, "conclusion": "failure"}
        self.deletes = []
        self.delete_failures = 0
        self.edits = []
        self.pages = [[]]
        self.hooks = {}

    def add_asset(self, asset_id, name=m.ASSET, label="", owner="github-actions[bot]"):
        item = {"id": asset_id, "name": name, "label": label,
                "state": "uploaded", "uploader": {"login": owner}}
        self.current["assets"].append(item)
        return item

    def post(self, request):
        url = f"https://uploads.github.com/repos/example/repo/releases/2/assets?name={self.pending}"
        self.assertEqual(request.full_url, url)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.data, (json.dumps(self.tools, separators=(",", ":")) + "\n").encode())
        item = self.add_asset(42, self.pending)
        if "upload" in self.hooks:
            self.hooks["upload"]()
        return response(item)

    def request(self, request, *, timeout):
        self.assertGreater(timeout, 0)
        self.assertEqual(request.get_header("Authorization"), "Bearer fixture")
        if request.data is not None:
            self.assertEqual(request.get_header("Content-type"), "application/json")
        if request.host == "uploads.github.com":
            return self.upload(request)
        prefix = "https://api.github.com/repos/example/repo/"
        self.assertTrue(request.full_url.startswith(prefix))
        path = request.full_url.removeprefix(prefix)
        method = request.get_method()
        body = json.loads(request.data) if request.data is not None else None
        if body is not None:
            self.assertEqual(method, "PATCH")
        elif method != "DELETE":
            self.assertEqual(method, "GET")
        if path == "releases/2":
            if body is not None:
                self.edits.append(body["body"])
                self.current.update(body)
                if "notes" in self.hooks:
                    self.hooks["notes"]()
            return response(self.current)
        if path == "actions/runs/51/attempts/2":
            return response(self.run)
        if path == "commits/refs/tags/v1.0.2":
            if "tag" in self.hooks:
                self.hooks["tag"]()
            if self.sha is None:
                raise HTTPError(request.full_url, 404, "Tag missing", {}, None)
            return response({"sha": self.sha})
        if path.startswith("releases?per_page=100"):
            if "compare" in self.hooks:
                self.hooks["compare"]()
            index = int(path.split("&page=")[1]) - 1 if "&page=" in path else 0
            links = ""
            if index + 1 < len(self.pages):
                links = f'<{prefix}releases?per_page=100&page={index + 2}>; rel="next"'
            return response(self.pages[index], links)
        if path == f"contents/tools.json?ref={m.FIRST_MANIFEST}":
            self.assertEqual(request.get_header("Accept"), "application/vnd.github.raw+json")
            return response({"tools": self.tools})
        if path.startswith("releases/assets/"):
            asset_id = int(path.rsplit("/", 1)[1])
            item = next(a for a in self.current["assets"] if a["id"] == asset_id)
            if method == "DELETE":
                self.deletes.append(asset_id)
                if self.delete_failures:
                    self.delete_failures -= 1
                    raise URLError("Response lost")
                self.current["assets"].remove(item)
            elif body is not None:
                item.update(body)
                if "name" in body and "rename" in self.hooks:
                    self.hooks["rename"]()
            else:
                if "read" in self.hooks:
                    self.hooks["read"]()
                self.assertEqual(request.get_header("Accept"), "application/octet-stream")
                return response(self.contents)
            return response(None)
        self.fail(f"Unexpected GitHub request {path}")

    def move_tag(self):
        self.sha = "moved"

    def replace_asset(self):
        self.current["assets"].clear()
        self.add_asset(99)

    def test_first_upload_preserves_fresh_notes_and_retry_reuses_asset(self):
        self.pages = [[release(1, tag_name="v5.0.1")]]
        self.hooks["upload"] = lambda: self.current.update(body="Edited notes")
        m.publish(self.event, self.tools)
        self.verify.assert_called_once_with("commit")
        report = self.summary.read_text().strip()
        self.assertIn("Verify MCPRush Studio", report)
        self.assertEqual(self.edits, [m.update_notes("Edited notes", report)])
        item = m.find_asset(self.current)
        self.assertEqual(item["label"], "mcprush-tools.json (release 2, run 51.2, asset 42)")
        self.run["conclusion"] = "success"
        self.pages[0].append(self.current)
        m.recover(self.run)
        self.assertEqual(m.baseline(self.current), m.catalog(self.tools))
        m.publish(self.event, self.tools)
        self.upload.assert_called_once()
        self.assertEqual(len(self.edits), 1)
        self.assertEqual(self.deletes, [])

    def test_conflict_does_not_report_success(self):
        self.add_asset(12)
        self.contents = [tool("different")]
        with self.assertRaisesRegex(ValueError, "differs"):
            m.publish(self.event, self.tools)
        self.upload.assert_not_called()
        self.assertFalse(self.summary.exists())
        self.assertEqual(self.deletes, [])

    def test_moved_tag_stops_before_upload(self):
        self.move_tag()
        with self.assertRaisesRegex(ValueError, "tag moved"):
            m.publish(self.event, self.tools)
        self.upload.assert_not_called()

    def test_tag_moves_while_comparing_catalogs(self):
        self.hooks["compare"] = self.move_tag
        with self.assertRaisesRegex(ValueError, "tag moved"):
            m.publish(self.event, self.tools)
        self.upload.assert_not_called()
        self.assertFalse(self.summary.exists())

    def test_tag_moves_during_upload_and_cleanup_retries(self):
        self.hooks["upload"] = self.move_tag
        self.delete_failures = 1
        with self.assertRaisesRegex(ValueError, "tag moved"):
            m.publish(self.event, self.tools)
        self.assertEqual(self.deletes, [42, 42])
        self.assertFalse(self.current["assets"])
        self.assertFalse(self.summary.exists())

    def test_release_changes_during_upload(self):
        self.hooks["upload"] = lambda: self.current.update(draft=True)
        with self.assertRaisesRegex(ValueError, "no longer published"):
            m.publish(self.event, self.tools)
        self.assertEqual(self.deletes, [42])
        self.assertFalse(self.summary.exists())

    def test_failed_tag_lookup_after_upload_removes_only_new_asset(self):
        def lose_tag():
            self.sha = None

        self.add_asset(11, name="other-file")
        self.hooks["upload"] = lose_tag
        with self.assertRaises(m.GitHubError):
            m.publish(self.event, self.tools)
        self.assertEqual(self.deletes, [42])
        self.assertFalse(self.edits or self.summary.exists())

    def test_existing_asset_survives_tag_move_during_retry(self):
        self.add_asset(12)
        self.hooks["read"] = self.move_tag
        with self.assertRaisesRegex(ValueError, "tag moved"):
            m.publish(self.event, self.tools)
        self.upload.assert_not_called()
        self.assertFalse(self.deletes)
        self.assertFalse(self.summary.exists())

    def test_missing_new_upload_stops_before_notes(self):
        self.hooks["rename"] = self.current["assets"].clear
        with self.assertRaisesRegex(ValueError, "missing"):
            m.publish(self.event, self.tools)
        self.assertFalse(self.edits or self.deletes or self.summary.exists())

    def test_replaced_new_upload_survives_cleanup(self):
        self.hooks["rename"] = self.replace_asset
        with self.assertRaisesRegex(ValueError, "replaced"):
            m.publish(self.event, self.tools)
        self.assertFalse(self.edits or self.deletes or self.summary.exists())
        self.assertEqual(m.find_asset(self.current)["id"], 99)

    def test_replaced_existing_asset_stops_before_notes(self):
        self.add_asset(12)
        self.hooks["read"] = self.replace_asset
        with self.assertRaisesRegex(ValueError, "replaced"):
            m.publish(self.event, self.tools)
        self.assertFalse(self.edits or self.deletes or self.summary.exists())

    def test_replacement_during_notes_blocks_success(self):
        self.add_asset(12)
        self.hooks["notes"] = self.replace_asset
        with self.assertRaisesRegex(ValueError, "replaced"):
            m.publish(self.event, self.tools)
        self.assertFalse(self.deletes or self.summary.exists())

    def test_replacement_during_final_tag_lookup_blocks_success(self):
        self.add_asset(12)
        self.hooks["notes"] = lambda: self.hooks.update(tag=self.replace_asset)
        with self.assertRaisesRegex(ValueError, "replaced"):
            m.publish(self.event, self.tools)
        self.assertFalse(self.deletes or self.summary.exists())

    def test_failure_after_final_label_remains_recoverable(self):
        self.hooks["notes"] = self.move_tag
        self.delete_failures = 3
        with self.assertRaises(m.GitHubError):
            m.publish(self.event, self.tools)
        self.assertFalse(self.summary.exists())
        self.assertIsNone(m.baseline(self.current))
        self.pages = [[self.current]]
        m.recover(self.run)
        self.assertFalse(self.current["assets"])
        self.assertEqual(self.deletes, [42] * 4)

    def test_interrupted_after_notes_does_not_make_a_valid_baseline(self):
        def stop():
            raise SystemExit

        self.hooks["notes"] = stop
        with self.assertRaises(SystemExit):
            m.publish(self.event, self.tools)
        self.run["conclusion"] = "cancelled"
        self.assertIsNone(m.baseline(self.current))
        self.pages = [[self.current]]
        m.recover(self.run)
        self.assertEqual(self.deletes, [42])
        self.assertFalse(self.summary.exists())

    def test_unavailable_attempt_blocks_reuse_and_baseline(self):
        self.add_asset(42, label=m.upload_label(self.pending, 42))
        self.api.side_effect = URLError("Unavailable")
        self.assertIsNone(m.baseline(self.current))
        self.api.side_effect = self.request
        with self.assertRaisesRegex(ValueError, "Unverified"):
            m.publish(self.event, self.tools)
        self.assertFalse(self.edits or self.deletes or self.summary.exists())

    def test_tag_move_at_rename_rolls_back_without_clearing_ownership(self):
        self.hooks["rename"] = self.move_tag
        with self.assertRaisesRegex(ValueError, "tag moved"):
            m.publish(self.event, self.tools)
        self.assertEqual(self.deletes, [42])
        self.assertFalse(self.edits or self.summary.exists())

    def test_new_asset_replaced_during_notes_stays_untouched(self):
        self.hooks["notes"] = self.replace_asset
        with self.assertRaisesRegex(ValueError, "replaced"):
            m.publish(self.event, self.tools)
        self.assertFalse(self.deletes or self.summary.exists())
        self.assertEqual(m.find_asset(self.current)["id"], 99)

    def test_tag_moved_during_notes_removes_pending_upload(self):
        self.hooks["notes"] = self.move_tag
        with self.assertRaisesRegex(ValueError, "tag moved"):
            m.publish(self.event, self.tools)
        self.assertEqual(self.deletes, [42])
        self.assertFalse(self.summary.exists())

    def test_mismatched_download_stops_promotion(self):
        self.contents = [tool("different")]
        with self.assertRaisesRegex(ValueError, "differs"):
            m.publish(self.event, self.tools)
        self.assertEqual(self.deletes, [42])
        self.assertFalse(self.edits or self.summary.exists())

    def assert_recovery_warning(self, asset_id):
        self.pages = [[self.current]]
        with patch("builtins.print") as warning:
            m.recover(self.run)
        warning.assert_called_once()
        self.assertIn(f"::warning::Cannot verify temporary asset {asset_id} on release 2.",
                      warning.call_args.args[0])

    def test_duplicate_temporary_name_does_not_authorize_recovery(self):
        other = self.add_asset(99, self.pending)
        self.upload.side_effect = URLError("Unavailable")
        with self.assertRaises(m.GitHubError):
            m.publish(self.event, self.tools)
        self.assert_recovery_warning(99)
        self.assertFalse(self.deletes)
        self.assertEqual(self.current["assets"], [other])

    def test_interruption_before_upload_response_requires_manual_review(self):
        def interrupt():
            raise KeyboardInterrupt

        self.hooks["upload"] = interrupt
        with self.assertRaises(KeyboardInterrupt):
            m.publish(self.event, self.tools)
        self.assert_recovery_warning(42)
        self.assertFalse(self.deletes)
        self.assertFalse(self.edits or self.summary.exists())

    def test_recovery_preserves_replacement_with_copied_temporary_label(self):
        self.add_asset(99, self.pending, f"{self.pending} (asset 42)")
        self.assert_recovery_warning(99)
        self.assertFalse(self.deletes)

    def test_unexpected_upload_response_stops_before_labeling(self):
        for change in ({"name": "other.json"}, {"uploader": {"login": "other-user"}}):
            with self.subTest(change=change):
                self.hooks["upload"] = lambda: self.current["assets"][0].update(change)
                with self.assertRaisesRegex(ValueError, "name or uploader"):
                    m.publish(self.event, self.tools)
                self.assertEqual(self.current["assets"][0]["label"], "")
                self.assertFalse(self.deletes or self.edits or self.summary.exists())
                self.current["assets"].clear()

    def test_interrupted_labeled_upload_recovered_by_run_and_attempt(self):
        def stop():
            raise SystemExit

        self.hooks["read"] = stop
        with self.assertRaises(SystemExit):
            m.publish(self.event, self.tools)
        staged = m.find_asset(self.current, self.pending)
        self.assertEqual(staged["label"], f"{self.pending} (asset 42)")
        self.pages = [[], [self.current]]
        self.add_asset(1)
        self.add_asset(2, "mcprush-pending-2-51-1.json")
        self.add_asset(3, "mcprush-pending-2-52-2.json")
        self.add_asset(4, label=m.upload_label(self.pending, 4), owner="other-user")
        self.add_asset(5, "mcprush-pending-3-51-2.json")
        self.add_asset(6, label=m.upload_label(self.pending, 42))
        m.recover(self.run)
        m.recover(self.run)
        self.assertEqual(self.deletes, [42])
        self.assertFalse(self.edits or self.summary.exists())

    def test_recovery_after_rename_and_exhausted_cleanup(self):
        self.hooks["rename"] = self.move_tag
        self.delete_failures = 3
        with self.assertRaises(m.GitHubError):
            m.publish(self.event, self.tools)
        self.assertEqual(self.deletes, [42] * 3)
        self.assertEqual(m.find_asset(self.current)["label"], m.upload_label(self.pending, 42))
        self.pages = [[self.current]]
        m.recover(self.run)
        self.assertFalse(self.current["assets"])
        self.assertFalse(self.edits or self.summary.exists())

    def test_cleanup_rechecks_ownership_after_lost_response(self):
        self.add_asset(42, self.pending, f"{self.pending} (asset 42)")
        self.delete_failures = 1
        m.time.sleep.side_effect = lambda _: self.replace_asset()
        m.cleanup(2, 42, self.pending)
        self.assertEqual(self.deletes, [42])
        self.assertEqual(m.find_asset(self.current)["id"], 99)

    def test_recovery_warns_if_temporary_label_changes_between_retries(self):
        item = self.add_asset(42, self.pending, f"{self.pending} (asset 42)")
        self.delete_failures = 1
        m.time.sleep.side_effect = lambda _: item.update(label="different")
        self.assert_recovery_warning(42)
        self.assertEqual(self.deletes, [42])
        self.assertEqual(self.current["assets"], [item])

    def test_recovery_warns_about_the_replacement_id_on_retry(self):
        def replace(_):
            self.current["assets"].clear()
            self.add_asset(99, self.pending, f"{self.pending} (asset 42)")

        self.add_asset(42, self.pending, f"{self.pending} (asset 42)")
        self.delete_failures = 1
        m.time.sleep.side_effect = replace
        self.assert_recovery_warning(99)
        self.assertEqual(self.deletes, [42])
        self.assertEqual(m.find_asset(self.current, self.pending)["id"], 99)

    def test_cleanup_ignores_missing_or_unrelated_temporary_uploads(self):
        with patch("builtins.print") as warning:
            m.cleanup(2, 42, self.pending)
            self.add_asset(99, self.pending, owner="other-user")
            self.add_asset(100, "mcprush-pending-2-51-1.json")
            m.cleanup(2, 42, self.pending)
            self.pages = [[self.current]]
            m.recover(self.run)
        warning.assert_not_called()
        self.assertFalse(self.deletes)
