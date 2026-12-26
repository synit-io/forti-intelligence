"""Attach the default tools/list array and update our section of a GitHub release."""

import json
import os
import re
import time
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

ASSET = "mcprush-tools.json"
START = "<!-- mcprush-tools:start -->"
END = "<!-- mcprush-tools:end -->"
# v5.0.1 predates the asset. PR #35 recorded its verified default catalog here.
FIRST_MANIFEST = "09692d256695330c1335d1c97d605fc1258bf54b"


class GitHubError(RuntimeError):
    """A failed request, without response bodies or signed download URLs."""


class DownloadRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.get_method() != "GET" or not newurl.startswith("https://"):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = build_opener(DownloadRedirect)
API = "https://api.github.com"
UPLOADS = "https://uploads.github.com"


def github_request(url, *, method="GET", body=None, accept="application/vnd.github+json"):
    if not (url.startswith(API + "/") or (method == "POST" and url.startswith(UPLOADS + "/"))):
        raise GitHubError("Unexpected GitHub request URL")
    data = None if body is None else (json.dumps(body, separators=(",", ":")) + "\n").encode()
    request = Request(url, method=method, data=data,
                      headers={"Accept": accept, "User-Agent": "forti-intelligence-release"})
    if data is not None:
        request.add_header("Content-Type", "application/json")
    # GitHub can redirect asset downloads to a signed URL on another host.
    request.add_unredirected_header("Authorization", "Bearer " + os.environ["GH_TOKEN"])
    try:
        with OPENER.open(request, timeout=30) as response:
            data = response.read()
            return (json.loads(data) if data else None), response.headers.get("Link", "")
    except HTTPError as exc:
        exc.close()
        raise GitHubError(f"GitHub {method} failed (HTTP {exc.code})") from None
    except (OSError, HTTPException) as exc:
        reason = getattr(exc, "reason", exc)
        failure = reason if isinstance(reason, Exception) else exc
        raise GitHubError(f"GitHub {method} failed ({type(failure).__name__})") from None


def api(path, **kwargs):
    data, _ = github_request(f"{API}/repos/{os.environ['GITHUB_REPOSITORY']}/{path}", **kwargs)
    return data


def release_pages():
    url = f"{API}/repos/{os.environ['GITHUB_REPOSITORY']}/releases?per_page=100"
    pages = []
    while True:
        page, links = github_request(url)
        pages.append(page)
        following = re.search(r'<([^>]+)>;\s*rel="next"', links)
        if not following:
            return pages
        url = following[1]


def wait_for_verification(sha):
    # Both push workflows run TestCatalogMeasurements on the exact commit.
    # A release created together with its tag can arrive before tag CI starts.
    workflows = {".github/workflows/ci.yml", ".github/workflows/publish.yml"}
    for attempt in range(21):
        if attempt:
            time.sleep(30)
        runs = api(f"actions/runs?event=push&head_sha={sha}")["workflow_runs"]
        checks = [r for r in runs if r["path"] in workflows and r["head_sha"] == sha]
        if any(r["conclusion"] == "success" for r in checks):
            return
        if attempt and checks and all(r["status"] == "completed" for r in checks):
            break
    raise RuntimeError(f"No successful CI verification for {sha}. Retry after CI passes.")


def catalog(tools):
    if not isinstance(tools, list) or not tools:
        raise ValueError("Expected a nonempty tools/list array")
    result = {}
    for tool in tools:
        name = tool["name"]
        if not re.fullmatch(r"[a-zA-Z0-9._-]+", name) or name in result:
            raise ValueError("Invalid or duplicate tool name")
        if not isinstance(tool.get("inputSchema"), dict) or not tool.get("description"):
            raise ValueError(f"Incomplete tool definition for {name}")
        # Ignore object key order, but preserve schema types and array order.
        result[name] = json.dumps(tool, sort_keys=True)
    return result


def previous_stable(current, pages):
    def order(release):
        return release["published_at"], release["id"]

    return max(
        (r for page in pages for r in page
         if not r["draft"] and not r["prerelease"] and order(r) < order(current)),
        key=order, default=None,
    )


def find_asset(release, name=ASSET):
    return next((a for a in release["assets"] if a["name"] == name), None)


def check_asset(release, asset_id, name=ASSET):
    item = find_asset(release, name)
    if not item or item["id"] != asset_id or item["state"] != "uploaded":
        raise ValueError(f"{name} is missing, incomplete or replaced")
    return item


def read_catalog(asset_id):
    return catalog(api(f"releases/assets/{asset_id}", accept="application/octet-stream"))


def baseline(previous):
    if previous is None:
        return None
    item = find_asset(previous)
    if item is not None:
        if not completed_asset(previous, item):
            return None
        return read_catalog(item["id"])
    if previous["tag_name"] == "v5.0.1":
        manifest = api(f"contents/tools.json?ref={FIRST_MANIFEST}", accept="application/vnd.github.raw+json")
        return catalog(manifest["tools"])
    return None


def summary(current, previous, old):
    lines = ["## MCPRush", "", f"`{ASSET}` contains {len(current)} default tools.", ""]
    if old is None:
        lines.append("**Manual review required.** No previous stable catalog is available. "
                     "Compare the asset with the listing before publishing.")
    else:
        changes = {
            "Added": current.keys() - old.keys(),
            "Removed": old.keys() - current.keys(),
            "Changed": {key for key in current.keys() & old.keys() if current[key] != old[key]},
        }
        lines.append(f"Compared with `{quote(previous['tag_name'])}`.")
        lines.append("")
        if any(changes.values()):
            for label, names in changes.items():
                listed = ", ".join(f"`{name}`" for name in sorted(names))
                lines.append(f"- {label} ({len(names)})" + (f" — {listed}" if listed else ""))
            lines.extend(["", "**Manual MCPRush update required** before publishing this version."])
        else:
            lines.append("No tool changes since the previous stable release. **Verify MCPRush Studio.** "
                         "Skip the update only if Studio already has these exact tool definitions.")

    lines.append("If the [listing](https://mcprush.com/synit-io/forti-intelligence-mcp#tools) differs "
                 "or you cannot confirm a match, use **Manage → Tool surface → Paste tools/list output** "
                 f"with `{ASSET}`.")
    return "\n".join(lines)


def update_notes(body, report):
    section = f"{START}\n{report}\n{END}"
    if START not in body and END not in body:
        return (body + "\n\n" if body else "") + section
    if body.count(START) != 1 or body.count(END) != 1 or body.index(END) < body.index(START):
        raise ValueError("Ambiguous MCPRush release note markers")
    return body.split(START)[0] + section + body.split(END)[1]


def verified_release(event, sha):
    tag = event["tag_name"]
    # Read the asset snapshot last so a replacement during tag lookup is visible.
    if api(f"commits/refs/tags/{quote(tag)}")["sha"] != sha:
        raise ValueError("Release tag moved after publication")
    release = api(f"releases/{event['id']}")
    if release["id"] != event["id"] or release["draft"] or release["tag_name"] != tag:
        raise ValueError("Release is no longer published with the event tag")
    return release


def pending_name(release_id, run_id, attempt):
    return f"mcprush-pending-{release_id}-{run_id}-{attempt}.json"


def pending_label(pending, asset_id):
    return f"{pending} (asset {asset_id})"


def upload_label(pending, asset_id):
    # Retain attribution after the rename, including when a runner stops mid-request.
    release, run, attempt = pending.removeprefix("mcprush-pending-").removesuffix(".json").split("-")
    return f"{ASSET} (release {release}, run {run}.{attempt}, asset {asset_id})"


def completed_asset(release, item):
    label = item.get("label") or ""
    if item["state"] != "uploaded" or label.startswith("mcprush-pending-"):
        return False
    if not label.startswith(f"{ASSET} (release "):
        return True  # Existing catalogs without a workflow label.
    match = re.fullmatch(r"mcprush-tools\.json \(release (\d+), run (\d+)\.(\d+), asset (\d+)\)", label)
    if not match:
        return False
    release_id, run_id, attempt, asset_id = map(int, match.groups())
    pending = pending_name(release_id, run_id, attempt)
    if release_id != release["id"] or asset_id != item["id"] or not owned_upload(item, pending):
        return False
    try:
        run = api(f"actions/runs/{run_id}/attempts/{attempt}")
    except GitHubError:
        # A previous run may no longer be available. Never infer a successful upload.
        return False
    return run["conclusion"] == "success"


def upload_catalog(release_id, name, tools):
    repo = os.environ["GITHUB_REPOSITORY"]
    url = f"{UPLOADS}/repos/{repo}/releases/{release_id}/assets?name={quote(name)}"
    item, _ = github_request(url, method="POST", body=tools)
    if item["name"] != name or not uploaded_by_actions(item):
        raise ValueError("Unexpected temporary catalog name or uploader")
    return item["id"]


def cleanup(release_id, asset_id, pending):
    # Re-read ownership on every retry, including when a DELETE response was lost.
    for attempt in range(3):
        try:
            release = api(f"releases/{release_id}")
            item = next((a for a in release["assets"] if a["id"] == asset_id), None)
            if not item or not owned_upload(item, pending):
                # A replacement's ID belongs in the warning only. Never retarget DELETE.
                warn_unverified_temporary(release_id, find_asset(release, pending))
                return
            api(f"releases/assets/{asset_id}", method="DELETE")
            return
        except GitHubError:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def uploaded_by_actions(item):
    return (item.get("uploader") or {}).get("login") == "github-actions[bot]"


def warn_unverified_temporary(release_id, item):
    if item and uploaded_by_actions(item):
        print(f"::warning::Cannot verify temporary asset {item['id']} on release "
              f"{release_id}. Left it in place for manual review.")


def owned_upload(item, pending):
    if not uploaded_by_actions(item):
        return False
    if item["name"] == pending:
        return item.get("label") == pending_label(pending, item["id"])
    return item["name"] == ASSET and item.get("label") == upload_label(pending, item["id"])


def recover(run):
    if not run.get("conclusion") or run["conclusion"] == "success":
        return
    for page in release_pages():
        for release in page:
            pending = pending_name(release["id"], run["id"], run["run_attempt"])
            for item in release["assets"]:
                if owned_upload(item, pending):
                    cleanup(release["id"], item["id"], pending)
                elif item["name"] == pending:
                    warn_unverified_temporary(release["id"], item)


def publish_notes(event, sha, asset_id, label, report):
    latest = verified_release(event, sha)
    item = check_asset(latest, asset_id)
    if item.get("label") != label:
        raise ValueError("Catalog upload marker changed")

    body = latest["body"] or ""
    updated = update_notes(body, report)
    if updated != body:
        api(f"releases/{event['id']}", method="PATCH", body={"body": updated})
    final = check_asset(verified_release(event, sha), asset_id)
    if final.get("label") != label:
        raise ValueError("Catalog upload marker changed during release note update")


def publish(event, tools):
    current = catalog(tools)
    sha = os.environ["GITHUB_SHA"]
    wait_for_verification(sha)
    release = verified_release(event, sha)

    previous = previous_stable(release, release_pages())
    report = summary(current, previous, baseline(previous))
    release = verified_release(event, sha)
    existing = find_asset(release)

    pending = None
    if existing:
        if not completed_asset(release, existing):
            raise ValueError("Unverified MCPRush upload. Check the recovery workflow before retrying.")
        asset_id = existing["id"]
        label = existing.get("label")
    else:
        pending = pending_name(event["id"], os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
        asset_id = upload_catalog(event["id"], pending, tools)
        label = upload_label(pending, asset_id)
    try:
        if pending:
            # Other workflows share the bot account. Bind the name to the ID from our POST.
            api(f"releases/assets/{asset_id}", method="PATCH",
                body={"label": pending_label(pending, asset_id)})
            staged = check_asset(verified_release(event, sha), asset_id, pending)
            if not owned_upload(staged, pending):
                raise ValueError("Cannot verify temporary catalog ownership")
        if read_catalog(asset_id) != current:
            raise ValueError(f"{ASSET} differs from the release catalog")
        if pending:
            api(f"releases/assets/{asset_id}", method="PATCH",
                body={"name": ASSET, "label": label})
        publish_notes(event, sha, asset_id, label, report)
    except (Exception, KeyboardInterrupt):
        if pending:
            cleanup(event["id"], asset_id, pending)
        raise

    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(report, file=out)


if __name__ == "__main__":
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    if os.environ["GITHUB_EVENT_NAME"] == "workflow_run":
        recover(event["workflow_run"])
    else:
        publish(event["release"], json.loads(Path("tools.json").read_bytes())["tools"])
