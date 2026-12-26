"""Attach the default tools/list array and update our section of a GitHub release."""

import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

ASSET = "mcprush-tools.json"
START = "<!-- mcprush-tools:start -->"
END = "<!-- mcprush-tools:end -->"
# v5.0.1 predates the asset. PR #35 recorded its verified default catalog here.
FIRST_MANIFEST = "09692d256695330c1335d1c97d605fc1258bf54b"


def api(path, *args, body=None):
    repo = os.environ["GITHUB_REPOSITORY"]
    data = subprocess.check_output(
        ["gh", "api", f"repos/{repo}/{path}", *args],
        input=json.dumps(body).encode() if body is not None else None,
    )
    return json.loads(data) if data else None  # Deleting an asset returns HTTP 204.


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
    return catalog(api(f"releases/assets/{asset_id}", "-H", "Accept: application/octet-stream"))


def baseline(previous):
    if previous is None:
        return None
    item = find_asset(previous)
    if item is not None:
        if item["state"] != "uploaded" or is_pending(item):
            return None
        return read_catalog(item["id"])
    if previous["tag_name"] == "v5.0.1":
        manifest = api(f"contents/tools.json?ref={FIRST_MANIFEST}", "-H",
                       "Accept: application/vnd.github.raw+json")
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
    release = api(f"releases/{event['id']}")
    if release["id"] != event["id"] or release["draft"] or release["tag_name"] != tag:
        raise ValueError("Release is no longer published with the event tag")
    if api(f"commits/refs/tags/{quote(tag)}")["sha"] != sha:
        raise ValueError("Release tag moved after publication")
    return release


def pending_name(release_id, run_id, attempt):
    return f"mcprush-pending-{release_id}-{run_id}-{attempt}.json"


def pending_label(pending, asset_id):
    # A replacement must not inherit cleanup eligibility by copying a label.
    return f"{pending} (asset {asset_id})"


def is_pending(item):
    return (item.get("label") or "").startswith("mcprush-pending-")


def upload_catalog(release_id, name, tools):
    repo = os.environ["GITHUB_REPOSITORY"]
    url = f"https://uploads.github.com/repos/{repo}/releases/{release_id}/assets?name={name}"
    with tempfile.TemporaryDirectory() as directory:
        file = Path(directory) / ASSET
        file.write_text(json.dumps(tools, separators=(",", ":")) + "\n")
        result = subprocess.check_output(["gh", "api", url, "--method", "POST",
                                          "-H", "Content-Type: application/json", "--input", str(file)])
    return json.loads(result)["id"]


def cleanup(release_id, asset_id, pending):
    # Re-read ownership on every retry, including when a DELETE response was lost.
    for attempt in range(3):
        try:
            release = api(f"releases/{release_id}")
            item = next((a for a in release["assets"] if a["id"] == asset_id), None)
            if not item or not owned_upload(item, pending):
                return
            api(f"releases/assets/{asset_id}", "--method", "DELETE")
            return
        except subprocess.CalledProcessError:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def owned_upload(item, pending):
    if (item.get("uploader") or {}).get("login") != "github-actions[bot]":
        return False
    return item["name"] == pending or (
        item["name"] == ASSET and item.get("label") == pending_label(pending, item["id"])
    )


def recover(run):
    # An interrupted runner may never have received the upload response.
    pages = api("releases?per_page=100", "--paginate", "--slurp")
    for page in pages:
        for release in page:
            pending = pending_name(release["id"], run["id"], run["run_attempt"])
            for item in release["assets"]:
                if owned_upload(item, pending):
                    cleanup(release["id"], item["id"], pending)


def publish_notes(event, sha, asset_id, pending, report):
    latest = verified_release(event, sha)
    item = check_asset(latest, asset_id)
    if (pending and not owned_upload(item, pending)) or (not pending and is_pending(item)):
        raise ValueError("Catalog upload marker changed")

    body = latest["body"] or ""
    updated = update_notes(body, report)
    if updated != body:
        api(f"releases/{event['id']}", "--method", "PATCH", "--input", "-", body={"body": updated})
    if pending:
        # A concurrent edit can change the tag or file while GitHub saves the notes.
        if not owned_upload(check_asset(verified_release(event, sha), asset_id), pending):
            raise ValueError("Catalog upload marker changed during release note update")
        api(f"releases/assets/{asset_id}", "--method", "PATCH", "--input", "-", body={"label": ""})
    if is_pending(check_asset(verified_release(event, sha), asset_id)):
        raise ValueError("Catalog upload is still pending")


def publish(event, tools):
    current = catalog(tools)
    sha = os.environ["GITHUB_SHA"]
    wait_for_verification(sha)
    release = verified_release(event, sha)

    previous = previous_stable(release, api("releases?per_page=100", "--paginate", "--slurp"))
    report = summary(current, previous, baseline(previous))
    existing = find_asset(verified_release(event, sha))
    if existing and (is_pending(existing) or existing["state"] != "uploaded"):
        raise ValueError("Unfinished MCPRush upload. Check the recovery workflow before retrying.")

    pending = None
    if existing:
        asset_id = existing["id"]
    else:
        pending = pending_name(event["id"], os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
        asset_id = upload_catalog(event["id"], pending, tools)
    try:
        if pending:
            check_asset(verified_release(event, sha), asset_id, pending)
        if read_catalog(asset_id) != current:
            raise ValueError(f"{ASSET} differs from the release catalog")
        if pending:
            # Keep the attempt marker through the rename and release note update.
            api(f"releases/assets/{asset_id}", "--method", "PATCH", "--input", "-",
                body={"name": ASSET, "label": pending_label(pending, asset_id)})
        publish_notes(event, sha, asset_id, pending, report)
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
