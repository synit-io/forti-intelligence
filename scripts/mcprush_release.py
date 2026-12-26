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


def asset_catalog(release):
    for item in release["assets"]:
        if item["name"] == ASSET:
            return catalog(api(f"releases/assets/{item['id']}", "-H", "Accept: application/octet-stream"))
    return None


def baseline(previous):
    if previous is None:
        return None
    old = asset_catalog(previous)
    if old is None and previous["tag_name"] == "v5.0.1":
        manifest = api(f"contents/tools.json?ref={FIRST_MANIFEST}", "-H",
                       "Accept: application/vnd.github.raw+json")
        return catalog(manifest["tools"])
    return old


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


def upload_catalog(release_id, tools):
    # Upload by release ID. The returned asset ID lets us undo just this upload.
    repo = os.environ["GITHUB_REPOSITORY"]
    url = f"https://uploads.github.com/repos/{repo}/releases/{release_id}/assets?name={ASSET}"
    with tempfile.TemporaryDirectory() as directory:
        file = Path(directory) / ASSET
        file.write_text(json.dumps(tools, separators=(",", ":")) + "\n")
        result = subprocess.check_output(["gh", "api", url, "--method", "POST",
                                          "-H", "Content-Type: application/json", "--input", str(file)])
    return json.loads(result)["id"]


def publish(event, tools):
    current = catalog(tools)
    sha = os.environ["GITHUB_SHA"]
    wait_for_verification(sha)
    release = verified_release(event, sha)

    previous = previous_stable(release, api("releases?per_page=100", "--paginate", "--slurp"))
    report = summary(current, previous, baseline(previous))
    existing = asset_catalog(verified_release(event, sha))
    uploaded_id = None
    if existing is None:
        uploaded_id = upload_catalog(event["id"], tools)
    elif existing != current:
        raise ValueError(f"Existing {ASSET} differs from the release catalog")

    # GitHub cannot condition the upload on the tag still pointing at this SHA.
    try:
        latest = verified_release(event, sha)
    except Exception:
        if uploaded_id is not None:
            api(f"releases/assets/{uploaded_id}", "--method", "DELETE")
        raise

    body = latest["body"] or ""
    updated = update_notes(body, report)
    if updated != body:
        api(f"releases/{event['id']}", "--method", "PATCH", "--input", "-", body={"body": updated})
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(report, file=out)


if __name__ == "__main__":
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    publish(event["release"], json.loads(Path("tools.json").read_bytes())["tools"])
