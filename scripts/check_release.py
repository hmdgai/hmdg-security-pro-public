"""Release-specific byte checks. Review and owner authorisation stay outside the checkout."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from zipfile import ZipFile

REPO = "hmdgai/hmdg-security-pro-public"
WORKFLOW = ".github/workflows/release.yml"
ZIP = Path("dist/hmdg-security-pro.zip")
VERSION = "1.11.8"
ARCHIVE_HASH = "e85b6c867e3e87dcc680aa2f8e95ade2cc6b47611a69ab09892e2dcd6a8eae06"
MANIFEST_HASH = "48d785f7894d0593a8024c2f0f0ed1216b069dc0d9597e8d9d2ec0254ac015cb"


def require(ok):
    if not ok:
        raise ValueError("release evidence mismatch")


def digest(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def read_file(path):
    require(path.is_file() and path.resolve() == Path.cwd() / path)
    return path.read_bytes()


def run(*args):
    child = {"PATH": os.environ["PATH"]}
    if args[0] == "gh":
        child.update(GH_TOKEN=os.environ["GH_TOKEN"], HOME=os.environ["HOME"])
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, env=child)


def receipt(env):
    commit = env["GITHUB_SHA"]
    require(env["GITHUB_REPOSITORY_ID"] == "1451314694")
    require(env["GITHUB_REPOSITORY"] == REPO and re.fullmatch("[0-9a-f]{40}", commit))
    require(run("git", "rev-parse", "HEAD").decode().strip() == commit)
    workflow = read_file(Path(WORKFLOW))
    require(workflow == run("git", "show", commit + ":" + WORKFLOW))
    version = run(sys.executable, "-I", "-B", "scripts/build_release.py", "--source", ".", "--version-only")
    require(version.decode().strip() == VERSION)
    data = read_file(ZIP)
    archive_hash = digest(data)
    require(len(data) == 206533 and archive_hash == ARCHIVE_HASH)
    with ZipFile(BytesIO(data)) as archive:
        files = {n.removeprefix("hmdg-security-pro/"): digest(archive.read(n)) for n in archive.namelist()}
        require(len(files) == len(archive.infolist()) == 53)
    manifest = digest(canonical(files).encode())
    require(manifest == MANIFEST_HASH)
    fields = {name: env["GITHUB_" + name.upper()] for name in
              ("actor", "triggering_actor", "run_id", "run_attempt", "event_name")}
    require(all(re.fullmatch(r"[1-9][0-9]*", fields[k]) for k in ("run_id", "run_attempt")))
    require(all(re.fullmatch(r"[a-zA-Z0-9-]{1,39}", fields[k]) for k in ("actor", "triggering_actor")))
    require(fields["event_name"] in ("pull_request", "push", "workflow_dispatch"))
    return canonical(dict(fields, repository=REPO, repository_id=env["GITHUB_REPOSITORY_ID"],
                          commit=commit, workflow_sha256=digest(workflow),
                          version=VERSION, zip_sha256=archive_hash, size=len(data),
                          manifest_sha256=manifest, files=len(files)))


def require_unpublished():
    refs = json.loads(run("gh", "api", f"repos/{REPO}/git/matching-refs/tags/v{VERSION}"))
    require(refs == [])
    pages = json.loads(run("gh", "api", "--paginate", "--slurp", f"repos/{REPO}/releases?per_page=100"))
    require(isinstance(pages, list) and pages)
    for page in pages:
        require(isinstance(page, list))
        for release in page:
            tag = release["tag_name"]
            require(isinstance(tag, str) and tag and tag != "v" + VERSION)


def emit(env, destination, line):
    with open(env[destination], "a", encoding="utf-8") as out:
        print(line, file=out)


OWNER = "hmdgai"
OWNER_ID = "272871311"
WORKFLOW_ID = 412035449


def require_owner_run(env):
    require(env["GITHUB_EVENT_NAME"] == "workflow_dispatch" and env["GITHUB_RUN_ATTEMPT"] == "2")
    require(env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == OWNER)
    require(env["GITHUB_ACTOR_ID"] == env["GITHUB_REPOSITORY_OWNER_ID"] == OWNER_ID)
    require(env["GITHUB_REF"] == "refs/heads/main")
    require(env["GITHUB_WORKFLOW_REF"] == REPO + "/" + WORKFLOW + "@refs/heads/main")
    require(env["GITHUB_WORKFLOW_SHA"] == env["GITHUB_SHA"] == env["REVIEWED_COMMIT"])


def require_current_main(env):
    ref = json.loads(run("gh", "api", f"repos/{REPO}/git/ref/heads/main"))
    require(ref["ref"] == "refs/heads/main" and ref["object"]["type"] == "commit")
    require(ref["object"]["sha"] == env["GITHUB_SHA"])


def preflight(env):
    # This job has only Actions read and contents read. No release environment.
    require_owner_run(env)
    run_id = env["GITHUB_RUN_ID"]
    require(re.fullmatch(r"[1-9][0-9]*", run_id) and env["GITHUB_REPOSITORY_ID"] == "1451314694")
    require(env["GITHUB_REPOSITORY"] == REPO and re.fullmatch("[0-9a-f]{40}", env["GITHUB_SHA"]))
    require(run("git", "rev-parse", "HEAD").decode().strip() == env["GITHUB_SHA"])
    workflow = read_file(Path(WORKFLOW))
    require(workflow == run("git", "show", env["GITHUB_SHA"] + ":" + WORKFLOW))
    expected = dict(repository=REPO, repository_id=env["GITHUB_REPOSITORY_ID"], commit=env["GITHUB_SHA"],
                    workflow_sha256=digest(workflow), version=VERSION, zip_sha256=ARCHIVE_HASH,
                    size=206533, manifest_sha256=MANIFEST_HASH, files=53, actor=OWNER, triggering_actor=OWNER,
                    run_id=run_id, run_attempt="2", event_name="workflow_dispatch")
    require(env["OWNER_RECORD"] == env["VERIFIED_RECORD"] == canonical(expected))
    path = f"repos/{REPO}/actions/runs/{run_id}/attempts/"
    for attempt in (1, 2):
        info = json.loads(run("gh", "api", path + str(attempt)))
        require(info["id"] == int(run_id) and info["run_attempt"] == attempt)
        require(info["workflow_id"] == WORKFLOW_ID and info["path"] in (WORKFLOW, WORKFLOW + "@main"))
        require(info["event"] == "workflow_dispatch" and info["head_branch"] == "main")
        require(info["head_sha"] == env["GITHUB_SHA"])
        for name in ("repository", "head_repository"):
            require(info[name]["id"] == 1451314694 and info[name]["full_name"] == REPO)
        for name in ("actor", "triggering_actor"):
            require(info[name]["login"] == OWNER and info[name]["id"] == int(OWNER_ID))
            require(info[name]["type"] == "User")
        if attempt == 1:
            require(info["status"] == "completed" and info["conclusion"] == "success")
        else:
            require(info["status"] == "in_progress" and info["conclusion"] is None)
        response = json.loads(run("gh", "api", path + str(attempt) + "/jobs?per_page=100"))
        jobs = response["jobs"]
        verify = "Verify PHP 8.2 and release package"
        gate = "Validate owner rerun"
        signer = "Publish signed prerelease"
        by_name = {j["name"]: j for j in jobs}
        require(response["total_count"] == len(jobs) == len(by_name))
        require(set(by_name) <= {verify, gate, signer} and {verify, gate} <= set(by_name))
        for name, job in by_name.items():
            require(job["run_id"] == int(run_id) and job["run_attempt"] == attempt)
            require(job["head_sha"] == env["GITHUB_SHA"])
            if name == verify:
                require(job["status"] == "completed" and job["conclusion"] == "success")
            elif attempt == 1:
                require(job["status"] == "completed" and job["conclusion"] == "skipped")
            elif name == gate:
                require(job["status"] == "in_progress" and job["conclusion"] is None)
            else:
                require(job["status"] in ("queued", "waiting", "pending") and job["conclusion"] is None)
        if attempt == 1:
            require(signer in by_name)
    require_current_main(env)
    emit(env, "GITHUB_OUTPUT", "validated=" + digest(env["VERIFIED_RECORD"].encode()))


def check(stage, env):
    if stage == "preflight":
        preflight(env)
        return
    record = receipt(env)
    if stage == "verify":
        require(env["WIDER_SCOPE_RECORD"] == "")
        emit(env, "GITHUB_OUTPUT", "record=" + record)
        emit(env, "GITHUB_STEP_SUMMARY", "Review this verification record independently\n\n    " + record)
        return
    require(stage in ("authorize", "publish"))
    require_owner_run(env)
    require(env["RELEASE_VERSION"] == VERSION)
    require(env["VALIDATED_RECORD_DIGEST"] == digest(record.encode()))
    require(record == env["VERIFIED_RECORD"] == env["APPROVED_RECORD"])
    if stage == "publish":
        require(digest(read_file(Path(str(ZIP) + ".sig"))) == env["SIGNED_DIGEST"])
    require_unpublished()
    require_current_main(env)
    if stage == "authorize":
        emit(env, "GITHUB_OUTPUT", "zip_sha256=" + ARCHIVE_HASH)


if __name__ == "__main__":
    try:
        check(sys.argv[1], os.environ)
    except Exception:
        raise SystemExit("Release checks failed. Check the review and run identity.") from None
