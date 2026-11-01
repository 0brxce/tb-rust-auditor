#!/usr/bin/env python3
"""Create a deterministic, read-only source baseline outside the target."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import NoReturn
from urllib.parse import urlsplit, urlunsplit


EXCLUDED_DIRS = {
    ".git",
    ".anchor",
    ".rust-auditor",
    "node_modules",
    "target",
    "test-ledger",
    "vendor",
}


def fail(message: str) -> NoReturn:
    raise SystemExit(f"baseline_snapshot.py: {message}")


def inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def stat_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def open_parent_beneath(root_fd: int, relative: str) -> tuple[int, str]:
    parts = relative.split("/")
    if not parts or any(part in {"", ".", ".."} for part in parts):
        fail(f"unsafe relative path: {relative!r}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if not nofollow or not directory:
        fail("platform lacks descriptor-based no-follow support")
    current = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            next_fd = os.open(
                part,
                os.O_RDONLY | os.O_CLOEXEC | directory | nofollow,
                dir_fd=current,
            )
            os.close(current)
            current = next_fd
        return current, parts[-1]
    except Exception:
        os.close(current)
        raise


def digest_file(root_fd: int, relative: str, max_bytes: int) -> tuple[str, int, int]:
    parent_fd, name = open_parent_beneath(root_fd, relative)
    file_fd = -1
    try:
        before_path = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        file_fd = os.open(
            name,
            os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=parent_fd,
        )
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or stat_identity(before_path) != stat_identity(before):
            fail(f"entry changed or is not a regular file: {relative}")
        if before.st_nlink != 1:
            fail(f"refusing hard-linked file: {relative}")
        if before.st_size > max_bytes:
            fail(f"file exceeds --max-file-bytes: {relative} ({before.st_size} > {max_bytes})")
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(file_fd, min(1024 * 1024, remaining))
            if not chunk:
                fail(f"file truncated while hashing: {relative}")
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(file_fd, 1):
            fail(f"file grew while hashing: {relative}")
        after = os.fstat(file_fd)
        after_path = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat_identity(before) != stat_identity(after) or stat_identity(after) != stat_identity(after_path):
            fail(f"file changed while hashing: {relative}")
        return digest.hexdigest(), before.st_size, stat.S_IMODE(before.st_mode)
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        os.close(parent_fd)


def read_symlink(root_fd: int, relative: str) -> str:
    parent_fd, name = open_parent_beneath(root_fd, relative)
    try:
        before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISLNK(before.st_mode):
            fail(f"entry changed or is not a symlink: {relative}")
        value = os.readlink(name, dir_fd=parent_fd)
        after = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat_identity(before) != stat_identity(after):
            fail(f"symlink changed while reading: {relative}")
        return value
    finally:
        os.close(parent_fd)


def git(target: Path, *args: str) -> str | None:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": os.devnull,
        "SSH_ASKPASS": os.devnull,
    }
    result = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-c",
            f"core.hooksPath={os.devnull}",
            "-c",
            "diff.external=",
            "-C",
            str(target),
            *args,
        ],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        check=False,
    )
    return result.stdout.rstrip("\n") if result.returncode == 0 else None


def git_paths(target: Path, *args: str) -> list[str]:
    """Return sorted NUL-delimited Git paths without letting Git take locks."""
    value = git(target, *args)
    if not value:
        return []
    return sorted(path for path in value.split("\0") if path)


def sanitize_remote(value: str) -> str:
    """Keep repository identity while removing URL userinfo."""
    if "://" in value:
        try:
            parsed = urlsplit(value)
            host = parsed.hostname or ""
            if parsed.port:
                host = f"{host}:{parsed.port}"
            # Query strings commonly carry access tokens; they are not repository identity.
            return urlunsplit((parsed.scheme, host, parsed.path, "", ""))
        except ValueError:
            return "<unparseable-remote-url>"
    # Git's common SCP-like syntax: user@host:owner/repository.git
    if "@" in value and ":" in value.split("@", 1)[1]:
        return value.split("@", 1)[1]
    return value


def remote_identities(target: Path) -> list[dict[str, str]]:
    names = (git(target, "remote") or "").splitlines()
    records = []
    for name in sorted(set(names)):
        url = git(target, "remote", "get-url", name)
        if url:
            records.append({"name": name, "url": sanitize_remote(url)})
    return records


def gitlinks(target: Path) -> list[dict[str, str]]:
    value = git(target, "ls-files", "--stage", "-z") or ""
    records = []
    for entry in value.split("\0"):
        if not entry or "\t" not in entry:
            continue
        metadata, path = entry.split("\t", 1)
        fields = metadata.split()
        if len(fields) == 3 and fields[0] == "160000":
            records.append({"path": path, "object": fields[1], "stage": fields[2]})
    return sorted(records, key=lambda row: (row["path"], row["stage"]))


def classify_artifacts(files: list[dict]) -> dict[str, list[str]]:
    groups = {
        "manifests": [],
        "lockfiles": [],
        "idls": [],
        "generated_clients": [],
        "build_recipes": [],
        "committed_binaries": [],
    }
    for record in files:
        if record.get("kind") != "file":
            continue
        path = record["path"]
        name = Path(path).name.lower()
        suffix = Path(path).suffix.lower()
        if name in {"cargo.toml", "anchor.toml", "rust-toolchain", "rust-toolchain.toml"}:
            groups["manifests"].append(path)
        if name in {"cargo.lock", "pnpm-lock.yaml", "yarn.lock", "package-lock.json"}:
            groups["lockfiles"].append(path)
        if suffix == ".json" and ("/idl/" in f"/{path}" or "/target/idl/" in f"/{path}"):
            groups["idls"].append(path)
        if suffix in {".ts", ".js", ".rs"} and any(
            marker in f"/{path.lower()}" for marker in ("/generated/", "/clients/", "/sdk/")
        ):
            groups["generated_clients"].append(path)
        if name in {"makefile", "justfile", "build.rs", "dockerfile"} or path.startswith(
            (".github/workflows/", "scripts/", "script/")
        ):
            groups["build_recipes"].append(path)
        if suffix in {".so", ".elf", ".dylib", ".dll"}:
            groups["committed_binaries"].append(path)
    return groups


def selected_roots(target: Path, values: list[str]) -> list[Path]:
    roots = []
    for value in values or ["."]:
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = target / candidate
        lexical = Path(os.path.abspath(candidate))
        if not inside(lexical, target):
            fail(f"selected path escapes target: {value}")
        if not lexical.exists() and not lexical.is_symlink():
            fail(f"selected path does not exist: {value}")
        roots.append(lexical)
    return sorted(set(roots), key=lambda p: p.as_posix())


def iter_entries(target: Path, roots: list[Path]):
    seen: set[str] = set()
    for root in roots:
        if root.is_symlink() or root.is_file():
            items = [root]
        else:
            items = []
            for base, dirs, files in os.walk(root, topdown=True, followlinks=False):
                dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
                base_path = Path(base)
                items.extend(base_path / name for name in sorted(files) if name != ".git")
                items.extend(
                    base_path / name
                    for name in sorted(dirs)
                    if (base_path / name).is_symlink()
                )
                dirs[:] = [d for d in dirs if not (base_path / d).is_symlink()]
        for item in items:
            rel = item.relative_to(target).as_posix()
            if rel in seen:
                continue
            seen.add(rel)
            yield rel, item


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--path", action="append", default=[])
    parser.add_argument("--max-file-bytes", type=int, default=32 * 1024 * 1024)
    args = parser.parse_args()

    target = Path(args.target).expanduser().resolve()
    if not target.is_dir():
        fail("target is not a directory")
    output = Path(args.output).expanduser()
    output_abs = Path(os.path.abspath(output))
    output_parent = output_abs.parent.resolve()
    if inside(output_parent, target) or inside(target, output_parent):
        fail("output and target must not contain one another")

    roots = selected_roots(target, args.path)
    files = []
    target_fd = os.open(target, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_DIRECTORY", 0))
    try:
        for rel, path in iter_entries(target, roots):
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                files.append({"path": rel, "kind": "symlink", "link_target": read_symlink(target_fd, rel)})
            elif stat.S_ISREG(mode):
                sha, size, permissions = digest_file(target_fd, rel, args.max_file_bytes)
                files.append({
                    "path": rel,
                    "kind": "file",
                    "mode": permissions,
                    "size": size,
                    "sha256": sha,
                })
    finally:
        os.close(target_fd)
    files.sort(key=lambda record: record["path"])

    head = git(target, "rev-parse", "--verify", "HEAD")
    tree = git(target, "rev-parse", "HEAD^{tree}") if head else None
    branch = git(target, "symbolic-ref", "--short", "-q", "HEAD")
    status = git(target, "status", "--porcelain=v2", "--branch", "--untracked-files=all")
    submodules = git(target, "submodule", "status", "--recursive") or ""
    staged_paths = git_paths(target, "diff", "--cached", "--name-only", "-z", "--")
    unstaged_paths = git_paths(target, "diff", "--name-only", "-z", "--")
    untracked_paths = git_paths(
        target, "ls-files", "--others", "--exclude-standard", "-z", "--"
    )

    source_identity = {
        "selected_paths": [p.relative_to(target).as_posix() or "." for p in roots],
        "excluded_directories": sorted(EXCLUDED_DIRS),
        "max_file_bytes": args.max_file_bytes,
        "gitlinks": gitlinks(target),
        "files": files,
    }
    baseline_digest = hashlib.sha256(
        json.dumps(source_identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    provenance = {
        "target": str(target),
        "head": head,
        "tree": tree,
        "branch": branch,
        "status_porcelain_v2": status or "",
        "submodules": submodules.splitlines(),
        "remotes": remote_identities(target),
        "staged_paths": staged_paths,
        "unstaged_paths": unstaged_paths,
        "untracked_paths": untracked_paths,
        "artifact_inventory": classify_artifacts(files),
        **source_identity,
        "baseline_digest": baseline_digest,
    }
    document = {
        "schema_version": "2",
        "created_at": datetime.now(timezone.utc).isoformat(),
        **provenance,
        "provenance_digest": hashlib.sha256(
            json.dumps(provenance, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).hexdigest(),
    }
    output_abs.parent.mkdir(parents=True, exist_ok=True)
    if output_abs.exists() or output_abs.is_symlink():
        fail(f"refusing to replace immutable baseline: {output_abs}")
    fd, temp_name = tempfile.mkstemp(prefix=f".{output_abs.name}.", dir=output_abs.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temp_name, output_abs, follow_symlinks=False)
    except FileExistsError:
        fail(f"refusing to replace immutable baseline: {output_abs}")
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
    print(document["baseline_digest"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
