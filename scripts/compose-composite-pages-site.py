#!/usr/bin/env python3
"""Compose one complete GitHub Pages site from immutable preview and stable snapshots."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tempfile
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
COMPOSER_SPEC = importlib.util.spec_from_file_location(
    "_composite_pages_base_composer", SCRIPT_DIR / "compose-package-site.py"
)
if COMPOSER_SPEC is None or COMPOSER_SPEC.loader is None:  # pragma: no cover
    raise RuntimeError("cannot load compose-package-site.py")
C = importlib.util.module_from_spec(COMPOSER_SPEC)
COMPOSER_SPEC.loader.exec_module(C)

STABLE_PAGES_SCHEMA = "wukongim.stable_pages_publication/v1"
COMPOSITE_COMPOSITION_SCHEMA = "wukongim.composite_pages_composition/v1"
STABLE_PAGES_STATUS_SCHEMA = "wukongim.native_package_stable_pages_status/v1"
PREVIEW_ENTRYPOINT_PATH = "repo-preview"
STABLE_ENTRYPOINT_PATH = "repo"
SITE_LIMIT_BYTES = C.SITE_LIMIT_BYTES
SITE_WARNING_BYTES = C.SITE_WARNING_BYTES
SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RELEASE_VERSION_RE = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$")

UNPUBLISHED_BANNER = (
    "# UNPUBLISHED offline candidate; no public installation has been verified.\n"
)


class CompositePagesError(ValueError):
    """Raised when composite GitHub Pages composition violates a contract."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CompositePagesError(message)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def _load_json(path: Path, label: str) -> Any:
    try:
        return C.load_json(path, label)
    except (C.CompositionError, OSError) as error:
        raise CompositePagesError(str(error)) from error


def _read_regular(path: Path, label: str, maximum_bytes: int | None = None) -> bytes:
    try:
        return C.read_checked(path, label, maximum_bytes=maximum_bytes)
    except (C.CompositionError, OSError) as error:
        raise CompositePagesError(str(error)) from error


def _copy_exclusive(source: Path, destination: Path, label: str) -> int:
    try:
        metadata = source.lstat()
    except OSError as error:
        raise CompositePagesError(f"cannot stat {label}: {error}") from error
    require(
        stat.S_ISREG(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode),
        f"{label} must be a regular file",
    )
    require(not os.path.lexists(destination), f"composite Pages path collision: {destination.name}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as reader, os.fdopen(
        os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "wb"
    ) as writer:
        shutil.copyfileobj(reader, writer, length=1024 * 1024)
    return metadata.st_size


def _write_exclusive(destination: Path, data: bytes, label: str) -> int:
    require(not os.path.lexists(destination), f"composite Pages path collision for {label}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(
        os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "wb"
    ) as writer:
        writer.write(data)
    return len(data)


def render_published_repository_entrypoint(
    bootstrap: dict[str, Any],
    rpm_certificate_sha256: str,
    *,
    channel: str,
) -> bytes:
    """Render the published /repo (stable) or /repo-preview (preview) POSIX sh script."""
    require(channel in {"stable", "preview"}, f"unsupported entrypoint channel: {channel}")
    try:
        raw = C.repository_entrypoint_bytes(
            bootstrap, rpm_certificate_sha256, channel=channel
        )
    except C.CompositionError as error:
        raise CompositePagesError(str(error)) from error
    text = raw.decode("ascii")
    if channel == "stable":
        require(UNPUBLISHED_BANNER in text, "stable base entrypoint missing expected banner")
        text = text.replace(UNPUBLISHED_BANNER, "", 1)
    else:
        old_hint = f"{C.REPOSITORY_ORIGIN}/{C.REPOSITORY_ENTRYPOINT_PATH} | sudo sh"
        new_hint = f"{C.REPOSITORY_ORIGIN}/{PREVIEW_ENTRYPOINT_PATH} | sudo sh"
        require(old_hint in text, "preview entrypoint missing root command hint")
        text = text.replace(old_hint, new_hint, 1)
    rendered = text.encode("ascii")
    require(0 < len(rendered) <= C.MAX_REPOSITORY_ENTRYPOINT_BYTES, "entrypoint exceeds size limit")
    return rendered


def _iter_regular_files(root: Path, label: str) -> list[str]:
    require(root.is_dir() and not root.is_symlink(), f"{label} must be a directory")
    paths: list[str] = []
    for current, dirs, files in os.walk(root):
        dirs.sort()
        files.sort()
        current_path = Path(current)
        for name in dirs:
            child = current_path / name
            require(not child.is_symlink(), f"{label} contains symlink directory: {child}")
        for name in files:
            child = current_path / name
            metadata = child.lstat()
            require(
                stat.S_ISREG(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode),
                f"{label} contains non-regular file: {child}",
            )
            paths.append(child.relative_to(root).as_posix())
    return sorted(paths)


def _render_composite_index(stable_version: str, preview_version: str) -> bytes:
    return (
        "<!doctype html>\n"
        '<meta charset="utf-8">\n'
        "<title>WuKongIM Linux packages</title>\n"
        "<h1>WuKongIM Linux packages</h1>\n"
        f"<p>Signed APT and RPM repositories are ready for Stable ({stable_version}) "
        f"and Preview ({preview_version}).</p>\n"
        "<h2>Stable channel (default)</h2>\n"
        "<pre>curl -fsSL https://packages.githubim.com/repo | sudo sh</pre>\n"
        "<h2>Preview channel</h2>\n"
        "<pre>curl -fsSL https://packages.githubim.com/repo-preview | sudo sh</pre>\n"
    ).encode("utf-8")


def compose_composite_pages_site(
    *,
    preview_root: Path,
    stable_root: Path,
    stable_pages_path: Path,
    control_sha: str,
    apt_preview_cert: Path,
    rpm_preview_cert: Path,
    apt_stable_cert: Path,
    rpm_stable_cert: Path,
    output_dir: Path,
    site_limit_override: int | None = None,
) -> dict[str, Any]:
    """Combine verified immutable preview and stable snapshots into one Pages site."""
    require(
        isinstance(control_sha, str) and SHA1_RE.fullmatch(control_sha) is not None,
        "control_sha must be a 40-hex commit SHA",
    )
    require(not os.path.lexists(output_dir), f"output directory already exists: {output_dir}")

    manifest = _load_json(stable_pages_path, "stable-pages manifest")
    require(isinstance(manifest, dict), "stable-pages manifest must be an object")
    require(
        manifest.get("schema") == STABLE_PAGES_SCHEMA,
        f"stable-pages schema must be {STABLE_PAGES_SCHEMA}",
    )
    require(manifest.get("enabled") is True and manifest.get("status") == "ready",
            "stable-pages manifest must be enabled and ready")
    stable_entry = manifest.get("stable")
    require(isinstance(stable_entry, dict), "stable-pages stable entry must be an object")
    preview_audit_id = manifest.get("preview_audit_release_id")
    stable_audit_id = stable_entry.get("audit_release_id")
    stable_version = stable_entry.get("version")
    require(
        type(preview_audit_id) is int and preview_audit_id > 0,
        "stable-pages preview_audit_release_id is invalid",
    )
    require(
        type(stable_audit_id) is int and stable_audit_id > 0 and stable_audit_id != preview_audit_id,
        "stable-pages stable.audit_release_id is invalid",
    )
    require(
        isinstance(stable_version, str) and RELEASE_VERSION_RE.fullmatch(stable_version) is not None,
        "stable-pages stable.version must be strict release SemVer",
    )

    site_limit = site_limit_override if site_limit_override is not None else manifest["site_limit_bytes"]
    site_warning = manifest["site_warning_bytes"]
    require(type(site_limit) is int and site_limit > 0, "site_limit_bytes is invalid")
    require(type(site_warning) is int and site_warning > 0, "site_warning_bytes is invalid")

    # Verify preview snapshot anchors.
    preview_site = preview_root / "site"
    preview_snapshot = _load_json(preview_root / "audit/snapshot.json", "preview snapshot")
    require(
        preview_snapshot.get("audit_release_id") == preview_audit_id,
        "preview audit_release_id differs from stable-pages manifest",
    )
    preview_status_bytes = _read_regular(preview_site / "status.json", "preview status.json", C.MAX_METADATA_BYTES)
    preview_status = json.loads(preview_status_bytes.decode("utf-8"))
    require(
        preview_status.get("audit_release_id") == preview_audit_id,
        "preview status.json audit_release_id differs from stable-pages manifest",
    )
    preview_bootstrap_bytes = _read_regular(
        preview_site / "bootstrap/manifest.json", "preview bootstrap manifest", C.MAX_METADATA_BYTES
    )
    preview_bootstrap = json.loads(preview_bootstrap_bytes.decode("utf-8"))

    # Verify stable snapshot anchors.
    stable_site = stable_root / "site"
    stable_snapshot_bytes = _read_regular(
        stable_root / "audit/snapshot.json", "stable snapshot", C.MAX_METADATA_BYTES
    )
    stable_snapshot_sha = _sha256_bytes(stable_snapshot_bytes)
    require(
        stable_snapshot_sha == stable_entry.get("snapshot_sha256"),
        "stable snapshot SHA-256 differs from stable-pages manifest",
    )
    stable_plan_bytes = _read_regular(
        stable_root / "audit/plan.json", "stable plan", C.MAX_METADATA_BYTES
    )
    require(
        _sha256_bytes(stable_plan_bytes) == stable_entry.get("plan_sha256"),
        "stable plan SHA-256 differs from stable-pages manifest",
    )
    stable_snapshot = json.loads(stable_snapshot_bytes.decode("utf-8"))
    stable_releases = stable_snapshot.get("releases") or []
    require(
        any(item.get("version") == stable_version for item in stable_releases),
        "stable snapshot does not contain reviewed target version",
    )
    stable_bootstrap_bytes = _read_regular(
        stable_site / "bootstrap/manifest.json", "stable bootstrap manifest", C.MAX_METADATA_BYTES
    )
    stable_bootstrap = json.loads(stable_bootstrap_bytes.decode("utf-8"))

    # Verify all four reviewed public certificates against the snapshot trees.
    certs = {
        "apt-preview": (_read_regular(apt_preview_cert, "reviewed apt-preview cert", 1024 * 1024),
                        preview_site / "keys/apt-preview.asc"),
        "rpm-preview": (_read_regular(rpm_preview_cert, "reviewed rpm-preview cert", 1024 * 1024),
                        preview_site / "keys/rpm-preview.asc"),
        "apt-stable": (_read_regular(apt_stable_cert, "reviewed apt-stable cert", 1024 * 1024),
                       stable_site / "keys/apt-stable.asc"),
        "rpm-stable": (_read_regular(rpm_stable_cert, "reviewed rpm-stable cert", 1024 * 1024),
                       stable_site / "keys/rpm-stable.asc"),
    }
    for label, (reviewed_bytes, snapshot_cert_path) in certs.items():
        actual_bytes = _read_regular(snapshot_cert_path, f"snapshot {label} cert", 1024 * 1024)
        require(actual_bytes == reviewed_bytes, f"snapshot {label} public certificate differs from reviewed key")

    stable_prefix = f"snapshots/stable/r{stable_audit_id}-{stable_snapshot_sha}"
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".composite-pages-", dir=output_dir.parent))
    try:
        total_bytes = 0
        file_count = 0

        # 1. Copy preview site verbatim except replaced top-level entrypoints.
        preview_skip = {"repo", "index.html", "status.json"}
        for relative in _iter_regular_files(preview_site, "preview site"):
            if relative in preview_skip:
                continue
            total_bytes += _copy_exclusive(
                preview_site / relative,
                stage / relative,
                f"preview {relative}",
            )
            file_count += 1

        # 2. Overlay stable files with zero payload duplication and zero collisions.
        for relative in _iter_regular_files(stable_site, "stable site"):
            if relative in {"repo", "index.html", "status.json", "signing-manifest.txt"}:
                continue
            if relative == "bootstrap/manifest.json":
                # Keep preview's /bootstrap/manifest.json; expose stable manifest at both
                # /bootstrap/stable-manifest.json and /snapshots/stable/.../site/bootstrap/manifest.json.
                total_bytes += _copy_exclusive(
                    stable_site / relative,
                    stage / "bootstrap/stable-manifest.json",
                    "stable bootstrap manifest",
                )
                file_count += 1
                total_bytes += _copy_exclusive(
                    stable_site / relative,
                    stage / stable_prefix / "site/bootstrap/manifest.json",
                    "stable snapshot bootstrap manifest",
                )
                file_count += 1
                continue
            if relative.startswith("rpm/stable/el/9/x86_64/"):
                # Serve signed stable RPM repository only under the immutable snapshot prefix;
                # /rpm/stable/el/9/x86_64/mirrorlist redirects DNF directly to this directory.
                total_bytes += _copy_exclusive(
                    stable_site / relative,
                    stage / stable_prefix / "site" / relative,
                    f"stable RPM {relative}",
                )
                file_count += 1
                continue
            if relative.startswith(("keys/", "apt/", "bootstrap/")):
                total_bytes += _copy_exclusive(
                    stable_site / relative,
                    stage / relative,
                    f"stable {relative}",
                )
                file_count += 1
                continue
            raise CompositePagesError(f"unexpected file in stable snapshot site: {relative}")

        # Expose the small (~2 KiB) stable APT bootstrap package at its snapshot path too,
        # matching validate-production-package-clients.py's stable verification checks.
        stable_apt_boot_rel = stable_bootstrap["packages"]["apt"]["repository_path"]
        total_bytes += _copy_exclusive(
            stable_site / stable_apt_boot_rel,
            stage / stable_prefix / "site" / stable_apt_boot_rel,
            "stable snapshot APT bootstrap",
        )
        file_count += 1

        # Add APT by-hash/SHA512 aliases for stable Packages and Packages.gz (preferred by APT).
        for filename in ("Packages", "Packages.gz"):
            index_rel = f"apt/dists/stable/main/binary-amd64/{filename}"
            raw = _read_regular(stable_site / index_rel, f"stable APT {filename}", C.MAX_METADATA_BYTES)
            alias_rel = f"apt/dists/stable/main/binary-amd64/by-hash/SHA512/{hashlib.sha512(raw).hexdigest()}"
            total_bytes += _write_exclusive(stage / alias_rel, raw, f"stable APT SHA512 alias {filename}")
            file_count += 1

        # Generate the stable RPM mirrorlist pointing at the immutable snapshot prefix.
        mirrorlist_bytes = (
            f"{C.REPOSITORY_ORIGIN}/{stable_prefix}/site/rpm/stable/el/9/x86_64/\n"
        ).encode("ascii")
        total_bytes += _write_exclusive(
            stage / "rpm/stable/el/9/x86_64/mirrorlist",
            mirrorlist_bytes,
            "stable RPM mirrorlist",
        )
        file_count += 1

        # Publish /signing-manifest-stable.txt with STAGE=published.
        stable_signing_manifest = _read_regular(
            stable_site / "signing-manifest.txt", "stable signing-manifest.txt", C.MAX_METADATA_BYTES
        ).decode("ascii")
        stable_signing_manifest = stable_signing_manifest.replace(
            "STAGE=offline_candidate\n", "STAGE=published\n"
        )
        total_bytes += _write_exclusive(
            stage / "signing-manifest-stable.txt",
            stable_signing_manifest.encode("ascii"),
            "signing-manifest-stable.txt",
        )
        file_count += 1

        # Publish /repo (Stable default) and /repo-preview (Preview).
        stable_repo_bytes = render_published_repository_entrypoint(
            stable_bootstrap, _sha256_bytes(certs["rpm-stable"][0]), channel="stable"
        )
        preview_repo_bytes = render_published_repository_entrypoint(
            preview_bootstrap, _sha256_bytes(certs["rpm-preview"][0]), channel="preview"
        )
        total_bytes += _write_exclusive(stage / STABLE_ENTRYPOINT_PATH, stable_repo_bytes, "/repo")
        file_count += 1
        total_bytes += _write_exclusive(stage / PREVIEW_ENTRYPOINT_PATH, preview_repo_bytes, "/repo-preview")
        file_count += 1

        # Keep /status.json compatible with preview validators; publish /stable-status.json for stable.
        total_bytes += _write_exclusive(stage / "status.json", preview_status_bytes, "status.json")
        file_count += 1

        index_bytes = _render_composite_index(stable_version, preview_status["target_version"])
        total_bytes += _write_exclusive(stage / "index.html", index_bytes, "index.html")
        file_count += 1

        # Reserve /stable-status.json last so it records the final composed size (including itself).
        stable_status_base = {
            "schema": STABLE_PAGES_STATUS_SCHEMA,
            "channel": "stable",
            "apt": True,
            "rpm": True,
            "reason": "ready",
            "audit_release_id": stable_audit_id,
            "preview_audit_release_id": preview_audit_id,
            "control_sha": control_sha,
            "seal_control_sha": stable_entry["seal_control_sha"],
            "candidate_control_sha": stable_entry["candidate_control_sha"],
            "snapshot_sha256": stable_snapshot_sha,
            "target_version": stable_version,
            "mirrorlist_sha256": _sha256_bytes(mirrorlist_bytes),
            "repo_sha256": _sha256_bytes(stable_repo_bytes),
            "repo_preview_sha256": _sha256_bytes(preview_repo_bytes),
            "site_size_bytes": total_bytes,
        }
        stable_status_bytes = _canonical_json(stable_status_base)
        stable_status_base["site_size_bytes"] = total_bytes + len(stable_status_bytes)
        stable_status_bytes = _canonical_json(stable_status_base)
        if stable_status_base["site_size_bytes"] != total_bytes + len(stable_status_bytes):
            stable_status_base["site_size_bytes"] = total_bytes + len(stable_status_bytes)
            stable_status_bytes = _canonical_json(stable_status_base)
        total_bytes += _write_exclusive(
            stage / "stable-status.json", stable_status_bytes, "stable-status.json"
        )
        file_count += 1

        require(
            total_bytes <= site_limit,
            f"composite Pages site size {total_bytes} exceeds the hard Pages limit {site_limit}",
        )
        capacity_warning = total_bytes >= site_warning

        os.chmod(stage, 0o755)
        require(not os.path.lexists(output_dir), f"output directory appeared concurrently: {output_dir}")
        os.rename(stage, output_dir)
    except BaseException:
        if os.path.lexists(stage):
            shutil.rmtree(stage)
        raise

    return {
        "schema": COMPOSITE_COMPOSITION_SCHEMA,
        "control_sha": control_sha,
        "preview_audit_release_id": preview_audit_id,
        "stable_audit_release_id": stable_audit_id,
        "stable_version": stable_version,
        "stable_snapshot_sha256": stable_snapshot_sha,
        "stable_prefix": stable_prefix,
        "file_count": file_count,
        "site_size_bytes": total_bytes,
        "site_warning_bytes": site_warning,
        "site_limit_bytes": site_limit,
        "capacity_warning": capacity_warning,
        "repo_sha256": _sha256_bytes(stable_repo_bytes),
        "repo_preview_sha256": _sha256_bytes(preview_repo_bytes),
        "stable_status_sha256": _sha256_bytes(stable_status_bytes),
        "mirrorlist_sha256": _sha256_bytes(mirrorlist_bytes),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preview-root", required=True, type=Path)
    parser.add_argument("--stable-root", required=True, type=Path)
    parser.add_argument("--stable-pages", required=True, type=Path)
    parser.add_argument("--control-sha", required=True)
    parser.add_argument("--apt-preview-cert", required=True, type=Path)
    parser.add_argument("--rpm-preview-cert", required=True, type=Path)
    parser.add_argument("--apt-stable-cert", required=True, type=Path)
    parser.add_argument("--rpm-stable-cert", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        summary = compose_composite_pages_site(
            preview_root=args.preview_root,
            stable_root=args.stable_root,
            stable_pages_path=args.stable_pages,
            control_sha=args.control_sha,
            apt_preview_cert=args.apt_preview_cert,
            rpm_preview_cert=args.rpm_preview_cert,
            apt_stable_cert=args.apt_stable_cert,
            rpm_stable_cert=args.rpm_stable_cert,
            output_dir=args.output_dir,
        )
    except CompositePagesError as error:
        print(f"composite Pages composition failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
