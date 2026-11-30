#!/usr/bin/env python3
"""Unit tests for GitHub Pages composite preview + stable publication."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def sample_stable_pages(
    *,
    enabled: bool = True,
    preview_audit_id: int = 462254390,
    stable_audit_id: int = 500000001,
    version: str = "3.0.0",
    snapshot_sha: str | None = None,
    plan_sha: str | None = None,
) -> dict:
    if not enabled:
        return {
            "schema": "wukongim.stable_pages_publication/v1",
            "enabled": False,
            "status": "awaiting_first_release",
            "site_limit_bytes": 786432000,
            "site_warning_bytes": 629145600,
            "preview_audit_release_id": None,
            "stable": None,
        }
    snap = snapshot_sha or ("a" * 64)
    plan = plan_sha or ("b" * 64)
    return {
        "schema": "wukongim.stable_pages_publication/v1",
        "enabled": True,
        "status": "ready",
        "site_limit_bytes": 786432000,
        "site_warning_bytes": 629145600,
        "preview_audit_release_id": preview_audit_id,
        "stable": {
            "version": version,
            "source_sha": "1" * 40,
            "source_release_id": 470000001,
            "audit_release_id": stable_audit_id,
            "seal_control_sha": "2" * 40,
            "candidate_control_sha": "3" * 40,
            "snapshot_sha256": snap,
            "plan_sha256": plan,
            "archive_name": f"wukongim-stable-{version}-{snap}-candidate-site.tar",
            "archive_sha256": "c" * 64,
            "archive_size": 1024,
            "receipt_name": f"wukongim-stable-{version}-{snap}-candidate-receipt.json",
            "receipt_sha256": "d" * 64,
            "receipt_size": 512,
        },
    }


def make_bootstrap_manifest(channel: str, apt_bytes: bytes, rpm_bytes: bytes) -> dict:
    suffix = "-stable" if channel == "stable" else ""
    apt_file = f"wukongim-archive-keyring{suffix}_1.1.0_all.deb"
    rpm_file = f"wukongim-release{suffix}-1.1.0-1.noarch.rpm"
    schema = (
        "wukongim.stable_candidate_bootstrap_inventory/v1"
        if channel == "stable"
        else "wukongim.native_package_bootstrap_inventory/v1"
    )
    return {
        "schema": schema,
        "version": "1.1.0",
        "packages": {
            "apt": {
                "name": f"wukongim-archive-keyring{suffix}",
                "version": "1.1.0",
                "architecture": "all",
                "filename": apt_file,
                "repository_path": f"apt/pool/main/w/wukongim/{apt_file}",
                "download_path": f"bootstrap/{apt_file}",
                "source_sha256": sha256_bytes(apt_bytes),
                "source_size": len(apt_bytes),
                "published_sha256": sha256_bytes(apt_bytes),
                "published_size": len(apt_bytes),
                "new": True,
            },
            "rpm": {
                "name": f"wukongim-release{suffix}",
                "version": "1.1.0",
                "architecture": "noarch",
                "filename": rpm_file,
                "repository_path": f"rpm/{channel}/el/9/x86_64/Packages/{rpm_file}",
                "download_path": f"bootstrap/{rpm_file}",
                "source_sha256": sha256_bytes(rpm_bytes),
                "source_size": len(rpm_bytes),
                "published_sha256": sha256_bytes(rpm_bytes),
                "published_size": len(rpm_bytes),
                "new": True,
            },
        },
    }


def build_synthetic_snapshots(root: Path, *, deb_size: int = 32, rpm_size: int = 32) -> dict:
    preview_root = root / "preview-root"
    stable_root = root / "stable-root"
    certs = {
        "apt_preview": ROOT / "keys/apt-preview.asc",
        "rpm_preview": ROOT / "keys/rpm-preview.asc",
        "apt_stable": ROOT / "keys/apt-stable.asc",
        "rpm_stable": ROOT / "keys/rpm-stable.asc",
    }
    p_apt_boot = b"preview-apt-bootstrap"
    p_rpm_boot = b"preview-rpm-bootstrap"
    p_boot = make_bootstrap_manifest("preview", p_apt_boot, p_rpm_boot)
    p_status = {
        "schema": "wukongim.native_package_repository_status/v2",
        "apt": True,
        "rpm": True,
        "reason": "ready",
        "audit_release_id": 462254390,
        "control_sha": "4" * 40,
        "snapshot_sha256": "e" * 64,
        "operation": "add_release",
        "target_version": "3.0.0-beta.30",
    }
    p_snapshot = {
        "schema": "wukongim.native_package_snapshot/v3",
        "audit_release_id": 462254390,
        "control_sha": "4" * 40,
    }
    write_file(preview_root / "audit/snapshot.json", canonical_json(p_snapshot))
    write_file(preview_root / "site/status.json", canonical_json(p_status))
    write_file(preview_root / "site/index.html", b"<!doctype html><title>preview</title>\n")
    write_file(preview_root / "site/repo", b"#!/bin/sh\n# preview repo\n")
    write_file(preview_root / "site/signing-manifest.txt", b"TEST_ONLY=false\n")
    write_file(preview_root / "site/keys/apt-preview.asc", certs["apt_preview"].read_bytes())
    write_file(preview_root / "site/keys/rpm-preview.asc", certs["rpm_preview"].read_bytes())
    write_file(preview_root / "site/bootstrap/manifest.json", canonical_json(p_boot))
    write_file(preview_root / "site" / p_boot["packages"]["apt"]["download_path"], p_apt_boot)
    write_file(preview_root / "site" / p_boot["packages"]["apt"]["repository_path"], p_apt_boot)
    write_file(preview_root / "site" / p_boot["packages"]["rpm"]["download_path"], p_rpm_boot)
    write_file(preview_root / "site" / p_boot["packages"]["rpm"]["repository_path"], p_rpm_boot)
    write_file(preview_root / "site/apt/dists/preview/InRelease", b"preview-inrelease\n")
    write_file(preview_root / "site/apt/dists/preview/Release", b"preview-release\n")
    write_file(preview_root / "site/apt/pool/main/w/wukongim/wukongim_3.0.0~beta.30_linux_amd64.deb", b"p" * deb_size)
    write_file(preview_root / "site/rpm/preview/el/9/x86_64/repodata/repomd.xml", b"<repomd/>\n")
    write_file(preview_root / "site/rpm/preview/el/9/x86_64/Packages/wukongim_3.0.0_beta.30_linux_amd64.rpm", b"q" * rpm_size)

    s_apt_boot = b"stable-apt-bootstrap"
    s_rpm_boot = b"stable-rpm-bootstrap"
    s_boot = make_bootstrap_manifest("stable", s_apt_boot, s_rpm_boot)
    s_packages = b"Package: wukongim\nVersion: 3.0.0\n"
    s_packages_gz = b"gzip-packages-bytes"
    s_deb = b"s" * deb_size
    s_rpm = b"r" * rpm_size
    s_snapshot_obj = {
        "schema": "wukongim.stable_candidate_snapshot/v1",
        "audit_release_id": None,
        "control_sha": "3" * 40,
        "releases": [
            {
                "version": "3.0.0",
                "source_sha": "1" * 40,
                "source_release_id": 470000001,
                "package_release_id": None,
                "deb_sha256": sha256_bytes(s_deb),
                "rpm_sha256": sha256_bytes(s_rpm),
                "state": "active",
                "not_before": None,
            }
        ],
    }
    s_snapshot_bytes = canonical_json(s_snapshot_obj)
    s_snapshot_sha = sha256_bytes(s_snapshot_bytes)
    s_plan_bytes = canonical_json({"schema": "wukongim.stable_candidate_plan/v1", "target_version": "3.0.0"})
    s_plan_sha = sha256_bytes(s_plan_bytes)

    write_file(stable_root / "audit/snapshot.json", s_snapshot_bytes)
    write_file(stable_root / "audit/plan.json", s_plan_bytes)
    write_file(stable_root / "site/status.json", canonical_json({"schema": "wukongim.native_package_repository_status/v3", "reason": "offline_candidate"}))
    write_file(stable_root / "site/index.html", b"<!doctype html><title>candidate</title>\n")
    write_file(stable_root / "site/repo", b"#!/bin/sh\n# UNPUBLISHED\n")
    write_file(
        stable_root / "site/signing-manifest.txt",
        b"TEST_ONLY=false\nAPT_RELEASE=apt/dists/stable/Release\nRPM_REPOSITORY=rpm/stable/el/9/x86_64\nSTAGE=offline_candidate\n",
    )
    write_file(stable_root / "site/keys/apt-stable.asc", certs["apt_stable"].read_bytes())
    write_file(stable_root / "site/keys/rpm-stable.asc", certs["rpm_stable"].read_bytes())
    write_file(stable_root / "site/bootstrap/manifest.json", canonical_json(s_boot))
    write_file(stable_root / "site" / s_boot["packages"]["apt"]["download_path"], s_apt_boot)
    write_file(stable_root / "site" / s_boot["packages"]["apt"]["repository_path"], s_apt_boot)
    write_file(stable_root / "site" / s_boot["packages"]["rpm"]["download_path"], s_rpm_boot)
    write_file(stable_root / "site" / s_boot["packages"]["rpm"]["repository_path"], s_rpm_boot)
    write_file(stable_root / "site/apt/dists/stable/InRelease", b"stable-inrelease\n")
    write_file(stable_root / "site/apt/dists/stable/Release", b"stable-release\n")
    write_file(stable_root / "site/apt/dists/stable/Release.gpg", b"stable-release-gpg\n")
    write_file(stable_root / "site/apt/dists/stable/main/binary-amd64/Packages", s_packages)
    write_file(stable_root / "site/apt/dists/stable/main/binary-amd64/Packages.gz", s_packages_gz)
    write_file(stable_root / "site/apt/pool/main/w/wukongim/wukongim_3.0.0_linux_amd64.deb", s_deb)
    write_file(stable_root / "site/rpm/stable/el/9/x86_64/repodata/repomd.xml", b"<repomd-stable/>\n")
    write_file(stable_root / "site/rpm/stable/el/9/x86_64/repodata/repomd.xml.asc", b"sig\n")
    write_file(stable_root / "site/rpm/stable/el/9/x86_64/Packages/wukongim_3.0.0_linux_amd64.rpm", s_rpm)

    manifest_path = root / "stable-pages.json"
    manifest = sample_stable_pages(
        enabled=True,
        preview_audit_id=462254390,
        stable_audit_id=500000001,
        version="3.0.0",
        snapshot_sha=s_snapshot_sha,
        plan_sha=s_plan_sha,
    )
    write_file(manifest_path, canonical_json(manifest))
    return {
        "preview_root": preview_root,
        "stable_root": stable_root,
        "manifest_path": manifest_path,
        "manifest": manifest,
        "certs": certs,
        "s_packages": s_packages,
        "s_packages_gz": s_packages_gz,
        "s_boot": s_boot,
        "p_boot": p_boot,
        "s_snapshot_sha": s_snapshot_sha,
    }


class ValidateStablePagesControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = load_module("validate_control_stable_pages", "validate-control.py")
        self.temp = tempfile.TemporaryDirectory(prefix="wk-stable-pages-ctrl-")
        self.root = Path(self.temp.name) / "repo"
        shutil.copytree(ROOT / "manifests", self.root / "manifests")
        shutil.copytree(ROOT / "keys", self.root / "keys")
        shutil.copytree(ROOT / "site", self.root / "site")
        channels = json.loads((self.root / "manifests/channels.json").read_text(encoding="utf-8"))
        self.preview_audit_id = channels["channels"]["preview"]["publication"]["audit_release_id"]
        self.channels = channels

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write_stable_pages(self, data: object) -> None:
        write_file(self.root / "manifests/stable-pages.json", canonical_json(data))

    def test_absent_stable_pages_manifest_remains_valid_for_historical_roots(self) -> None:
        path = self.root / "manifests/stable-pages.json"
        if path.exists():
            path.unlink()
        result = self.validator.validate_stable_pages(self.root, self.channels)
        self.assertIsNone(result)

    def test_disabled_stable_pages_manifest_is_valid(self) -> None:
        self._write_stable_pages(sample_stable_pages(enabled=False))
        result = self.validator.validate_stable_pages(self.root, self.channels)
        self.assertIsNotNone(result)
        self.assertFalse(result["enabled"])

    def test_enabled_stable_pages_manifest_is_valid(self) -> None:
        self._write_stable_pages(sample_stable_pages(enabled=True, preview_audit_id=self.preview_audit_id))
        result = self.validator.validate_stable_pages(self.root, self.channels)
        self.assertIsNotNone(result)
        self.assertTrue(result["enabled"])
        self.assertEqual(result["stable"]["version"], "3.0.0")

    def test_rejects_disabled_with_non_null_stable(self) -> None:
        data = sample_stable_pages(enabled=False)
        data["stable"] = sample_stable_pages(enabled=True, preview_audit_id=self.preview_audit_id)["stable"]
        self._write_stable_pages(data)
        with self.assertRaisesRegex(self.validator.ContractError, "disabled stable-pages"):
            self.validator.validate_stable_pages(self.root, self.channels)

    def test_rejects_enabled_with_mismatched_preview_audit_id(self) -> None:
        self._write_stable_pages(sample_stable_pages(enabled=True, preview_audit_id=self.preview_audit_id + 1))
        with self.assertRaisesRegex(self.validator.ContractError, "preview_audit_release_id"):
            self.validator.validate_stable_pages(self.root, self.channels)

    def test_rejects_enabled_with_prerelease_version(self) -> None:
        self._write_stable_pages(
            sample_stable_pages(enabled=True, preview_audit_id=self.preview_audit_id, version="3.0.0-beta.31")
        )
        with self.assertRaisesRegex(self.validator.ContractError, "strict release SemVer"):
            self.validator.validate_stable_pages(self.root, self.channels)

    def test_rejects_enabled_when_stable_audit_equals_preview_audit(self) -> None:
        self._write_stable_pages(
            sample_stable_pages(
                enabled=True,
                preview_audit_id=self.preview_audit_id,
                stable_audit_id=self.preview_audit_id,
            )
        )
        with self.assertRaisesRegex(self.validator.ContractError, "must differ from preview"):
            self.validator.validate_stable_pages(self.root, self.channels)

    def test_rejects_enabled_with_wrong_archive_name(self) -> None:
        data = sample_stable_pages(enabled=True, preview_audit_id=self.preview_audit_id)
        data["stable"]["archive_name"] = "wrong.tar"
        self._write_stable_pages(data)
        with self.assertRaisesRegex(self.validator.ContractError, "archive_name"):
            self.validator.validate_stable_pages(self.root, self.channels)

    def test_rejects_enabled_without_stable_public_keys(self) -> None:
        (self.root / "manifests/stable-public-keys.json").unlink()
        self._write_stable_pages(sample_stable_pages(enabled=True, preview_audit_id=self.preview_audit_id))
        with self.assertRaisesRegex(self.validator.ContractError, "stable-public-keys.json"):
            self.validator.validate_stable_pages(self.root, self.channels)

    def test_rejects_modified_site_limit_bytes(self) -> None:
        data = sample_stable_pages(enabled=False)
        data["site_limit_bytes"] = 999999999
        self._write_stable_pages(data)
        with self.assertRaisesRegex(self.validator.ContractError, "site_limit_bytes"):
            self.validator.validate_stable_pages(self.root, self.channels)


class ComposeCompositePagesSiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.composer = load_module("compose_composite_pages", "compose-composite-pages-site.py")
        self.temp = tempfile.TemporaryDirectory(prefix="wk-composite-pages-")
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_composes_preview_and_stable_without_payload_duplication(self) -> None:
        fx = build_synthetic_snapshots(self.root)
        out = self.root / "out-site"
        summary = self.composer.compose_composite_pages_site(
            preview_root=fx["preview_root"],
            stable_root=fx["stable_root"],
            stable_pages_path=fx["manifest_path"],
            control_sha="5" * 40,
            apt_preview_cert=fx["certs"]["apt_preview"],
            rpm_preview_cert=fx["certs"]["rpm_preview"],
            apt_stable_cert=fx["certs"]["apt_stable"],
            rpm_stable_cert=fx["certs"]["rpm_stable"],
            output_dir=out,
        )
        self.assertEqual(summary["schema"], "wukongim.composite_pages_composition/v1")
        self.assertEqual(summary["stable_version"], "3.0.0")
        self.assertFalse(summary["capacity_warning"])

        # /repo is published Stable; /repo-preview is published Preview.
        repo_text = (out / "repo").read_text(encoding="ascii")
        self.assertIn("wukongim-archive-keyring-stable_1.1.0_all.deb", repo_text)
        self.assertIn("wukongim-release-stable-1.1.0-1.noarch.rpm", repo_text)
        self.assertIn("/keys/rpm-stable.asc", repo_text)
        self.assertIn("https://packages.githubim.com/repo | sudo sh", repo_text)
        self.assertNotIn("UNPUBLISHED", repo_text)

        preview_repo_text = (out / "repo-preview").read_text(encoding="ascii")
        self.assertIn("wukongim-archive-keyring_1.1.0_all.deb", preview_repo_text)
        self.assertIn("wukongim-release-1.1.0-1.noarch.rpm", preview_repo_text)
        self.assertIn("/keys/rpm-preview.asc", preview_repo_text)
        self.assertIn("https://packages.githubim.com/repo-preview | sudo sh", preview_repo_text)

        # Stable APT + SHA512 by-hash aliases and non-duplicated DEB.
        self.assertTrue((out / "apt/dists/stable/InRelease").is_file())
        self.assertTrue((out / "apt/dists/preview/InRelease").is_file())
        pkg_sha512 = hashlib.sha512(fx["s_packages"]).hexdigest()
        gz_sha512 = hashlib.sha512(fx["s_packages_gz"]).hexdigest()
        self.assertEqual(
            (out / "apt/dists/stable/main/binary-amd64/by-hash/SHA512" / pkg_sha512).read_bytes(),
            fx["s_packages"],
        )
        self.assertEqual(
            (out / "apt/dists/stable/main/binary-amd64/by-hash/SHA512" / gz_sha512).read_bytes(),
            fx["s_packages_gz"],
        )
        self.assertTrue((out / "apt/pool/main/w/wukongim/wukongim_3.0.0_linux_amd64.deb").is_file())
        prefix = f"snapshots/stable/r500000001-{fx['s_snapshot_sha']}"
        self.assertFalse(
            (out / prefix / "site/apt/pool/main/w/wukongim/wukongim_3.0.0_linux_amd64.deb").exists()
        )

        # Stable RPM mirrorlist points into immutable snapshot prefix, without duplicating RPM at /rpm/stable/.../Packages.
        expected_mirror = f"https://packages.githubim.com/{prefix}/site/rpm/stable/el/9/x86_64/\n"
        self.assertEqual((out / "rpm/stable/el/9/x86_64/mirrorlist").read_text(encoding="ascii"), expected_mirror)
        self.assertTrue((out / prefix / "site/rpm/stable/el/9/x86_64/Packages/wukongim_3.0.0_linux_amd64.rpm").is_file())
        self.assertFalse((out / "rpm/stable/el/9/x86_64/Packages/wukongim_3.0.0_linux_amd64.rpm").exists())

        # Bootstrap + keys + statuses.
        self.assertTrue((out / prefix / "site/bootstrap/manifest.json").is_file())
        self.assertTrue((out / "bootstrap/stable-manifest.json").is_file())
        self.assertTrue((out / "bootstrap/manifest.json").is_file())
        self.assertEqual((out / "keys/apt-stable.asc").read_bytes(), fx["certs"]["apt_stable"].read_bytes())
        self.assertEqual((out / "keys/rpm-stable.asc").read_bytes(), fx["certs"]["rpm_stable"].read_bytes())
        self.assertEqual((out / "status.json").read_bytes(), (fx["preview_root"] / "site/status.json").read_bytes())

        stable_status = json.loads((out / "stable-status.json").read_text(encoding="utf-8"))
        self.assertEqual(stable_status["schema"], "wukongim.native_package_stable_pages_status/v1")
        self.assertEqual(stable_status["audit_release_id"], 500000001)
        self.assertEqual(stable_status["preview_audit_release_id"], 462254390)
        self.assertEqual(stable_status["target_version"], "3.0.0")
        self.assertEqual(stable_status["control_sha"], "5" * 40)
        self.assertEqual(stable_status["snapshot_sha256"], fx["s_snapshot_sha"])
        self.assertIn("STAGE=published\n", (out / "signing-manifest-stable.txt").read_text(encoding="ascii"))

    def test_rejects_disabled_stable_pages_manifest(self) -> None:
        fx = build_synthetic_snapshots(self.root)
        write_file(fx["manifest_path"], canonical_json(sample_stable_pages(enabled=False)))
        with self.assertRaisesRegex(self.composer.CompositePagesError, "must be enabled"):
            self.composer.compose_composite_pages_site(
                preview_root=fx["preview_root"],
                stable_root=fx["stable_root"],
                stable_pages_path=fx["manifest_path"],
                control_sha="5" * 40,
                apt_preview_cert=fx["certs"]["apt_preview"],
                rpm_preview_cert=fx["certs"]["rpm_preview"],
                apt_stable_cert=fx["certs"]["apt_stable"],
                rpm_stable_cert=fx["certs"]["rpm_stable"],
                output_dir=self.root / "out-disabled",
            )

    def test_rejects_mismatched_stable_snapshot_sha(self) -> None:
        fx = build_synthetic_snapshots(self.root)
        fx["manifest"]["stable"]["snapshot_sha256"] = "f" * 64
        fx["manifest"]["stable"]["archive_name"] = f"wukongim-stable-3.0.0-{'f'*64}-candidate-site.tar"
        fx["manifest"]["stable"]["receipt_name"] = f"wukongim-stable-3.0.0-{'f'*64}-candidate-receipt.json"
        write_file(fx["manifest_path"], canonical_json(fx["manifest"]))
        with self.assertRaisesRegex(self.composer.CompositePagesError, "snapshot SHA-256"):
            self.composer.compose_composite_pages_site(
                preview_root=fx["preview_root"],
                stable_root=fx["stable_root"],
                stable_pages_path=fx["manifest_path"],
                control_sha="5" * 40,
                apt_preview_cert=fx["certs"]["apt_preview"],
                rpm_preview_cert=fx["certs"]["rpm_preview"],
                apt_stable_cert=fx["certs"]["apt_stable"],
                rpm_stable_cert=fx["certs"]["rpm_stable"],
                output_dir=self.root / "out-bad-sha",
            )

    def test_rejects_mismatched_preview_audit_id(self) -> None:
        fx = build_synthetic_snapshots(self.root)
        fx["manifest"]["preview_audit_release_id"] = 999999
        write_file(fx["manifest_path"], canonical_json(fx["manifest"]))
        with self.assertRaisesRegex(self.composer.CompositePagesError, "preview audit_release_id"):
            self.composer.compose_composite_pages_site(
                preview_root=fx["preview_root"],
                stable_root=fx["stable_root"],
                stable_pages_path=fx["manifest_path"],
                control_sha="5" * 40,
                apt_preview_cert=fx["certs"]["apt_preview"],
                rpm_preview_cert=fx["certs"]["rpm_preview"],
                apt_stable_cert=fx["certs"]["apt_stable"],
                rpm_stable_cert=fx["certs"]["rpm_stable"],
                output_dir=self.root / "out-bad-preview",
            )

    def test_rejects_site_exceeding_hard_limit(self) -> None:
        fx = build_synthetic_snapshots(self.root, deb_size=4096, rpm_size=4096)
        with self.assertRaisesRegex(self.composer.CompositePagesError, "exceeds the hard Pages limit"):
            self.composer.compose_composite_pages_site(
                preview_root=fx["preview_root"],
                stable_root=fx["stable_root"],
                stable_pages_path=fx["manifest_path"],
                control_sha="5" * 40,
                apt_preview_cert=fx["certs"]["apt_preview"],
                rpm_preview_cert=fx["certs"]["rpm_preview"],
                apt_stable_cert=fx["certs"]["apt_stable"],
                rpm_stable_cert=fx["certs"]["rpm_stable"],
                output_dir=self.root / "out-too-big",
                site_limit_override=2048,
            )

    def test_rejects_existing_output_directory(self) -> None:
        fx = build_synthetic_snapshots(self.root)
        out = self.root / "already-exists"
        out.mkdir()
        with self.assertRaisesRegex(self.composer.CompositePagesError, "output directory already exists"):
            self.composer.compose_composite_pages_site(
                preview_root=fx["preview_root"],
                stable_root=fx["stable_root"],
                stable_pages_path=fx["manifest_path"],
                control_sha="5" * 40,
                apt_preview_cert=fx["certs"]["apt_preview"],
                rpm_preview_cert=fx["certs"]["rpm_preview"],
                apt_stable_cert=fx["certs"]["apt_stable"],
                rpm_stable_cert=fx["certs"]["rpm_stable"],
                output_dir=out,
            )


class ClientValidatorCompositeEntrypointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clients = load_module("validate_clients_stable_pages", "validate-production-package-clients.py")
        self.composer = load_module("compose_composite_pages_clients", "compose-composite-pages-site.py")

    def test_published_stable_entrypoint_validator_accepts_published_and_rejects_unpublished(self) -> None:
        rpm_cert = (ROOT / "keys/rpm-stable.asc").read_bytes()
        boot = make_bootstrap_manifest("stable", b"apt-boot", b"rpm-boot")
        published = self.composer.render_published_repository_entrypoint(
            boot, sha256_bytes(rpm_cert), channel="stable"
        )
        facts = self.clients._repository_entrypoint_facts(
            published, boot, rpm_cert, "stable /repo", channel="stable", published_composite=True
        )
        self.assertEqual(facts["path"], "repo")
        self.assertEqual(facts["sha256"], sha256_bytes(published))

        unpublished = self.clients.COMPOSER.repository_entrypoint_bytes(
            boot, sha256_bytes(rpm_cert), channel="stable"
        )
        with self.assertRaisesRegex(self.clients.ClientValidationError, "differs from reviewed bootstrap identities"):
            self.clients._repository_entrypoint_facts(
                unpublished, boot, rpm_cert, "stable /repo", channel="stable", published_composite=True
            )

    def test_published_preview_entrypoint_validator_accepts_repo_preview(self) -> None:
        rpm_cert = (ROOT / "keys/rpm-preview.asc").read_bytes()
        boot = make_bootstrap_manifest("preview", b"apt-boot", b"rpm-boot")
        published_preview = self.composer.render_published_repository_entrypoint(
            boot, sha256_bytes(rpm_cert), channel="preview"
        )
        facts = self.clients._repository_entrypoint_facts(
            published_preview,
            boot,
            rpm_cert,
            "preview /repo-preview",
            entrypoint_path="repo-preview",
        )
        self.assertEqual(facts["path"], "repo-preview")
        self.assertEqual(facts["sha256"], sha256_bytes(published_preview))


if __name__ == "__main__":
    unittest.main()
