#!/usr/bin/env python3
"""Operator helper: build, locally sign, verify, and archive a stable candidate on macOS/Linux.

Stable private signing subkeys stay strictly on the local workstation and are
mounted read-only into an offline, non-root signing toolchain container only for
the two isolated family signing calls. Nothing is published or mutated in Git.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check_secret_file(path: Path, label: str) -> Path:
    resolved = path.resolve(strict=True)
    st = resolved.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, f"{label} must be a single-link regular file")
    require((st.st_mode & 0o077) == 0, f"{label} must have mode 0600 (no group/other access)")
    return resolved


def run(cmd: list[str], *, env: dict[str, str] | None = None, stdout_path: Path | None = None) -> None:
    if stdout_path is not None:
        with stdout_path.open("wb") as out:
            subprocess.run(cmd, check=True, env=env, stdout=out)
    else:
        subprocess.run(cmd, check=True, env=env)


def docker_offline(image_ref: str, mounts: list[tuple[Path, str, str]], inner: list[str]) -> list[str]:
    cmd = [
        "docker", "run", "--rm", "--platform", "linux/amd64",
        "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--pids-limit", "256",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m",
    ]
    for host, container, mode in mounts:
        cmd.extend(["--volume", f"{host.resolve(strict=True)}:{container}:{mode}"])
    cmd.append(image_ref)
    cmd.extend(inner)
    return cmd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-release-id", required=True, type=int)
    parser.add_argument("--control-sha", required=True)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument("--apt-subkey-b64", required=True, type=Path)
    parser.add_argument("--apt-passphrase", required=True, type=Path)
    parser.add_argument("--rpm-subkey-b64", required=True, type=Path)
    parser.add_argument("--rpm-passphrase", required=True, type=Path)
    parser.add_argument("--token-env", default="GH_TOKEN")
    args = parser.parse_args(argv)

    require(not os.path.lexists(args.work_dir), f"work-dir already exists: {args.work_dir}")
    apt_key = check_secret_file(args.apt_subkey_b64, "apt-subkey-b64")
    apt_pass = check_secret_file(args.apt_passphrase, "apt-passphrase")
    rpm_key = check_secret_file(args.rpm_subkey_b64, "rpm-subkey-b64")
    rpm_pass = check_secret_file(args.rpm_passphrase, "rpm-passphrase")
    require(bool(os.environ.get(args.token_env)), f"environment variable {args.token_env} must be set")

    toolchain = json.loads((ROOT / "manifests/signing-toolchain.json").read_text(encoding="utf-8"))
    image_ref = f"{toolchain['image']}@{toolchain['digest']}"
    trusted = json.loads((ROOT / "manifests/trusted-toolchain.json").read_text(encoding="utf-8"))

    work = args.work_dir.resolve()
    work.mkdir(parents=True, mode=0o700)
    source_dir = work / "source"
    source_dir.mkdir(mode=0o755)
    tools_dir = work / "source-tools"
    tools_dir.mkdir(mode=0o755)
    stage_dir = work / "stage"
    stage_dir.mkdir(mode=0o777)
    os.chmod(stage_dir, 0o777)

    # 1. Resolve immutable stable source release and attestations.
    run(
        [
            sys.executable, str(ROOT / "scripts/resolve-source-release.py"),
            "--channel", "stable",
            "--release-id", str(args.source_release_id),
            "--output-dir", str(source_dir / "assets"),
            "--token-env", args.token_env,
        ],
        stdout_path=source_dir / "resolution.json",
    )
    run(
        [
            sys.executable, str(ROOT / "scripts/verify-source-attestations.py"),
            "--channel", "stable",
            "--receipt", str(source_dir / "resolution.json"),
            "--asset-dir", str(source_dir / "assets"),
            "--evidence-dir", str(source_dir / "attestations"),
        ],
        stdout_path=work / "attestation-verification.json",
    )

    # 2. Pull pinned signing toolchain and fetch digest-pinned builder scripts from WuKongIM/WuKongIM.
    run(["docker", "pull", "--platform", "linux/amd64", image_ref])
    for rel, expected_sha in trusted["files"].items():
        dst = tools_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        run(
            [
                "gh", "api", "-H", "Accept: application/vnd.github.raw+json",
                f"repos/{trusted['repository']}/contents/{rel}?ref={trusted['commit']}",
            ],
            stdout_path=dst,
        )
        require(sha256_file(dst) == expected_sha, f"trusted toolchain file digest mismatch: {rel}")
        os.chmod(dst, 0o555)

    # 3. Verify unsigned native package metadata offline inside the toolchain container.
    run(
        docker_offline(
            image_ref,
            [(ROOT, "/control", "ro"), (source_dir, "/source", "ro")],
            [
                "python3", "/control/scripts/verify-source-package-metadata.py",
                "--channel", "stable",
                "--receipt", "/source/resolution.json",
                "--asset-dir", "/source/assets",
            ],
        ),
        stdout_path=source_dir / "metadata.json",
    )

    # 4. Plan and prepare unsigned APT and RPM trees offline.
    run(
        [
            sys.executable, str(ROOT / "scripts/plan-package-publication.py"),
            "--channel", "stable", "--offline-candidate",
            "--control-root", str(ROOT),
            "--candidate-source-root", str(source_dir),
            "--channels", str(ROOT / "manifests/channels.json"),
            "--control-sha", args.control_sha,
        ],
        stdout_path=stage_dir / "plan.json",
    )
    run(
        docker_offline(
            image_ref,
            [
                (ROOT, "/control", "ro"),
                (source_dir, "/source", "ro"),
                (tools_dir, "/source-tools", "ro"),
                (stage_dir, "/work", "rw"),
            ],
            [
                "python3", "/control/scripts/prepare-package-site.py",
                "--channel", "stable", "--offline-candidate",
                "--control-root", "/control",
                "--candidate-source-root", "/source",
                "--channels", "/control/manifests/channels.json",
                "--plan", "/work/plan.json",
                "--source-assets", "/source/assets",
                "--bootstrap-manifest", "/control/manifests/bootstrap-packages.json",
                "--apt-public-cert", "/control/keys/apt-stable.asc",
                "--rpm-public-cert", "/control/keys/rpm-stable.asc",
                "--bootstrap-builder", "/control/scripts/build-repository-bootstrap-packages.py",
                "--builder", "/source-tools/scripts/build-native-package-repositories.sh",
                "--output", "/work/prepared",
                "--inventory", "/work/inventory.json",
                "--bootstrap-inventory", "/work/bootstrap-inventory.json",
            ],
        ),
    )

    # Derive canonical stable RPM signing allowlists from v2 inventories.
    allowlists_dir = stage_dir / "rpm-allowlists"
    allowlists_dir.mkdir(mode=0o755)
    inv = json.loads((stage_dir / "inventory.json").read_text(encoding="utf-8"))
    boot = json.loads((stage_dir / "bootstrap-inventory.json").read_text(encoding="utf-8"))
    repo_root = stage_dir / "prepared/rpm/stable/el/9/x86_64"
    rpm_prefix = "rpm/stable/el/9/x86_64/"
    new_pkgs, signed_pkgs, active_paths = [], [], []
    for entry in inv["payloads"]["rpm"]:
        require(entry["path"].startswith(rpm_prefix), f"unexpected RPM path: {entry['path']}")
        rel = entry["path"][len(rpm_prefix):]
        pkg_path = repo_root / rel
        pkg_sha = sha256_file(pkg_path)
        pkg_size = pkg_path.stat().st_size
        require(pkg_sha == entry["published_sha256"], f"RPM digest mismatch: {rel}")
        rec = {"path": rel, "sha256": pkg_sha, "size": pkg_size}
        (new_pkgs if entry["new"] else signed_pkgs).append(rec)
        if entry["indexed"]:
            active_paths.append(rel)
    brpm = boot["packages"]["rpm"]
    require(brpm["repository_path"].startswith(rpm_prefix), f"unexpected bootstrap RPM path: {brpm['repository_path']}")
    brel = brpm["repository_path"][len(rpm_prefix):]
    bpath = repo_root / brel
    bsha = sha256_file(bpath)
    bsize = bpath.stat().st_size
    require(bsha == brpm["published_sha256"] and bsize == brpm["published_size"], "bootstrap RPM digest mismatch")
    (new_pkgs if brpm["new"] else signed_pkgs).append({"path": brel, "sha256": bsha, "size": bsize})
    active_paths.append(brel)
    new_pkgs.sort(key=lambda x: x["path"])
    signed_pkgs.sort(key=lambda x: x["path"])
    active_paths.sort()
    for fname, obj in (
        ("rpm-new.json", {"packages": new_pkgs, "schema": "wukongim/rpm-package-allowlist/v1"}),
        ("rpm-signed.json", {"packages": signed_pkgs, "schema": "wukongim/rpm-package-allowlist/v1"}),
        ("rpm-active.json", {"paths": active_paths, "schema": "wukongim/rpm-active-allowlist/v1"}),
    ):
        (allowlists_dir / fname).write_text(
            json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )

    stable_keys = json.loads((ROOT / "manifests/stable-public-keys.json").read_text(encoding="utf-8"))
    apt_roles = stable_keys["apt"]
    rpm_roles = stable_keys["rpm"]

    # 5. Sign APT locally (only APT secret mounted).
    apt_out = stage_dir / "apt-signed"
    apt_out.mkdir(mode=0o777)
    os.chmod(apt_out, 0o777)
    run(
        docker_offline(
            image_ref,
            [
                (ROOT, "/control", "ro"),
                (stage_dir / "prepared/apt", "/input", "ro"),
                (apt_out, "/output", "rw"),
                (apt_key, "/secrets/key.b64", "ro"),
                (apt_pass, "/secrets/pass.txt", "ro"),
            ],
            [
                "python3", "/control/scripts/sign-package-family.py",
                "--family", "apt",
                "--apt-release", "dists/stable/Release",
                "--public-cert", "/control/keys/apt-stable.asc",
                "--primary-fingerprint", apt_roles["primary_fingerprint"],
                "--signing-subkey-fingerprint", apt_roles["signing_subkeys"]["current"],
                "--next-signing-subkey-fingerprint", apt_roles["signing_subkeys"]["next"],
                *[
                    arg
                    for h in apt_roles["signing_subkeys"]["historical"]
                    for arg in ("--historical-signing-subkey-fingerprint", h)
                ],
                "--secret-subkey-base64-file", "/secrets/key.b64",
                "--passphrase-file", "/secrets/pass.txt",
                "--input-root", "/input",
                "--output-root", "/output/tree",
            ],
        ),
        stdout_path=apt_out / "apt-signing.json",
    )

    # 6. Sign RPM locally (only RPM secret mounted).
    rpm_out = stage_dir / "rpm-signed"
    rpm_out.mkdir(mode=0o777)
    os.chmod(rpm_out, 0o777)
    run(
        docker_offline(
            image_ref,
            [
                (ROOT, "/control", "ro"),
                (stage_dir / "prepared/rpm", "/input", "ro"),
                (allowlists_dir, "/allowlists", "ro"),
                (rpm_out, "/output", "rw"),
                (rpm_key, "/secrets/key.b64", "ro"),
                (rpm_pass, "/secrets/pass.txt", "ro"),
            ],
            [
                "python3", "/control/scripts/sign-package-family.py",
                "--family", "rpm",
                "--rpm-repository", "stable/el/9/x86_64",
                "--new-rpm-allowlist", "/allowlists/rpm-new.json",
                "--signed-rpm-allowlist", "/allowlists/rpm-signed.json",
                "--active-rpm-allowlist", "/allowlists/rpm-active.json",
                "--public-cert", "/control/keys/rpm-stable.asc",
                "--primary-fingerprint", rpm_roles["primary_fingerprint"],
                "--signing-subkey-fingerprint", rpm_roles["signing_subkeys"]["current"],
                "--next-signing-subkey-fingerprint", rpm_roles["signing_subkeys"]["next"],
                *[
                    arg
                    for h in rpm_roles["signing_subkeys"]["historical"]
                    for arg in ("--historical-signing-subkey-fingerprint", h)
                ],
                "--secret-subkey-base64-file", "/secrets/key.b64",
                "--passphrase-file", "/secrets/pass.txt",
                "--input-root", "/input",
                "--output-root", "/output/tree",
            ],
        ),
        stdout_path=rpm_out / "rpm-signing.json",
    )

    # 7. Compose, verify, archive, and generate audit receipt offline (no secrets mounted).
    run(
        docker_offline(
            image_ref,
            [
                (ROOT, "/control", "ro"),
                (source_dir, "/source", "ro"),
                (stage_dir, "/work", "rw"),
            ],
            [
                "bash", "-euo", "pipefail", "-c",
                """
                python3 /control/scripts/compose-package-site.py \
                  --channel stable --offline-candidate \
                  --control-root /control --candidate-source-root /source \
                  --channels /control/manifests/channels.json \
                  --signing /control/manifests/stable-public-keys.json \
                  --signing-toolchain /control/manifests/signing-toolchain.json \
                  --plan /work/plan.json --inventory /work/inventory.json \
                  --bootstrap-inventory /work/bootstrap-inventory.json \
                  --apt-tree /work/apt-signed/tree --apt-receipt /work/apt-signed/apt-signing.json \
                  --apt-public-cert /control/keys/apt-stable.asc \
                  --rpm-tree /work/rpm-signed/tree --rpm-receipt /work/rpm-signed/rpm-signing.json \
                  --rpm-public-cert /control/keys/rpm-stable.asc \
                  --output-root /work/snapshot-root >/work/composition.json
                python3 /control/scripts/verify-production-package-site.py \
                  --channel stable --offline-candidate \
                  --control-root /control --candidate-source-root /source \
                  --plan /work/snapshot-root/audit/plan.json \
                  --site-root /work/snapshot-root/site \
                  --snapshot /work/snapshot-root/audit/snapshot.json \
                  --channels /control/manifests/channels.json \
                  --signing /control/manifests/stable-public-keys.json \
                  --apt-public-cert /control/keys/apt-stable.asc \
                  --rpm-public-cert /control/keys/rpm-stable.asc >/work/site-verification.json
                ver="$(jq -er '.target_version' /work/plan.json)"
                snap="$(jq -er '.snapshot_sha256' /work/composition.json)"
                archive="/work/wukongim-stable-${ver}-${snap}-candidate-site.tar"
                receipt="/work/wukongim-stable-${ver}-${snap}-candidate-receipt.json"
                python3 /control/scripts/archive-package-snapshot.py create \
                  --source-dir /work/snapshot-root --archive "$archive" >/work/archive-summary.json
                python3 /control/scripts/package-audit-receipt.py create \
                  --channel stable --offline-candidate \
                  --control-root /control --candidate-source-root /source \
                  --channels /control/manifests/channels.json \
                  --signing /control/manifests/stable-public-keys.json \
                  --signing-toolchain /control/manifests/signing-toolchain.json \
                  --apt-public-cert /control/keys/apt-stable.asc \
                  --rpm-public-cert /control/keys/rpm-stable.asc \
                  --plan /work/snapshot-root/audit/plan.json \
                  --apt-receipt /work/snapshot-root/audit/apt-signing.json \
                  --rpm-receipt /work/snapshot-root/audit/rpm-signing.json \
                  --archive "$archive" --output "$receipt" >/work/audit-create.json
                python3 /control/scripts/package-audit-receipt.py verify \
                  --channel stable --offline-candidate \
                  --control-root /control --candidate-source-root /source \
                  --channels /control/manifests/channels.json \
                  --signing /control/manifests/stable-public-keys.json \
                  --signing-toolchain /control/manifests/signing-toolchain.json \
                  --apt-public-cert /control/keys/apt-stable.asc \
                  --rpm-public-cert /control/keys/rpm-stable.asc \
                  --plan /work/snapshot-root/audit/plan.json \
                  --apt-receipt /work/snapshot-root/audit/apt-signing.json \
                  --rpm-receipt /work/snapshot-root/audit/rpm-signing.json \
                  --archive "$archive" --receipt "$receipt" >/work/audit-verify.json
                """,
            ],
        ),
    )

    comp = json.loads((stage_dir / "composition.json").read_text(encoding="utf-8"))
    plan = json.loads((stage_dir / "plan.json").read_text(encoding="utf-8"))
    ver = plan["target_version"]
    snap = comp["snapshot_sha256"]
    archive_path = stage_dir / f"wukongim-stable-{ver}-{snap}-candidate-site.tar"
    receipt_path = stage_dir / f"wukongim-stable-{ver}-{snap}-candidate-receipt.json"
    summary = {
        "version": ver,
        "candidate_control_sha": args.control_sha,
        "snapshot_sha256": snap,
        "plan_sha256": sha256_file(stage_dir / "plan.json"),
        "archive": str(archive_path),
        "archive_name": archive_path.name,
        "archive_sha256": sha256_file(archive_path),
        "archive_size": archive_path.stat().st_size,
        "receipt": str(receipt_path),
        "receipt_name": receipt_path.name,
        "receipt_sha256": sha256_file(receipt_path),
        "receipt_size": receipt_path.stat().st_size,
        "plan": str(stage_dir / "plan.json"),
        "source_dir": str(source_dir),
        "apt_receipt": str(stage_dir / "apt-signed/apt-signing.json"),
        "rpm_receipt": str(stage_dir / "rpm-signed/rpm-signing.json"),
    }
    (work / "candidate-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
