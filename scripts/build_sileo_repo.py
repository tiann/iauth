#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate a static flat APT repository for Sileo (rootless iphoneos-arm64).

Parses .deb packages directly in pure Python (no dpkg-scanpackages required),
generates Packages / Packages.gz / Packages.bz2 / Packages.xz / Release,
copies static assets (index.html, depiction/, CydiaIcon.png), and refreshes
depiction version metadata.
"""

from __future__ import annotations

import argparse
import bz2
import datetime as dt
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import sys
import tarfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple


AR_MAGIC = b"!<arch>\n"


def parse_ar_members(data: bytes) -> Dict[str, bytes]:
    if not data.startswith(AR_MAGIC):
        raise ValueError("not a valid ar archive (missing !<arch> magic)")
    pos = len(AR_MAGIC)
    members: Dict[str, bytes] = {}
    n = len(data)
    while pos < n:
        if pos + 60 > n:
            raise ValueError(f"truncated ar header at offset {pos}")
        hdr = data[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise ValueError(f"invalid ar header trailer at offset {pos}")
        raw_name = hdr[0:16].decode("ascii", errors="replace").strip()
        size = int(hdr[48:58].decode("ascii").strip())
        pos += 60
        if pos + size > n:
            raise ValueError(f"truncated ar member {raw_name!r}")
        payload = data[pos : pos + size]
        pos += size
        if size % 2 == 1:
            pos += 1
        # BSD extended name (#1/<len>)
        if raw_name.startswith("#1/"):
            name_len = int(raw_name[3:])
            name = payload[:name_len].rstrip(b"\x00").decode("utf-8", errors="replace")
            payload = payload[name_len:]
        else:
            name = raw_name.rstrip("/")
        members[name] = payload
    return members


def extract_control_text(deb_bytes: bytes) -> str:
    members = parse_ar_members(deb_bytes)
    ctrl_name = next((k for k in members if k.startswith("control.tar")), None)
    if not ctrl_name:
        raise ValueError("missing control.tar* member in .deb")
    raw = members[ctrl_name]

    if ctrl_name.endswith(".gz"):
        tar_bytes = gzip.decompress(raw)
    elif ctrl_name.endswith(".xz"):
        tar_bytes = lzma.decompress(raw)
    elif ctrl_name.endswith(".bz2"):
        tar_bytes = bz2.decompress(raw)
    elif ctrl_name == "control.tar":
        tar_bytes = raw
    else:
        raise ValueError(f"unsupported control archive format: {ctrl_name}")

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        for member in tf.getmembers():
            norm = member.name.lstrip("./")
            if norm == "control" and member.isfile():
                f = tf.extractfile(member)
                if f is None:
                    break
                return f.read().decode("utf-8")
    raise ValueError("missing control file inside control.tar*")


def parse_control_fields(control_text: str) -> List[Tuple[str, str]]:
    """Parse RFC822-style Debian control fields while preserving order & multiline values."""
    fields: List[Tuple[str, str]] = []
    for line in control_text.splitlines():
        if not line.strip():
            continue
        if line[0] in (" ", "\t"):
            if not fields:
                continue
            k, v = fields[-1]
            fields[-1] = (k, v + "\n" + line)
        elif ":" in line:
            k, v = line.split(":", 1)
            fields.append((k.strip(), v.strip()))
    return fields


def version_sort_key(ver: str) -> Tuple[Tuple[int, object], ...]:
    """Natural sort key for Debian version strings (newest last)."""
    parts = re.split(r"(\d+)", ver)
    key: List[Tuple[int, object]] = []
    for p in parts:
        if not p:
            continue
        if p.isdigit():
            key.append((0, int(p)))
        else:
            key.append((1, p))
    return tuple(key)


def build_package_stanza(
    deb_path: Path,
    rel_filename: str,
    base_url: str,
    available_depictions: set[str],
    has_repo_icon: bool,
) -> Tuple[str, str, str]:
    """Return (package_id, version, formatted_stanza)."""
    deb_bytes = deb_path.read_bytes()
    ctrl_text = extract_control_text(deb_bytes)
    fields = parse_control_fields(ctrl_text)

    # Filter out fields we recompute cleanly
    skip = {"filename", "size", "md5sum", "sha1", "sha256", "sha512"}
    kept: List[Tuple[str, str]] = [(k, v) for k, v in fields if k.lower() not in skip]
    field_map = {k.lower(): v for k, v in kept}

    pkg = field_map.get("package", "")
    ver = field_map.get("version", "")
    if not pkg or not ver:
        raise ValueError(f"{deb_path.name}: control missing Package or Version")

    base = base_url.rstrip("/")
    if base and pkg in available_depictions:
        kept = [(k, v) for k, v in kept if k.lower() != "sileodepiction"]
        kept.append(("SileoDepiction", f"{base}/depiction/{pkg}.json"))
    if base and has_repo_icon and "icon" not in field_map:
        kept.append(("Icon", f"{base}/CydiaIcon.png"))

    kept.extend(
        [
            ("Filename", rel_filename),
            ("Size", str(len(deb_bytes))),
            ("MD5sum", hashlib.md5(deb_bytes).hexdigest()),
            ("SHA1", hashlib.sha1(deb_bytes).hexdigest()),
            ("SHA256", hashlib.sha256(deb_bytes).hexdigest()),
            ("SHA512", hashlib.sha512(deb_bytes).hexdigest()),
        ]
    )

    lines = [f"{k}: {v}" for k, v in kept]
    return pkg, ver, "\n".join(lines) + "\n"


def update_depiction_metadata(
    depiction_path: Path, latest_version: Optional[str], updated_date: str
) -> None:
    if not depiction_path.is_file():
        return
    data = json.loads(depiction_path.read_text(encoding="utf-8"))

    def patch_views(node: object) -> None:
        if isinstance(node, dict):
            if node.get("class") == "DepictionTableTextView":
                title = node.get("title")
                if title == "Version" and latest_version:
                    node["text"] = latest_version
                elif title == "Updated":
                    node["text"] = updated_date
            for v in node.values():
                patch_views(v)
        elif isinstance(node, list):
            for item in node:
                patch_views(item)

    patch_views(data)
    depiction_path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def build_release_file(
    index_files: List[Tuple[str, bytes]],
    origin: str,
    label: str,
    description: str,
    architectures: str,
    now_utc: dt.datetime,
) -> bytes:
    date_str = now_utc.strftime("%a, %d %b %Y %H:%M:%S +0000")
    lines = [
        f"Origin: {origin}",
        f"Label: {label}",
        "Suite: stable",
        "Version: 1.0",
        "Codename: ios",
        f"Date: {date_str}",
        f"Architectures: {architectures}",
        "Components: main",
        f"Description: {description}",
        "MD5Sum:",
    ]
    for name, content in index_files:
        lines.append(f" {hashlib.md5(content).hexdigest()} {len(content):>16d} {name}")
    lines.append("SHA1:")
    for name, content in index_files:
        lines.append(f" {hashlib.sha1(content).hexdigest()} {len(content):>16d} {name}")
    lines.append("SHA256:")
    for name, content in index_files:
        lines.append(f" {hashlib.sha256(content).hexdigest()} {len(content):>16d} {name}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def contains_path(directory: Path, path: Path) -> bool:
    directory = directory.resolve()
    path = path.resolve()
    if path == directory or directory in path.parents:
        return True
    # resolve() can preserve different spellings on case-insensitive filesystems.
    return directory.exists() and any(
        ancestor.exists() and directory.samefile(ancestor)
        for ancestor in (path, *path.parents)
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build static Sileo APT repository")
    parser.add_argument(
        "--debs-dir",
        type=Path,
        required=True,
        help="Directory containing input .deb packages",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Dedicated output directory (replaced on each build)",
    )
    parser.add_argument(
        "--static-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "repo",
        help="Static assets directory (index.html, depiction/, CydiaIcon.png)",
    )
    parser.add_argument(
        "--base-url",
        default="https://iauth.cc",
        help="Public HTTPS base URL of the Sileo repository",
    )
    parser.add_argument("--origin", default="iDroid Apple Auth")
    parser.add_argument("--label", default="iDroid Apple Auth")
    parser.add_argument(
        "--description",
        default="Official Sileo repository for dev.idroid.ext.appleauth (iDroid rootless)",
    )
    parser.add_argument("--architectures", default="iphoneos-arm64")
    args = parser.parse_args()

    out_dir: Path = args.out_dir
    if contains_path(out_dir, args.debs_dir):
        parser.error("--out-dir must not equal or contain --debs-dir")
    if contains_path(out_dir, args.static_dir) or contains_path(args.static_dir, out_dir):
        parser.error("--out-dir and --static-dir must not overlap")
    if out_dir.exists():
        shutil.rmtree(out_dir)
    debs_out = out_dir / "debs"
    debs_out.mkdir(parents=True, exist_ok=True)

    # Copy static assets (index.html, depiction/, CydiaIcon.png, etc.)
    if args.static_dir and args.static_dir.is_dir():
        for item in args.static_dir.iterdir():
            dst = out_dir / item.name
            if item.is_dir():
                shutil.copytree(item, dst)
            else:
                shutil.copy2(item, dst)

    # Disable Jekyll on GitHub Pages so files without extensions (Release, Packages) are served as-is
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")

    depiction_dir = out_dir / "depiction"
    available_depictions = (
        {p.stem for p in depiction_dir.glob("*.json")}
        if depiction_dir.is_dir()
        else set()
    )
    has_repo_icon = (out_dir / "CydiaIcon.png").is_file()

    deb_files = sorted(args.debs_dir.glob("*.deb")) if args.debs_dir.is_dir() else []
    stanzas: List[Tuple[str, str, str]] = []
    latest_by_pkg: Dict[str, str] = {}

    for deb in deb_files:
        dst = debs_out / deb.name
        shutil.copy2(deb, dst)
        pkg, ver, stanza = build_package_stanza(
            dst,
            f"debs/{deb.name}",
            args.base_url,
            available_depictions,
            has_repo_icon,
        )
        stanzas.append((pkg, ver, stanza))
        if pkg not in latest_by_pkg or version_sort_key(ver) > version_sort_key(
            latest_by_pkg[pkg]
        ):
            latest_by_pkg[pkg] = ver

    stanzas.sort(key=lambda x: (x[0], version_sort_key(x[1])))
    packages_bytes = "\n".join(s[2] for s in stanzas).encode("utf-8")
    packages_gz = gzip.compress(packages_bytes, compresslevel=9, mtime=0)
    packages_bz2 = bz2.compress(packages_bytes, compresslevel=9)
    packages_xz = lzma.compress(packages_bytes)

    index_files = [
        ("Packages", packages_bytes),
        ("Packages.gz", packages_gz),
        ("Packages.bz2", packages_bz2),
        ("Packages.xz", packages_xz),
    ]
    for name, content in index_files:
        (out_dir / name).write_bytes(content)

    now_utc = dt.datetime.now(dt.timezone.utc)
    release_bytes = build_release_file(
        index_files=index_files,
        origin=args.origin,
        label=args.label,
        description=args.description,
        architectures=args.architectures,
        now_utc=now_utc,
    )
    (out_dir / "Release").write_bytes(release_bytes)

    # Refresh depiction version/updated metadata for matching packages
    updated_date = now_utc.strftime("%Y-%m-%d")
    for pkg, ver in latest_by_pkg.items():
        update_depiction_metadata(depiction_dir / f"{pkg}.json", ver, updated_date)

    print(
        f"Generated Sileo repo in {out_dir} with {len(stanzas)} package(s): "
        + (", ".join(f"{p} {v}" for p, v, _ in stanzas) if stanzas else "(empty)")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
