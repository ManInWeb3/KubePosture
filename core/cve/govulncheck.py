"""govulncheck in binary mode on the Go binaries of an image.

Needs `docker` (with pull rights for the image) and `govulncheck` on PATH.
The image filesystem is exported to a temporary directory; every ELF file over
1 MiB is tried, and the ones govulncheck refuses (not Go) are skipped.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from core.models import GovulncheckScan

_MIN_SIZE = 1024 * 1024
_SKIP_DIRS = ("proc/", "sys/", "dev/", "usr/share/", "usr/lib/debug/")


def parse_output(lines) -> tuple[str, dict]:
    """(scanner version, results) from govulncheck -json output (a stream of
    JSON objects, possibly pretty-printed)."""
    decoder = json.JSONDecoder()
    text = "".join(lines)
    pos, version = 0, ""
    osvs: dict[str, list[str]] = {}
    findings: dict[str, dict] = {}
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        msg, pos = decoder.raw_decode(text, pos)
        if "config" in msg:
            version = msg["config"].get("scanner_version", "")
        elif "osv" in msg:
            o = msg["osv"]
            osvs[o["id"]] = list(o.get("aliases") or [])
        elif "finding" in msg:
            f = msg["finding"]
            entry = findings.setdefault(f["osv"], {"level": "module", "symbols": []})
            trace = f.get("trace") or []
            frame = trace[0] if trace else {}
            if frame.get("function"):
                entry["level"] = "symbol"
                name = ".".join(p for p in (frame.get("package"), frame.get("receiver"), frame["function"]) if p)
                if name not in entry["symbols"]:
                    entry["symbols"].append(name)
    results = {}
    for osv_id, aliases in osvs.items():
        f = findings.get(osv_id)
        results[osv_id] = {
            "aliases": aliases,
            "level": f["level"] if f else "none",
            "symbols": sorted(f["symbols"]) if f else [],
        }
    return version, results


def _export(image: str, dest: Path) -> None:
    subprocess.run(["docker", "pull", "--platform", "linux/amd64", image], check=True, capture_output=True)
    cid = subprocess.run(
        ["docker", "create", "--platform", "linux/amd64", image, "/nonexistent"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    try:
        tar_path = dest / "fs.tar"
        with open(tar_path, "wb") as fh:
            subprocess.run(["docker", "export", cid], check=True, stdout=fh)
        root = dest / "root"
        root.mkdir()
        with tarfile.open(tar_path) as tar:
            members = [
                m for m in tar.getmembers()
                if m.isfile() and m.size >= _MIN_SIZE and not m.name.startswith(_SKIP_DIRS)
            ]
            tar.extractall(root, members=members, filter="data")
        tar_path.unlink()
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)


def _is_elf(path: Path) -> bool:
    with open(path, "rb") as fh:
        return fh.read(4) == b"\x7fELF"


def scan_image(image: str, digest: str, *, govulncheck: str = "govulncheck") -> list[GovulncheckScan]:
    """Scan every Go binary in `image` (a pullable reference, ideally
    repository@digest) and store one row per binary under `digest`."""
    if not shutil.which(govulncheck) and not os.path.exists(govulncheck):
        raise RuntimeError("govulncheck not found (go install golang.org/x/vuln/cmd/govulncheck@latest)")
    rows = []
    with tempfile.TemporaryDirectory(prefix="kp-govulncheck-") as tmp:
        tmp_path = Path(tmp)
        _export(image, tmp_path)
        root = tmp_path / "root"
        for path in sorted(p for p in root.rglob("*") if p.is_file() and _is_elf(p)):
            proc = subprocess.run(
                [govulncheck, "-mode=binary", "-json", str(path)],
                capture_output=True, text=True,
            )
            if proc.returncode != 0 and not proc.stdout.strip():
                continue  # not a Go binary, or stripped of build info
            version, results = parse_output(proc.stdout)
            rel = "/" + str(path.relative_to(root))
            row, _ = GovulncheckScan.objects.update_or_create(
                image_digest=digest, binary_path=rel,
                defaults={"results": results, "tool_version": version, "error": ""},
            )
            rows.append(row)
    return rows


def scans_for(digests) -> dict[str, list[GovulncheckScan]]:
    out: dict[str, list[GovulncheckScan]] = {}
    for s in GovulncheckScan.objects.filter(image_digest__in=set(digests)):
        out.setdefault(s.image_digest, []).append(s)
    return out


def unit_state(unit, scans: dict | None = None) -> tuple[str, list[dict]]:
    """govulncheck's answer for one unit over all its images:
    `present` (vulnerable functions in at least one binary), `absent` (in every
    image: module there, functions not, or version not affected), `not_run`
    (an image was never scanned), `unknown` (scanned, but the Go database does not
    list this vulnerability for any of its binaries), `n/a` (not a Go package)."""
    if unit.purl_type != "golang" and unit.package != "stdlib":
        return "n/a", []
    ids = unit.ids
    per_image, detail = [], []
    if scans is None:
        scans = scans_for(i["digest"] for i in unit.images)
    for img in unit.images:
        rows = scans.get(img["digest"])
        if not rows:
            per_image.append("not_run")
            detail.append({"image": img["repository"], "digest": img["digest"], "state": "not_run"})
            continue
        levels, symbols = [], []
        for s in rows:
            for osv_id, r in (s.results or {}).items():
                if ids & ({osv_id} | set(r.get("aliases") or [])):
                    levels.append(r["level"])
                    symbols += [f"{s.binary_path}: {sym}" for sym in r.get("symbols") or []]
        state = "present" if "symbol" in levels else ("absent" if levels else "unknown")
        per_image.append(state)
        detail.append({"image": img["repository"], "digest": img["digest"], "state": state, "symbols": symbols})
    if "present" in per_image:
        return "present", detail
    if "not_run" in per_image:
        return "not_run", detail
    if per_image and all(s == "absent" for s in per_image):
        return "absent", detail
    return "unknown", detail
