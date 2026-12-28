#!/usr/bin/env python3
"""
ZeroStack v2.0 SBOM Generator (CycloneDX 1.5 & SPDX 2.3, R1 Hardened)
=====================================================================
Generates target- and feature-accurate SBOMs offline across:
- Rust workspace crates (`zeroguard-rs`, `zeromcp-rs`, `zeroleak-rs`) via
  `cargo metadata --offline --locked --filter-platform <target>`, with fixed-point
  `(node_id, dep_class)` reachability (`runtime` vs `build` vs `dev`, treating
  `proc-macro` targets as compile-time `build`).
- All 6 Python core packages (0 third-party runtime dependencies).
- Pre-merges scope across all roots before emitting CycloneDX components (runtime wins),
  emits explicit CycloneDX `dependencies` graph, proper SPDX 2.3 crate->dep / dep->crate
  relationships, collision-resistant SPDX IDs, unique UUID documentNamespace, and
  normalized SPDX license expressions (no raw local paths printed to stdout).

Zero third-party Python dependencies: 100% Python standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

SUITE_ROOT = Path(__file__).resolve().parent.parent
PROJECTS_ROOT = SUITE_ROOT.parent


def _resolve_crate_toml(repo: str, crate: str) -> Path:
    sub = SUITE_ROOT / "packages" / repo / crate / "Cargo.toml"
    return sub if sub.exists() else (PROJECTS_ROOT / repo / crate / "Cargo.toml")


def _read_suite_version() -> str:
    import re
    try:
        text = (SUITE_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "2.1.0"


_SUITE_VER = _read_suite_version()

# Locked, CI-verified & release-shipped Rust crates (other *-rs dirs are non-release scratch/parity crates).
RUST_CRATES: Tuple[Tuple[str, Path], ...] = tuple(
    (crate, _resolve_crate_toml(repo, crate))
    for repo, crate in (
        ("ZeroGuard", "zeroguard-rs"),
        ("ZeroMCP", "zeromcp-rs"),
        ("ZeroLeak", "zeroleak-rs"),
    )
    if _resolve_crate_toml(repo, crate).exists()
)

PYTHON_PACKAGES: Tuple[Tuple[str, str, str], ...] = tuple(
    (pkg, _SUITE_VER, f"pkg:generic/zerostack-{pkg}@{_SUITE_VER}")
    for pkg in (
        "zeromcp-py",
        "hypergate-py",
        "zeroleak-py",
        "zeroloop-py",
        "agenttrace-py",
        "zeroguard-py",
    )
)


def _detect_host_target() -> str:
    proc = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    for line in proc.stdout.splitlines():
        if line.startswith("host:"):
            return line.split(":", 1)[1].strip()
    raise RuntimeError("Could not detect rustc host target triple")


def _normalize_spdx_license(raw: Any) -> str:
    if not raw or not isinstance(raw, str):
        return "NOASSERTION"
    s = raw.strip()
    if s == "MIT/Apache-2.0":
        return "MIT OR Apache-2.0"
    if s == "Apache-2.0/MIT":
        return "Apache-2.0 OR MIT"
    return s


def _pkg_purl(p: Dict[str, Any]) -> str:
    src = p.get("source") or ""
    if src.startswith("git+"):
        return f"pkg:generic/cargo-git-{p['name']}@{p['version']}"
    return f"pkg:cargo/{p['name']}@{p['version']}"


def _is_proc_macro(p: Dict[str, Any]) -> bool:
    for tgt in p.get("targets", []):
        if "proc-macro" in tgt.get("kind", []):
            return True
    return False


def _collect_cargo_crate_deps(manifest_path: Path, target_triple: str) -> Dict[str, Any]:
    proc = subprocess.run(
        [
            "cargo",
            "metadata",
            "--offline",
            "--locked",
            "--format-version",
            "1",
            "--filter-platform",
            target_triple,
            "--manifest-path",
            str(manifest_path),
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"cargo metadata failed for {manifest_path.parent.name} (exit {proc.returncode})")
    meta = json.loads(proc.stdout)
    pkgs_by_id = {p["id"]: p for p in meta["packages"]}
    resolve = meta.get("resolve") or {}
    nodes_by_id = {n["id"]: n for n in resolve.get("nodes", [])}
    root_id = resolve.get("root")
    if not root_id:
        raise RuntimeError(f"Missing resolve.root in cargo metadata for {manifest_path.parent.name}")

    # Fixed-point context-aware reachability: track (node_id, dep_class) separately so
    # reaching a crate via build/dev NEVER blocks traversing its descendants as runtime!
    runtime_ids: Set[str] = set()
    build_ids: Set[str] = set()
    dev_ids: Set[str] = set()
    direct_runtime: List[str] = []
    direct_build: List[str] = []
    direct_dev: List[str] = []
    seen_states: Set[Tuple[str, str]] = set()
    stack: List[Tuple[str, str]] = [(root_id, "runtime")]

    while stack:
        node_id, ctx = stack.pop()
        if (node_id, ctx) in seen_states:
            continue
        seen_states.add((node_id, ctx))
        node = nodes_by_id.get(node_id)
        if not node:
            continue
        for dep in node.get("deps", []):
            dep_id = dep["pkg"]
            dep_pkg = pkgs_by_id.get(dep_id, {})
            dep_kinds = dep.get("dep_kinds") or []
            kinds = {dk.get("kind") for dk in dep_kinds} if dep_kinds else {None}
            proc_macro = _is_proc_macro(dep_pkg)

            next_ctxs: List[str] = []
            if ctx == "runtime" and (None in kinds or "normal" in kinds):
                next_ctxs.append("build" if proc_macro else "runtime")
            if "build" in kinds or (ctx == "build" and (None in kinds or "normal" in kinds)):
                next_ctxs.append("build")
            if "dev" in kinds or (ctx == "dev" and (None in kinds or "normal" in kinds)):
                next_ctxs.append("dev")

            for nc in next_ctxs:
                if nc == "runtime":
                    runtime_ids.add(dep_id)
                    if node_id == root_id:
                        direct_runtime.append(dep_id)
                elif nc == "build":
                    build_ids.add(dep_id)
                    if node_id == root_id:
                        direct_build.append(dep_id)
                else:
                    dev_ids.add(dep_id)
                    if node_id == root_id:
                        direct_dev.append(dep_id)
                stack.append((dep_id, nc))

    # Runtime takes strict priority over build/dev; build takes priority over dev
    runtime_ids.discard(root_id)
    build_ids -= runtime_ids
    build_ids.discard(root_id)
    dev_ids -= (runtime_ids | build_ids)
    dev_ids.discard(root_id)

    def _fmt_pkg(pid: str) -> Dict[str, Any]:
        p = pkgs_by_id[pid]
        return {
            "name": p["name"],
            "version": p["version"],
            "license": _normalize_spdx_license(p.get("license")),
            "purl": _pkg_purl(p),
            "source": "registry+crates.io" if (p.get("source") or "").startswith("registry+") else ("git" if (p.get("source") or "").startswith("git+") else "local"),
        }

    root_pkg = pkgs_by_id[root_id]
    return {
        "crate": root_pkg["name"],
        "version": root_pkg["version"],
        "license": _normalize_spdx_license(root_pkg.get("license")),
        "target": target_triple,
        "runtime_deps": sorted((_fmt_pkg(i) for i in runtime_ids), key=lambda x: x["purl"]),
        "build_deps": sorted((_fmt_pkg(i) for i in build_ids), key=lambda x: x["purl"]),
        "dev_deps": sorted((_fmt_pkg(i) for i in dev_ids), key=lambda x: x["purl"]),
        "direct_runtime_purls": sorted({_pkg_purl(pkgs_by_id[i]) for i in direct_runtime if i != root_id}),
        "direct_build_purls": sorted({_pkg_purl(pkgs_by_id[i]) for i in direct_build if i != root_id}),
        "direct_dev_purls": sorted({_pkg_purl(pkgs_by_id[i]) for i in direct_dev if i != root_id}),
    }


def _spdx_id(prefix: str, key: str) -> str:
    h = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    safe = "".join(ch if ch.isalnum() or ch in "-." else "-" for ch in prefix)
    return f"SPDXRef-{safe}-{h}"


def build_cyclonedx(
    version: str,
    target_triple: str,
    rust_entries: List[Dict[str, Any]],
    timestamp_iso: str,
) -> Dict[str, Any]:
    # Pre-merge component metadata across ALL roots so runtime scope ALWAYS wins
    merged: Dict[str, Dict[str, Any]] = {}
    root_purls: Set[str] = set()
    dependencies: List[Dict[str, Any]] = []

    for name, ver, purl in PYTHON_PACKAGES:
        merged[purl] = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": ver,
            "purl": purl,
            "scope": "required",
            "licenses": [{"expression": "MIT OR Apache-2.0"}],
            "properties": [
                {"name": "zerostack:runtime", "value": "python-stdlib-only"},
                {"name": "zerostack:third_party_deps", "value": "0"},
            ],
        }
        dependencies.append({"ref": purl, "dependsOn": []})

    def _merge_dep(dep: Dict[str, Any], dep_class: str) -> None:
        purl = dep["purl"]
        if purl in root_purls:
            return
        _rank = {"dev": 0, "build": 1, "runtime": 2}
        existing = merged.get(purl)
        new_scope = "required" if dep_class == "runtime" else "excluded"
        if existing is not None:
            prev_cls = next((p["value"] for p in existing.get("properties", []) if p["name"] == "zerostack:dep_class"), "dev")
            if _rank.get(dep_class, 0) > _rank.get(prev_cls, 0):
                existing["scope"] = new_scope
                existing["properties"] = [
                    {"name": "zerostack:target", "value": target_triple},
                    {"name": "zerostack:dep_class", "value": dep_class},
                    {"name": "zerostack:source", "value": dep["source"]},
                ]
            return
        comp: Dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": dep["name"],
            "version": dep["version"],
            "purl": purl,
            "scope": new_scope,
            "properties": [
                {"name": "zerostack:target", "value": target_triple},
                {"name": "zerostack:dep_class", "value": dep_class},
                {"name": "zerostack:source", "value": dep["source"]},
            ],
        }
        if dep["license"] != "NOASSERTION":
            comp["licenses"] = [{"expression": dep["license"]}]
        merged[purl] = comp

    for entry in rust_entries:
        rpurl = f"pkg:cargo/{entry['crate']}@{entry['version']}"
        root_purls.add(rpurl)
        rc: Dict[str, Any] = {
            "type": "application",
            "bom-ref": rpurl,
            "name": entry["crate"],
            "version": entry["version"],
            "purl": rpurl,
            "scope": "required",
            "properties": [
                {"name": "zerostack:target", "value": target_triple},
                {"name": "zerostack:dep_class", "value": "root-crate"},
            ],
        }
        if entry["license"] != "NOASSERTION":
            rc["licenses"] = [{"expression": entry["license"]}]
        merged[rpurl] = rc
        dependencies.append({"ref": rpurl, "dependsOn": entry["direct_runtime_purls"]})

    for entry in rust_entries:
        for d in entry["runtime_deps"]:
            _merge_dep(d, "runtime")
        for d in entry["build_deps"]:
            _merge_dep(d, "build")
        for d in entry["dev_deps"]:
            _merge_dep(d, "dev")

    components = sorted(merged.values(), key=lambda c: c["bom-ref"])
    dependencies.sort(key=lambda d: d["ref"])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp_iso,
            "tools": [{"vendor": "CreativeUnCommons", "name": "zerostack-generate-sbom", "version": version}],
            "component": {
                "type": "platform",
                "bom-ref": f"pkg:generic/zerostack@{version}",
                "name": "zerostack",
                "version": version,
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
            },
            "properties": [
                {"name": "zerostack:cargo_offline_locked", "value": "true"},
                {"name": "zerostack:rust_target", "value": target_triple},
                {"name": "zerostack:python_third_party_deps", "value": "0"},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def build_spdx(
    version: str,
    target_triple: str,
    rust_entries: List[Dict[str, Any]],
    timestamp_iso: str,
) -> Dict[str, Any]:
    packages: Dict[str, Dict[str, Any]] = {}
    relationships: List[Dict[str, str]] = []
    doc_id = "SPDXRef-DOCUMENT"

    def _ensure_pkg(spdx_id: str, name: str, ver: str, purl: str, license_expr: str) -> None:
        if spdx_id in packages:
            return
        packages[spdx_id] = {
            "SPDXID": spdx_id,
            "name": name,
            "versionInfo": ver,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseDeclared": license_expr,
            "licenseConcluded": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": purl,
                }
            ],
        }

    for name, ver, purl in PYTHON_PACKAGES:
        sid = _spdx_id(name, purl)
        _ensure_pkg(sid, name, ver, purl, "MIT OR Apache-2.0")
        relationships.append({
            "spdxElementId": doc_id,
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": sid,
        })

    for entry in rust_entries:
        crate_purl = f"pkg:cargo/{entry['crate']}@{entry['version']}"
        crate_id = _spdx_id(entry["crate"], crate_purl)
        _ensure_pkg(crate_id, entry["crate"], entry["version"], crate_purl, entry["license"])
        relationships.append({
            "spdxElementId": doc_id,
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": crate_id,
        })
        for d in entry["runtime_deps"]:
            did = _spdx_id(d["name"], d["purl"])
            _ensure_pkg(did, d["name"], d["version"], d["purl"], d["license"])
            relationships.append({
                "spdxElementId": crate_id,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": did,
            })
        for d in entry["build_deps"]:
            did = _spdx_id(d["name"], d["purl"])
            _ensure_pkg(did, d["name"], d["version"], d["purl"], d["license"])
            relationships.append({
                "spdxElementId": did,
                "relationshipType": "BUILD_DEPENDENCY_OF",
                "relatedSpdxElement": crate_id,
            })
        for d in entry["dev_deps"]:
            did = _spdx_id(d["name"], d["purl"])
            _ensure_pkg(did, d["name"], d["version"], d["purl"], d["license"])
            relationships.append({
                "spdxElementId": did,
                "relationshipType": "DEV_DEPENDENCY_OF",
                "relatedSpdxElement": crate_id,
            })

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": doc_id,
        "name": f"zerostack-{version}-{target_triple}",
        "documentNamespace": f"https://creativeuncommonssoftware.com/spdx/zerostack-{version}-{target_triple}/{uuid.uuid4()}",
        "creationInfo": {
            "created": timestamp_iso,
            "creators": [
                "Organization: CreativeUnCommons Software",
                f"Tool: zerostack-generate-sbom-{version}",
            ],
        },
        "packages": sorted(packages.values(), key=lambda p: p["SPDXID"]),
        "relationships": relationships,
    }


def generate_sboms(
    version: str = "2.0.0-g4",
    out_dir: Path | None = None,
    target_triple: str | None = None,
) -> Dict[str, Any]:
    target = target_triple or _detect_host_target()
    out = out_dir or (SUITE_ROOT / "sbom")
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    rust_entries = [_collect_cargo_crate_deps(manifest, target) for _, manifest in RUST_CRATES]
    cdx = build_cyclonedx(version, target, rust_entries, ts)
    spdx = build_spdx(version, target, rust_entries, ts)

    cdx_name = f"zerostack-v{version}.cdx.json"
    spdx_name = f"zerostack-v{version}.spdx.json"
    cdx_path = out / cdx_name
    spdx_path = out / spdx_name
    cdx_path.write_text(json.dumps(cdx, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    spdx_path.write_text(json.dumps(spdx, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "version": version,
        "target": target,
        "cyclonedx_file": cdx_name,
        "spdx_file": spdx_name,
        "component_count": len(cdx["components"]),
        "python_third_party_deps": 0,
        "rust_crates": [
            {
                "crate": e["crate"],
                "runtime_dep_count": len(e["runtime_deps"]),
                "build_dep_count": len(e["build_deps"]),
                "dev_dep_count": len(e["dev_deps"]),
            }
            for e in rust_entries
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate offline CycloneDX 1.5 & SPDX 2.3 SBOMs for ZeroStack")
    parser.add_argument("--version", default="2.0.0-g4")
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--target", default=None, help="Optional Rust target triple (defaults to host)")
    args = parser.parse_args()
    summary = generate_sboms(
        version=args.version,
        out_dir=Path(args.out_dir) if args.out_dir else None,
        target_triple=args.target,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
