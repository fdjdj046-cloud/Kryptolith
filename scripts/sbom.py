"""Deterministic CycloneDX 1.5 *source/lockfile* inventory (not a binary SBOM).
Python 3.11+. No network. Optional cached-crate SHA-256 verification.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[1]
def sha256(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(128 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def inventory():
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    components, edges, index = [], [], {}
    for p in packages:
        name, ver = p["name"], p["version"]
        if "source" in p and not p["source"].startswith("registry+https://github.com/rust-lang/crates.io-index"):
            raise ValueError(f"Unreviewed source for {name}@{ver}")
        ref = f"pkg:cargo/{name}@{ver}"
        if ref in index:
            raise ValueError(f"Duplicate package ref {ref}")
        index[ref] = p
        item = {"type": "library", "bom-ref": ref, "name": name, "version": ver, "purl": ref}
        if "source" in p:
            if not re.fullmatch(r"[a-f0-9]{64}", p.get("checksum", "")):
                raise ValueError(f"Missing registry checksum for {ref}")
            item["hashes"] = [{"alg": "SHA-256", "content": p["checksum"]}]
        components.append(item)
    for ref, p in index.items():
        deps = []
        for dep in p.get("dependencies", []):
            parts = dep.split()
            matches = [r for r, q in index.items() if q["name"] == parts[0]
                       and (len(parts) < 2 or q["version"] == parts[1])]
            if len(matches) != 1:
                raise ValueError(f"Ambiguous lock dependency {dep}")
            deps += matches
        edges.append({"ref": ref, "dependsOn": sorted(deps)})
    py = ROOT / "apps/studio-qt/requirements.txt"
    for line in py.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, ver = line.split("==")
        ref = f"pkg:pypi/{name.lower().replace('_', '-')}@{ver}"
        components.append({"type": "library", "bom-ref": ref, "name": name, "version": ver, "purl": ref})
        edges.append({"ref": ref, "dependsOn": []})
    root_ref = f"kryptolith:{version}"
    edges.append({"ref": root_ref, "dependsOn": sorted(
        [r for r,p in index.items() if "source" not in p] +
        [c["bom-ref"] for c in components if c["purl"].startswith("pkg:pypi/")])})
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": "Kryptolith", "version": version,
                                    "bom-ref": root_ref},
                     "properties": [
                         {"name": "kryptolith:scope", "value": "Cargo.lock all targets and direct Qt requirement; source inventory only"},
                         {"name": "kryptolith:cargo-lock-sha256", "value": sha256(ROOT/"Cargo.lock")},
                         {"name": "kryptolith:limitations", "value": "Not a complete binary SBOM. Native/system and transitive Python dependencies not enumerated."}]},
        "components": sorted(components,key=lambda x:x["bom-ref"]),
        "dependencies": sorted(edges,key=lambda x:x["ref"])
    }
    return bom, packages

def verify_cache(packages, cargo_home):
    cached = missing = 0
    for p in packages:
        if "source" not in p:
            continue
        matches = list((cargo_home / "registry" / "cache").glob(f"*/{p['name']}-{p['version']}.crate"))
        if not matches:
            missing += 1
            continue
        for archive in matches:
            if sha256(archive) != p["checksum"]:
                raise ValueError(f"Checksum mismatch: {p['name']}@{p['version']}")
        cached += 1
    return {"verified_registry_archives": cached, "not_cached": missing}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT/"security/sbom.cdx.json")
    parser.add_argument("--check", action="store_true", help="compare existing generated inventory")
    parser.add_argument("--verify-cache", type=Path, help="verify downloaded .crate archives, not an advisory scan")
    args = parser.parse_args()
    bom, packages = inventory()
    serialized = json.dumps(bom, ensure_ascii=False, indent=2) + "\n"
    if args.check:
        if args.output.read_text(encoding="utf-8").replace("\r\n","\n") != serialized:
            raise SystemExit("SBOM is stale")
    else:
        with args.output.open("x", encoding="utf-8", newline="\n") as f:
            f.write(serialized)
    report = {"components":len(bom["components"]),"cargo_lock_packages": len(packages)}
    if args.verify_cache:
        report.update(verify_cache(packages,args.verify_cache))
    print(json.dumps(report, sort_keys=True))
if __name__=="__main__":
    main()
