"""Read-only GitHub OSS Training Corpus Auditor (ZERO comments/issues/PRs).

Downloads diverse public GitHub repositories as ephemeral zipballs into %TEMP%,
runs `testlab cli init --brownfield` + `testlab cli audit`, verifies domain detection
and anti-cheat signal quality against real-world codebases, then deletes all temp files.
"""

import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

OSS_REPOS = [
    ("pytest-dev/iniconfig", "python-core", 0),
    ("pallets/itsdangerous", "python-core", 0),
    ("BurntSushi/walkdir", "generic-cli", 0),
    ("sindresorhus/ky", "web-app", 1),
    ("pallets/click", "python-core", 10),
]


def run_corpus_audit(bin_path: str) -> dict:
    work = Path(tempfile.mkdtemp(prefix="testlab_oss_corpus_"))
    results = []
    try:
        for slug, expected_dom, max_allowed_cheat in OSS_REPOS:
            zp = work / (slug.replace("/", "_") + ".zip")
            p = subprocess.run(
                ["gh", "api", f"repos/{slug}/zipball/HEAD"],
                stdout=zp.open("wb"),
                stderr=subprocess.PIPE,
                timeout=60,
            )
            if p.returncode != 0:
                results.append({"repo": slug, "ok": False, "error": "fetch_failed"})
                continue
            dest = work / slug.replace("/", "_")
            with zipfile.ZipFile(zp) as zf:
                zf.extractall(dest)
            root = [x for x in dest.iterdir() if x.is_dir()][0]
            ij = json.loads(
                subprocess.run([bin_path, "cli", "init", "--path", str(root), "--brownfield"], text=True, capture_output=True, timeout=30).stdout
            )
            aj = json.loads(
                subprocess.run([bin_path, "cli", "audit", "--path", str(root)], text=True, capture_output=True, timeout=30).stdout
            )
            dom = ij.get("domain")
            cheats = len(aj.get("anti_cheat_violations", []))
            ok = dom == expected_dom and cheats <= max_allowed_cheat
            results.append({
                "repo": slug,
                "expected_domain": expected_dom,
                "detected_domain": dom,
                "locked_cases": aj.get("locked_cases", 0),
                "anti_cheat_count": cheats,
                "mock_only": aj.get("mock_coverage", {}).get("mock_only_detected", False),
                "ok": ok,
            })
        passed = sum(1 for r in results if r["ok"])
        return {"passed": passed, "total": len(results), "results": results}
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    binary = sys.argv[1] if len(sys.argv) > 1 else "target/release/testlab.exe"
    rep = run_corpus_audit(binary)
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    sys.exit(0 if rep["passed"] == rep["total"] else 1)
