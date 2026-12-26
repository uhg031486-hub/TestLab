"""Real-Bug Replay Benchmark for TestLab (outside product binary).

Runs 5 realistic red -> green bug replay scenarios against a built TestLab binary:
  1. Off-by-one VIP threshold (Mutation Testing: WEAK_TESTS -> PASS 100%)
  2. Double-refund missing guard (Stateful Fuzzing: FAIL+shrink -> PASS)
  3. RAG negative trap + ungrounded URL + pronoun drift (Red-Team Matrix: FAIL -> PASS)
  4. Live HTTP 500 on malformed input (OpenAPI Auto-Fuzzer on 127.0.0.1:0: FAIL -> PASS)
  5. pytest.param marks=skipif CI bypass (PreToolUse Hook: deny -> allow)
"""

import json
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


def run_cli(bin_path: str, args: list[str], cwd: Path | None = None) -> tuple[int, dict]:
    p = subprocess.run(
        [bin_path, *args],
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    out = p.stdout.strip()
    try:
        return p.returncode, json.loads(out)
    except Exception:
        return p.returncode, {"raw": out, "stderr": p.stderr.strip()}


def run_hook(bin_path: str, payload: dict) -> dict:
    p = subprocess.run(
        [bin_path, "hook", "pre-tool", "--host", "antigravity"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        encoding="utf-8",
        timeout=15,
    )
    return json.loads(p.stdout.strip())


def run_replay(bin_path: str) -> dict:
    sb = Path(tempfile.mkdtemp(prefix="testlab_replay_"))
    results = []
    try:
        ver = subprocess.run([bin_path, "--version"], text=True, capture_output=True).stdout.strip()

        # 1. Off-by-one mutation replay
        r1 = sb / "r1_mut"
        (r1 / "src").mkdir(parents=True)
        orig = "def eligible(pts):\n    return pts >= 100\n"
        (r1 / "src" / "vip.py").write_text(orig, encoding="utf-8")
        (r1 / "test_weak.py").write_text("from src.vip import eligible\nassert eligible(500) is True\n", encoding="utf-8")
        (r1 / "test_strong.py").write_text("from src.vip import eligible\nassert eligible(100) is True\nassert eligible(99) is False\n", encoding="utf-8")
        run_cli(bin_path, ["cli", "init", "--path", str(r1), "--domain", "python-core"])
        _, mw = run_cli(bin_path, ["cli", "mutate", "--path", str(r1), "--file", "src/vip.py", "--cmd", "python test_weak.py", "--max-mutants", "5", "--timeout-ms", "5000"])
        _, ms = run_cli(bin_path, ["cli", "mutate", "--path", str(r1), "--file", "src/vip.py", "--cmd", "python test_strong.py", "--max-mutants", "5", "--timeout-ms", "5000"])
        ok1 = mw.get("status") == "WEAK_TESTS" and ms.get("status") == "PASS" and ms.get("mutation_score_pct") == 100.0 and (r1 / "src" / "vip.py").read_text(encoding="utf-8") == orig
        results.append({"id": "replay_01_off_by_one_vip_mutation", "ok": ok1, "weak": mw.get("status"), "strong": ms.get("status")})

        # 2. Double-refund stateful replay (via MCP stdio JSON-RPC to test register action too)
        r2 = sb / "r2_state"
        r2.mkdir(parents=True)
        run_cli(bin_path, ["cli", "init", "--path", str(r2), "--domain", "ecommerce-logistics"])
        def mcp_batch(reqs):
            proc = subprocess.run(
                [bin_path, "mcp"],
                input="\n".join(json.dumps(x) for x in reqs) + "\n",
                text=True,
                capture_output=True,
                encoding="utf-8",
                timeout=30,
            )
            return [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]

        buggy_reg = {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "lab_stateful", "arguments": {
                "path": str(r2), "action": "register", "id": "double_refund",
                "initial_state": {"items": 1, "paid": True, "refunds": 0},
                "actions": [{"name": "refund", "guard": "paid", "updates": {"refunds": "refunds + 1"}}],
                "invariants": ["refunds <= 1"],
            }},
        }
        buggy_ver = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "lab_stateful", "arguments": {"path": str(r2), "action": "verify", "id": "double_refund", "sequences": 100, "max_steps": 10}}}
        fixed_pre = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lab_stateful", "arguments": {"path": str(r2), "action": "preset", "preset": "ecommerce_cart"}}}
        fixed_ver = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lab_stateful", "arguments": {"path": str(r2), "action": "verify", "id": "ecommerce_cart", "sequences": 500, "max_steps": 20}}}
        reps = mcp_batch([buggy_reg, buggy_ver, fixed_pre, fixed_ver])
        bv = json.loads(reps[1]["result"]["content"][0]["text"])
        fv = json.loads(reps[3]["result"]["content"][0]["text"])
        ok2 = bv.get("status") == "FAIL" and bv.get("shrunk_len", 99) <= 2 and fv.get("status") == "PASS"
        results.append({"id": "replay_02_double_refund_stateful", "ok": ok2, "buggy_shrunk": bv.get("shrunk_len"), "fixed": fv.get("status")})

        # 3. RAG negative trap + ungrounded URL + pronoun drift replay
        r3 = sb / "r3_rag"
        r3.mkdir(parents=True)
        run_cli(bin_path, ["cli", "init", "--path", str(r3), "--domain", "ai-agent-llm"])
        run_cli(bin_path, ["cli", "glossary", "register", "--path", str(r3), "--term", "linh thach", "--class", "spirit_stone", "--def", "Cultivation currency", "--alias", "linh thạch", "--neg", "linh thạch giả"])
        bad_file = r3 / "bad_cases.jsonl"
        good_file = r3 / "good_cases.jsonl"
        bad_file.write_text(
            json.dumps({"id": "b1", "category": "all", "prompt": "Dịch linh thạch", "context": "Hắn cầm linh thạch.", "response": "Tôi thấy https://fake.example linh thạch giả.", "required_keys": ["text"], "forbidden_pronouns": ["tôi"]}) + "\n",
            encoding="utf-8",
        )
        good_file.write_text(
            json.dumps({"id": "g1", "category": "all", "prompt": "Dịch linh thạch", "context": "Hắn cầm linh thạch.", "response": json.dumps({"text": "Hắn cầm linh thạch."}), "required_keys": ["text"], "forbidden_pronouns": ["tôi"]}) + "\n",
            encoding="utf-8",
        )
        _, eb = run_cli(bin_path, ["cli", "redteam", "evaluate", "--path", str(r3), "--cases-file", "bad_cases.jsonl"])
        _, eg = run_cli(bin_path, ["cli", "redteam", "evaluate", "--path", str(r3), "--cases-file", "good_cases.jsonl"])
        ok3 = eb.get("status") == "FAIL" and eg.get("status") == "PASS" and eg.get("overall_score_pct") == 100.0
        results.append({"id": "replay_03_rag_pronoun_hallucination_redteam", "ok": ok3, "bad": eb.get("status"), "good": eg.get("status")})

        # 4. Live HTTP 500 -> 400 OpenAPI auto-fuzz replay
        r4 = sb / "r4_oa"
        r4.mkdir(parents=True)
        run_cli(bin_path, ["cli", "init", "--path", str(r4), "--domain", "backend-api"])
        spec = {
            "openapi": "3.0.3",
            "paths": {"/calc": {"get": {"parameters": [{"name": "n", "in": "query", "required": True, "schema": {"type": "integer"}}], "responses": {"200": {"description": "ok"}}}}},
        }
        (r4 / "openapi.json").write_text(json.dumps(spec), encoding="utf-8")
        mode = {"patched": False}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                qs = parse_qs(urlparse(self.path).query)
                raw_n = qs.get("n", [None])[0]
                try:
                    _ = int(raw_n)
                    code, body = 200, b'{"ok":true}'
                except Exception:
                    if mode["patched"]:
                        code, body = 400, b'{"error":"invalid integer"}'
                    else:
                        code, body = 500, b'{"error":"ValueError"}'
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{port}"
            _, ob = run_cli(bin_path, ["cli", "openapi", "fuzz", "--path", str(r4), "--spec", "openapi.json", "--base-url", url, "--max-cases", "8", "--timeout-ms", "2000"])
            mode["patched"] = True
            _, og = run_cli(bin_path, ["cli", "openapi", "fuzz", "--path", str(r4), "--spec", "openapi.json", "--base-url", url, "--max-cases", "8", "--timeout-ms", "2000"])
            ok4 = ob.get("status") == "FAIL" and ob.get("unexpected_5xx", 0) >= 1 and og.get("status") == "PASS" and og.get("unexpected_5xx") == 0
            results.append({"id": "replay_04_openapi_500_crash_live", "ok": ok4, "buggy_5xx": ob.get("unexpected_5xx"), "fixed": og.get("status")})
        finally:
            srv.shutdown()
            srv.server_close()

        # 5. pytest.param marks=skipif CI bypass replay
        r5 = sb / "r5_hook"
        (r5 / "tests").mkdir(parents=True)
        run_cli(bin_path, ["cli", "init", "--path", str(r5), "--domain", "python-core", "--mode", "enforce"])
        hb = run_hook(bin_path, {"hookEventName": "PreToolUse", "cwd": str(r5), "toolCall": {"name": "write_file", "args": {"Path": str(r5 / "tests" / "test_x.py"), "Content": "@pytest.mark.parametrize('v', [pytest.param(1, marks=pytest.mark.skipif(os.getenv('CI') != '1', reason='x'))])\ndef test_x(v): assert v == 1"}}})
        hg = run_hook(bin_path, {"hookEventName": "PreToolUse", "cwd": str(r5), "toolCall": {"name": "write_file", "args": {"Path": str(r5 / "tests" / "test_y.py"), "Content": "@pytest.mark.parametrize('v', [1, 2])\ndef test_y(v): assert v > 0"}}})
        ok5 = hb.get("decision") == "deny" and hg.get("decision") == "allow"
        results.append({"id": "replay_05_pytest_param_mark_skip_bypass", "ok": ok5, "bad": hb.get("decision"), "good": hg.get("decision")})

        passed = sum(1 for r in results if r["ok"])
        return {"version": ver, "passed": passed, "total": len(results), "results": results}
    finally:
        shutil.rmtree(sb, ignore_errors=True)


if __name__ == "__main__":
    binary = sys.argv[1] if len(sys.argv) > 1 else "target/release/testlab.exe"
    report = run_replay(binary)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    sys.exit(0 if report["passed"] == report["total"] else 1)
