"""The tamper-evident decision log (gateway/audit.py, format v2): every kind of tampering is caught."""

from __future__ import annotations

import io
import json
import threading
import time
from pathlib import Path

import httpx
import pytest

from gateway.audit import GENESIS, LOKI_LABELS, AuditSigner, LokiShipper, fetch_from_loki, line_hash, verify
from gateway.decisions import DecisionLog
from gateway.keys import ensure_keys, new_private_key, public_pem
from tests.gateway_kit import StubPolicy, make_gateway, make_keys, records

N = 12          # lines written
EVERY = 5       # a checkpoint every 5 lines, and one on close: seq 5, 10, 12


@pytest.fixture(scope="module")
def key() -> bytes:
    return new_private_key()


def write_log(directory: Path, key: bytes, n: int = N, every: int = EVERY) -> DecisionLog:
    log = DecisionLog(directory / "decisions.jsonl", io.StringIO(), AuditSigner(key), every)
    for i in range(n):
        log.write({"time": f"2026-12-31T10:00:{i:02d}.000Z", "event": "mcp", "agent": "metrics-agent",
                   "tool": "query_metric", "args": {"i": i}, "decision": "allow", "reasons": ["ok"]})
    log.close()
    return log


@pytest.fixture
def files(tmp_path, key):
    write_log(tmp_path, key)
    return tmp_path / "decisions.jsonl", tmp_path / "audit-checkpoints.jsonl"


def lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def check(log_lines, cp_lines, key, loki=None):
    return verify(log_lines, cp_lines, public_pem(key), loki)


def test_an_untouched_log_verifies_up_to_its_last_line(files, key):
    log, cps = files
    report = check(lines(log), lines(cps), key)
    assert report.ok and report.problems == []
    assert (report.lines, report.last_seq, report.checkpoints, report.verified_seq) == (N, N, 3, N)
    first = json.loads(lines(log)[0])
    assert (first["v"], first["seq"], first["prev_hash"]) == (2, 1, GENESIS)
    assert first["hash"] == line_hash(first, GENESIS)
    assert [json.loads(c)["seq"] for c in lines(cps)] == [5, 10, 12]


def test_an_edited_line_is_caught_at_that_line(files, key):
    log, cps = files
    text = lines(log)
    rec = json.loads(text[2])
    rec["decision"] = "deny"   # keeps its old hash
    text[2] = json.dumps(rec)
    report = check(text, lines(cps), key)
    assert not report.ok
    assert (report.first_problem.line, report.first_problem.seq, report.first_problem.kind) == (3, 3, "edited")


def test_a_rewritten_file_with_recomputed_hashes_is_caught_by_the_checkpoints(files, key):
    """The attacker edits line 3 and recomputes the whole chain after it, but has no audit key."""
    log, cps = files
    recs = [json.loads(x) for x in lines(log)]
    recs[2]["decision"] = "deny"
    prev = GENESIS
    for r in recs:
        r["prev_hash"] = prev
        r["hash"] = prev = line_hash(r, prev)
    report = check([json.dumps(r) for r in recs], lines(cps), key)
    assert not report.ok and report.first_problem.kind == "edited"
    assert "signed checkpoint" in report.first_problem.detail and report.verified_seq == 0


def test_a_forged_checkpoint_is_caught(files, key):
    log, cps = files
    forged = AuditSigner(new_private_key()).checkpoint(N, json.loads(lines(log)[-1])["hash"], "2026-12-31T11:00:00Z")
    report = check(lines(log), [json.dumps(forged)], key)
    assert not report.ok and "bad signature" in report.first_problem.detail


def test_a_deleted_line_is_caught_where_it_was(files, key):
    log, cps = files
    text = lines(log)
    del text[3]
    report = check(text, lines(cps), key)
    assert (report.first_problem.line, report.first_problem.kind) == (4, "missing")
    assert "seq 4..4 missing" in report.first_problem.detail


def test_reordered_lines_are_caught(files, key):
    log, cps = files
    text = lines(log)
    text[5], text[6] = text[6], text[5]
    report = check(text, lines(cps), key)
    assert (report.first_problem.line, report.first_problem.kind) == (6, "reordered")
    assert "seq 6 is at line 7" in report.first_problem.detail


def test_an_inserted_line_is_caught(files, key):
    log, cps = files
    text = lines(log)
    fake = json.loads(text[4]) | {"agent": "intruder"}
    text.insert(5, json.dumps(fake))
    report = check(text, lines(cps), key)
    assert report.first_problem.line == 6 and report.first_problem.kind in ("reordered", "edited")


def test_a_truncated_tail_is_caught_by_the_last_checkpoint(files, key):
    log, cps = files
    report = check(lines(log)[:-2], lines(cps), key)
    assert not report.ok and report.first_problem.kind == "truncated"
    assert "ends at seq 10" in report.first_problem.detail


def test_a_log_cut_back_with_its_checkpoints_is_caught_only_by_loki(files, key):
    """Cut both files back to the checkpoint at seq 10: locally consistent, but Loki kept a copy."""
    log, cps = files
    cut_log, cut_cps = lines(log)[:10], lines(cps)[:2]
    assert check(cut_log, cut_cps, key).ok   # nothing local can tell
    loki = {"checkpoints": [json.loads(c) for c in lines(cps)],
            "hashes": {json.loads(x)["seq"]: json.loads(x)["hash"] for x in lines(log)}}
    report = check(cut_log, cut_cps, key, loki)
    assert not report.ok and {p.kind for p in report.problems} >= {"loki", "truncated"}
    assert any("checkpoints were removed" in p.detail for p in report.problems)


def test_loki_catches_a_line_that_differs(files, key):
    log, cps = files
    loki = {"checkpoints": [], "hashes": {3: "sha256:" + "1" * 64}}
    report = check(lines(log), lines(cps), key, loki)
    assert [p.detail for p in report.problems] == ["seq 3 differs from the copy in Loki"]


def test_no_checkpoint_means_not_verified(files, key):
    log, _ = files
    report = check(lines(log), [], key)
    assert not report.ok and "no signed checkpoint" in report.first_problem.detail


def test_v1_lines_are_accepted_only_before_the_chain(files, key):
    log, cps = files
    v1 = json.dumps({"v": 1, "time": "2026-12-30T00:00:00Z", "event": "mcp", "decision": "allow"})
    assert check([v1, v1, *lines(log)], lines(cps), key).legacy_lines == 2
    inside = lines(log)
    inside.insert(4, v1)
    assert check(inside, lines(cps), key).first_problem.kind == "unchained"


def test_a_restarted_log_continues_the_chain(tmp_path, key):
    write_log(tmp_path, key, n=3, every=100)
    log = DecisionLog(tmp_path / "decisions.jsonl", None, AuditSigner(key), 100)
    rec = log.write({"time": "2026-12-31T10:01:00Z", "event": "mcp"})
    log.close()
    assert rec["seq"] == 4 and rec["prev_hash"] == json.loads(lines(tmp_path / "decisions.jsonl")[2])["hash"]
    report = check(lines(tmp_path / "decisions.jsonl"), lines(tmp_path / "audit-checkpoints.jsonl"), key)
    assert report.ok and report.verified_seq == 4


# ---------- the gateway ----------

def test_the_gateway_signs_on_start_and_stop_and_raises_an_alert_on_tampering(tmp_path):
    keydir = tmp_path / "keys"
    keys = make_keys(keydir)
    gw = make_gateway(tmp_path, keys, StubPolicy())
    for i in range(3):
        gw.alert("test", f"line {i}")
    gw.close()
    data = tmp_path / "data"
    report = verify(lines(data / "decisions.jsonl"), lines(data / "audit-checkpoints.jsonl"),
                    (keydir / "audit" / "audit.pub.pem").read_bytes())
    assert report.ok and report.verified_seq == 3
    assert gw.store.get("audit_head")["seq"] == 3

    text = lines(data / "decisions.jsonl")
    text[1] = text[1].replace("line 1", "line X")
    (data / "decisions.jsonl").write_text("\n".join(text) + "\n", encoding="utf-8")
    restarted = make_gateway(tmp_path, keys, StubPolicy())
    (alert,) = [r for r in records(restarted) if r.get("alert") == "audit_chain_broken"]
    assert "line 2" in alert["reasons"][0] and alert["seq"] == 4   # the alert is chained after the damage


def test_the_gateway_catches_both_files_cut_back_using_sqlite(tmp_path):
    keydir = tmp_path / "keys"
    keys = make_keys(keydir)
    gw = make_gateway(tmp_path, keys, StubPolicy())
    for i in range(4):
        gw.alert("test", f"line {i}")
    gw.close()   # checkpoint at seq 4, also saved in SQLite
    data = tmp_path / "data"
    (data / "decisions.jsonl").write_text("\n".join(lines(data / "decisions.jsonl")[:2]) + "\n", encoding="utf-8")
    (data / "audit-checkpoints.jsonl").write_text("", encoding="utf-8")
    restarted = make_gateway(tmp_path, keys, StubPolicy())
    (alert,) = [r for r in records(restarted) if r.get("alert") == "audit_chain_broken"]
    assert "cut from the end" in alert["reasons"][0]


def test_the_audit_key_is_its_own_and_only_the_gateway_holds_it(tmp_path):
    ensure_keys(tmp_path, ["metrics-agent"], ["alice"])
    audit = (tmp_path / "gateway" / "audit.pem").read_bytes()
    assert audit != (tmp_path / "gateway" / "issuer.pem").read_bytes()
    assert public_pem(audit) == (tmp_path / "audit" / "audit.pub.pem").read_bytes()
    assert not any(b"PRIVATE" in p.read_bytes() for p in (tmp_path / "audit").iterdir())


# ---------- Loki ----------

class FakeLoki:
    def __init__(self):
        self.streams: dict[tuple, list] = {}
        self.lock = threading.Lock()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/loki/api/v1/push":
            with self.lock:
                for s in json.loads(request.content)["streams"]:
                    self.streams.setdefault(tuple(sorted(s["stream"].items())), []).extend(s["values"])
            return httpx.Response(204)
        query = request.url.params["query"]
        result = [{"stream": dict(k), "values": v} for k, v in self.streams.items()
                  if all(f'{a}="{b}"' in query for a, b in k)]
        return httpx.Response(200, json={"data": {"result": result}})


def test_lines_and_checkpoints_reach_loki_and_verify_reads_them_back(tmp_path, key):
    fake = FakeLoki()
    shipper = LokiShipper("http://loki:3100", flush_s=0.05, transport=httpx.MockTransport(fake))
    log = DecisionLog(tmp_path / "decisions.jsonl", None, AuditSigner(key), 5, shipper)
    for i in range(7):
        log.write({"time": "2026-12-31T10:00:00Z", "event": "mcp", "i": i})
    log.close()   # waits for the shipper
    copy = fetch_from_loki("http://loki:3100", time.time() - 60, http=httpx.Client(transport=httpx.MockTransport(fake)))
    assert sorted(copy["hashes"]) == list(range(1, 8)) and [c["seq"] for c in copy["checkpoints"]] == [5, 7]
    report = check(lines(tmp_path / "decisions.jsonl"), lines(tmp_path / "audit-checkpoints.jsonl"), key, copy)
    assert report.ok and report.loki_checked


def test_the_agents_cannot_read_the_gateway_stream_through_logs_mcp():
    """logs-mcp selects {service="<known service>"} only; the gateway's stream has no service label."""
    assert "service" not in LOKI_LABELS
    source = (Path(__file__).parents[1] / "mcp_servers" / "logs" / "server.py").read_text(encoding="utf-8")
    assert "job" not in source and "opsmesh-gateway" not in source


def test_verify_audit_cli_exit_codes(files, key, tmp_path, monkeypatch, capsys):
    from scripts import verify_audit

    log, cps = files
    pub = tmp_path / "audit.pub.pem"
    pub.write_bytes(public_pem(key))
    monkeypatch.setattr("sys.argv", ["verify_audit.py", "--log", str(log), "--key", str(pub)])
    assert verify_audit.main() == 0 and "OK" in capsys.readouterr().out
    text = lines(log)
    del text[3]
    log.write_text("\n".join(text) + "\n", encoding="utf-8")
    assert verify_audit.main() == 1
    assert "BROKEN: line 4: seq 4..4 missing" in capsys.readouterr().out
