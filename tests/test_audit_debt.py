import pytest
import json

from probes import diffalert, quality


def _row(model, digest):
    return {"model": model, "valid": True, "details": {"digest": digest}}


def test_tinfoil_model_enclave_digests_are_unledgered_not_backlog(tmp_path, monkeypatch):
    snap = {"attestations": {"tinfoil": [_row("router", "a" * 64), _row("gemma4-31b", "b" * 64)]}}
    (tmp_path / "2026-12-17.json").write_text(json.dumps(snap))
    monkeypatch.setattr(quality, "SNAPSHOTS", tmp_path)
    debt = quality.compute(latest=snap)["audit_debt"]
    assert debt["by_provider"]["tinfoil"]["backlog"] == 1
    assert debt["by_provider"]["tinfoil"]["unledgered"] == 1
    assert debt["unledgered"] == 1


def test_parse_ts_accepts_fractional_seconds():
    assert diffalert.parse_ts("2026-10-14T01:56:45.833793Z") - diffalert.parse_ts("2026-10-14T01:56:45Z") == pytest.approx(0.833793)
