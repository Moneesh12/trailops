from __future__ import annotations

from detector.adapters.local import LocalFileSource, SpoolSink, SpoolSource
from detector.replay import replay


def test_local_file_source_reads_folder_and_file(fixtures_dir):
    names = [n for n, _ in LocalFileSource(fixtures_dir).read_logs()]
    assert "scenario_attack.json" in names
    one = list(LocalFileSource(fixtures_dir / "scenario_benign.json").read_logs())
    assert len(one) == 1


def test_spool_roundtrip_ack_and_reject(tmp_path):
    sink = SpoolSink(tmp_path)
    sink.publish({"dedupe_key": "k1", "x": 1})
    sink.publish({"dedupe_key": "k1", "x": 1})  # same key overwrites, no duplicate file
    source = SpoolSource(tmp_path)
    got = source.receive()
    assert len(got) == 1 and got[0][1] == {"dedupe_key": "k1", "x": 1}
    source.ack(got[0][0])
    assert source.receive() == []
    (tmp_path / "bad.json").write_text("{nope")
    ((receipt, body),) = source.receive()
    assert body == "<undecodable>"
    source.reject(receipt, "undecodable")
    assert (tmp_path / "rejected" / "bad.json").exists()
    assert source.receive() == []


def test_replay_benign_publishes_nothing(fixtures_dir, tmp_path):
    summary = replay(fixtures_dir / "scenario_benign.json", tmp_path)
    assert summary["incidents"] == []
    assert list(tmp_path.glob("*.json")) == []


def test_replay_twice_same_spool_files(fixtures_dir, tmp_path):
    replay(fixtures_dir / "single_r1_root_login.json", tmp_path)
    first = sorted(p.name for p in tmp_path.glob("*.json"))
    replay(fixtures_dir / "single_r1_root_login.json", tmp_path)
    assert sorted(p.name for p in tmp_path.glob("*.json")) == first and len(first) == 1
