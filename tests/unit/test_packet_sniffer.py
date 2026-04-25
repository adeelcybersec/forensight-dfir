from app.services import packet_sniffer


def test_capture_packets_does_not_replay_cache_by_default(monkeypatch):
    monkeypatch.setattr(
        packet_sniffer,
        "_live_capture",
        lambda limit: (_ for _ in ()).throw(RuntimeError("boom")),
    )

    cache_reads = []

    def fake_read_cached(limit):
        cache_reads.append(limit)
        return [{"capture_source": "cached"}]

    monkeypatch.setattr(packet_sniffer, "_read_cached", fake_read_cached)

    packets = packet_sniffer.capture_packets(limit=7)

    assert packets == []
    assert cache_reads == []


def test_capture_packets_can_use_cache_when_explicitly_requested(monkeypatch):
    monkeypatch.setattr(
        packet_sniffer,
        "_live_capture",
        lambda limit: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    monkeypatch.setattr(
        packet_sniffer,
        "_read_cached",
        lambda limit: [{"capture_source": "cached", "limit": limit}],
    )

    packets = packet_sniffer.capture_packets(limit=9, allow_cached=True)

    assert packets == [{"capture_source": "cached", "limit": 9}]
