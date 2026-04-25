import app.ml.predict as ml_predict
from app.services import detection_engine as detection_engine


def test_detect_threats_flags_demo_attack_patterns(monkeypatch):
    monkeypatch.setattr(detection_engine.settings, "brute_force_threshold", 5)
    monkeypatch.setattr(detection_engine.settings, "port_scan_threshold", 5)
    monkeypatch.setattr(detection_engine.settings, "ml_threshold", 0.60)

    monkeypatch.setattr(
        ml_predict,
        "predict_anomalies",
        lambda packets: [
            {
                "src": "10.0.0.50",
                "dst": "10.0.0.10",
                "anomaly_score": 0.91,
                "is_anomaly": True,
            }
        ],
    )

    packets = [
        {"src": "10.0.0.50", "dst": "10.0.0.10", "dst_port": 20},
        {"src": "10.0.0.50", "dst": "10.0.0.10", "dst_port": 21},
        {"src": "10.0.0.50", "dst": "10.0.0.10", "dst_port": 22},
        {"src": "10.0.0.50", "dst": "10.0.0.10", "dst_port": 23},
        {"src": "10.0.0.50", "dst": "10.0.0.10", "dst_port": 24},
        {"src": "10.0.0.50", "dst": "10.0.0.10", "dst_port": 22},
        {"src": "10.0.0.50", "dst": "10.0.0.10", "dst_port": 22},
        {"src": "10.0.0.50", "dst": "10.0.0.10", "dst_port": 22},
        {"src": "10.0.0.50", "dst": "10.0.0.10", "dst_port": 22},
    ]

    alerts = detection_engine.detect_threats(packet_data=packets)
    alert_types = {alert["type"] for alert in alerts}

    assert "port_scan" in alert_types
    assert "brute_force_attempt" in alert_types
    assert "ml_anomaly" in alert_types


def test_detect_threats_ignores_established_https_session_noise(monkeypatch):
    monkeypatch.setattr(detection_engine.settings, "brute_force_threshold", 5)
    monkeypatch.setattr(detection_engine.settings, "flood_packet_threshold", 20)

    monkeypatch.setattr(ml_predict, "predict_anomalies", lambda packets: [])

    packets = []
    for _ in range(30):
        packets.append(
            {
                "src": "192.168.100.29",
                "dst": "172.64.155.209",
                "transport": "TCP",
                "dst_port": 443,
                "tcp_flags": "PA",
            }
        )
        packets.append(
            {
                "src": "172.64.155.209",
                "dst": "192.168.100.29",
                "transport": "TCP",
                "dst_port": 51000,
                "tcp_flags": "A",
            }
        )

    alerts = detection_engine.detect_threats(packet_data=packets)
    alert_types = {alert["type"] for alert in alerts}

    assert "brute_force_attempt" not in alert_types
    assert "traffic_flood" not in alert_types
