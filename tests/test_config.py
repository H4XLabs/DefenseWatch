from defensewatch.config import DetectionConfig


def test_default_portscan_threshold_requires_three_ports():
    assert DetectionConfig().portscan_threshold == 3
