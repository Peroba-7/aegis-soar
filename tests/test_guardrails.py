import pytest

from src.security.guardrails import GuardrailEngine


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "192.168.1.1", "0.0.0.0", "224.0.0.1", "abc"])
def test_protected_or_invalid_ips_are_blocked(ip):
    assert GuardrailEngine().evaluate(ip, "HIGH").allowed is False


def test_public_ip_requires_approval_by_default():
    v = GuardrailEngine().evaluate("203.0.113.5", "HIGH")
    assert v.allowed and v.requires_human_approval


def test_auto_approve_severity():
    v = GuardrailEngine(auto_approve_severities={"CRITICAL"}).evaluate("203.0.113.5", "critical")
    assert v.allowed and not v.requires_human_approval
