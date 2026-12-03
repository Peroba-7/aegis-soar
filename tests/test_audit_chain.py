from src.security.audit_chain import AuditLedger


def test_chain_is_intact():
    ledger = AuditLedger()
    ledger.record("A", {"x": 1})
    ledger.record("B", {"x": 2})
    ok, _ = ledger.verify_integrity()
    assert ok
    assert ledger.entries[1]["prev_hash"] == ledger.entries[0]["hash"]


def test_tampering_is_detected():
    ledger = AuditLedger()
    ledger.record("A", {"x": 1})
    ledger.record("B", {"x": 2})
    ledger._entries[0]["payload"]["x"] = 999  # adulteração
    ok, msg = ledger.verify_integrity()
    assert not ok and "índice 0" in msg
