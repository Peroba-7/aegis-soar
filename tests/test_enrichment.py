import httpx
import pytest

from src.domain.models import ActionType, IncidentInput, IncidentState, Severity
from src.engine import Orchestrator
from src.enrichment import ThreatIntel
from src.enrichment.threat_intel import find_cve
from src.executors import DryRunExecutor
from src.security.guardrails import GuardrailEngine

KEV_URL = "https://kev.test/catalog.json"
EPSS_URL = "https://epss.test/epss"

KEV_CATALOG = {
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2023-27997", "knownRansomwareCampaignUse": "Unknown"},
    ]
}
EPSS = {
    "CVE-2021-44228": "0.97",
    "CVE-2023-27997": "0.42",
    "CVE-2020-0001": "0.02",
    "CVE-2020-0042": "0.42",
}


def handler(request: httpx.Request) -> httpx.Response:
    if "catalog.json" in request.url.path:
        return httpx.Response(200, json=KEV_CATALOG)
    cve = request.url.params.get("cve", "")
    if cve in EPSS:
        return httpx.Response(200, json={"data": [{"cve": cve, "epss": EPSS[cve], "percentile": "0.9"}]})
    return httpx.Response(200, json={"data": []})


def make_intel(tmp_path, transport=None):
    client = httpx.Client(transport=transport or httpx.MockTransport(handler))
    return ThreatIntel(KEV_URL, EPSS_URL, tmp_path, client=client)


def make_soar(tmp_path):
    return Orchestrator(
        guardrails=GuardrailEngine(),
        executor=DryRunExecutor(),
        intel=make_intel(tmp_path),
    )


# ---------- find_cve ----------
@pytest.mark.parametrize("text,expected", [
    ("exploração de CVE-2021-44228 no servidor", "CVE-2021-44228"),
    ("cve-2024-3400 minusculo", "CVE-2024-3400"),
    ("sem cve aqui", None),
])
def test_find_cve(text, expected):
    assert find_cve(text) == expected


def test_find_cve_prefers_first_nonempty():
    assert find_cve(None, "", "CVE-2020-1234 aqui") == "CVE-2020-1234"


# ---------- ThreatIntel ----------
def test_kev_known_exploited_and_ransomware(tmp_path):
    e = make_intel(tmp_path).enrich("CVE-2021-44228")
    assert e.known_exploited and e.kev_ransomware
    assert e.epss_score == pytest.approx(0.97)
    assert e.suggested_floor(0.5, 0.1) is Severity.CRITICAL


def test_high_epss_without_kev(tmp_path):
    e = make_intel(tmp_path).enrich("CVE-2020-0001")  # nao esta no KEV
    assert not e.known_exploited
    assert e.suggested_floor(0.5, 0.1) is None          # 0.02 < 0.1
    e2 = make_intel(tmp_path).enrich("CVE-2020-0042")  # fora do KEV, EPSS 0.42 -> MEDIUM
    assert e2.suggested_floor(0.5, 0.1) is Severity.MEDIUM


def test_no_cve_returns_empty(tmp_path):
    e = make_intel(tmp_path).enrich(None)
    assert e.cve is None and not e.available


def test_offline_is_graceful_and_uses_disk_cache(tmp_path):
    # 1) online: popula o cache em disco
    make_intel(tmp_path).enrich("CVE-2021-44228")
    assert (tmp_path / "kev_catalog.json").exists()

    # 2) offline: transporte que sempre falha
    def boom(_request):
        raise httpx.ConnectError("sem rede")
    intel = make_intel(tmp_path, transport=httpx.MockTransport(boom))
    e = intel.enrich("CVE-2021-44228")
    assert e.known_exploited          # veio do cache em disco
    assert e.epss_score is None       # EPSS falhou, mas nao quebrou


# ---------- Orchestrator ----------
def test_ingest_escalates_severity_on_kev(tmp_path):
    soar = make_soar(tmp_path)
    inc = soar.ingest(IncidentInput(
        source_sensor="netsentinel", event_type="exploit", target_ip="203.0.113.9",
        severity=Severity.MEDIUM, cve="CVE-2021-44228",
    ))
    assert inc.severity is Severity.CRITICAL          # KEV escalou de MEDIUM
    assert inc.cve == "CVE-2021-44228"
    assert inc.enrichment["known_exploited"] is True
    events = [e["event"] for e in soar.ledger.entries]
    assert "INCIDENT_ENRICHED" in events and "SEVERITY_ESCALATED" in events
    assert soar.ledger.verify_integrity()[0]


def test_ingest_without_cve_is_unchanged(tmp_path):
    soar = make_soar(tmp_path)
    inc = soar.ingest(IncidentInput(
        source_sensor="a", event_type="port_scan", target_ip="203.0.113.10", severity=Severity.LOW,
    ))
    assert inc.severity is Severity.LOW and inc.cve is None and inc.enrichment is None
    assert "INCIDENT_ENRICHED" not in [e["event"] for e in soar.ledger.entries]


def test_cve_detected_in_event_text(tmp_path):
    soar = make_soar(tmp_path)
    inc = soar.ingest(IncidentInput(
        source_sensor="a", event_type="exploit CVE-2021-44228", target_ip="203.0.113.11",
        recommended_action=ActionType.BLOCK_IP_TEMP,
    ))
    assert inc.cve == "CVE-2021-44228" and inc.state in {IncidentState.AWAITING_APPROVAL}


def test_orchestrator_without_intel_still_works(tmp_path):
    soar = Orchestrator(guardrails=GuardrailEngine(), executor=DryRunExecutor())  # sem intel
    inc = soar.ingest(IncidentInput(source_sensor="a", event_type="x", target_ip="203.0.113.12", cve="CVE-2021-44228"))
    assert inc.enrichment is None   # sem intel, nao enriquece
