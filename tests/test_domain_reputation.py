import httpx
import pytest

from src.domain.models import IncidentInput, Severity, normalize_domain
from src.engine import Orchestrator
from src.enrichment import DomainReputationChecker
from src.enrichment.domain_reputation import parse_domains
from src.executors import DryRunExecutor
from src.notifications.telegram import format_alert
from src.security.guardrails import GuardrailEngine

LIST = "# Destroylist primary_active\n! comentario\ngolpe-banco.com\n0.0.0.0 carteira-falsa.io\nPHISH.example.NET.\n"


def ok_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text=LIST)


def down_handler(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("sem rede")


def make_checker(tmp_path, handler=ok_handler):
    return DomainReputationChecker(
        tmp_path, url="https://rep.test/domains.txt",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def make_soar(checker):
    return Orchestrator(guardrails=GuardrailEngine(protected_cidrs=[]), executor=DryRunExecutor(),
                        domain_reputation=checker)


def alert(domain, severity=Severity.LOW, ip="203.0.113.7"):
    return IncidentInput(source_sensor="anzol", event_type="phishing", target_ip=ip,
                         severity=severity, domain=domain)


@pytest.mark.parametrize("raw,expected", [
    ("Golpe-Banco.COM.", "golpe-banco.com"),
    ("https://login.golpe-banco.com:8443/entrar?x=1", "login.golpe-banco.com"),
    ("golpe-banco[.]com", "golpe-banco.com"),
    ("hxxps://golpe-banco[.]com/", "golpe-banco.com"),
    ("203.0.113.7", None),
    ("sem_ponto", None),
    ("", None),
])
def test_normalize_domain(raw, expected):
    assert normalize_domain(raw) == expected


def test_parse_domains_accepts_txt_and_hosts():
    assert parse_domains(LIST) == {"golpe-banco.com", "carteira-falsa.io", "phish.example.net"}


def test_listed_domain(tmp_path):
    rep = make_checker(tmp_path).check("golpe-banco.com")
    assert rep.listed and rep.available and rep.matched == "golpe-banco.com"


def test_subdomain_inherits_listing(tmp_path):
    rep = make_checker(tmp_path).check("https://login.golpe-banco.com/entrar")
    assert rep.listed and rep.matched == "golpe-banco.com"
    assert "via golpe-banco.com" in rep.note


def test_parent_of_listed_is_not_flagged(tmp_path):
    # example.net não está na lista; só phish.example.net está.
    rep = make_checker(tmp_path).check("example.net")
    assert not rep.listed and rep.available


def test_clean_domain(tmp_path):
    rep = make_checker(tmp_path).check("gov.br")
    assert not rep.listed and "Não consta" in rep.note


def test_falls_back_to_disk_cache_when_offline(tmp_path):
    make_checker(tmp_path).check("gov.br")              # baixa e grava o cache
    rep = make_checker(tmp_path, down_handler).check("carteira-falsa.io")
    assert rep.listed


def test_offline_without_cache_never_breaks(tmp_path):
    rep = make_checker(tmp_path, down_handler).check("golpe-banco.com")
    assert not rep.listed and not rep.available
    assert "indisponível" in rep.note


def test_list_is_cached_between_checks(tmp_path):
    calls = []

    def spy(request):
        calls.append(request.url.path)
        return ok_handler(request)

    checker = make_checker(tmp_path, spy)
    checker.check("a.com")
    checker.check("b.com")
    assert len(calls) == 1


def test_invalid_domain_is_rejected_on_input():
    with pytest.raises(ValueError):
        alert("isso não é domínio")


def test_listed_domain_escalates_and_audits(tmp_path):
    soar = make_soar(make_checker(tmp_path))
    inc = soar.ingest(alert("golpe-banco[.]com"))
    assert inc.domain == "golpe-banco.com"
    assert inc.domain_reputation["listed"]
    assert inc.severity is Severity.MEDIUM
    events = [e["event"] for e in soar.ledger.entries]
    assert "DOMAIN_REPUTATION" in events and "SEVERITY_ESCALATED" in events
    assert soar.ledger.verify_integrity()[0]


def test_never_lowers_severity(tmp_path):
    soar = make_soar(make_checker(tmp_path))
    inc = soar.ingest(alert("golpe-banco.com", Severity.CRITICAL))
    assert inc.severity is Severity.CRITICAL


def test_incident_without_domain_skips_check(tmp_path):
    calls = []

    def spy(request):
        calls.append(request.url.path)
        return ok_handler(request)

    soar = make_soar(make_checker(tmp_path, spy))
    inc = soar.ingest(alert(None))
    assert inc.domain_reputation is None and calls == []


def test_telegram_shows_defanged_domain(tmp_path):
    soar = make_soar(make_checker(tmp_path))
    inc = soar.ingest(alert("golpe-banco.com"))
    msg = format_alert(inc)
    assert "golpe-banco[.]com" in msg and "golpe-banco.com" not in msg
    assert "Destroylist" in msg
