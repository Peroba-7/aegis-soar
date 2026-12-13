import httpx

from src.domain.models import IncidentInput, Severity
from src.engine import Orchestrator
from src.enrichment import IPReputation
from src.enrichment.ip_reputation import Feed, parse_feed
from src.executors import DryRunExecutor
from src.notifications.telegram import format_alert
from src.security.guardrails import GuardrailEngine

FEEDS = (
    Feed("c2", "https://rep.test/c2.txt", "servidor C2 de botnet", Severity.HIGH),
    Feed("drop", "https://rep.test/drop.json", "rede criminosa", Severity.HIGH),
    Feed("attackers", "https://rep.test/attackers.txt", "atacante reportado", Severity.MEDIUM),
    Feed("tor", "https://rep.test/tor.txt", "saída da rede Tor", None),
)
BODIES = {
    "/c2.txt": "# Feodo\n# comentario\n45.9.148.10\n",
    "/drop.json": '{"cidr":"91.200.0.0/16","sblid":"SBL1"}\n{"type":"metadata","records":1}\n',
    "/attackers.txt": "77.88.1.2\n45.9.148.10\n",
    "/tor.txt": "185.220.101.7\n",
}


def ok_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text=BODIES[request.url.path])


def down_handler(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("sem rede")


def make_rep(tmp_path, handler=ok_handler):
    return IPReputation(tmp_path, feeds=FEEDS, client=httpx.Client(transport=httpx.MockTransport(handler)))


def make_soar(rep):
    return Orchestrator(guardrails=GuardrailEngine(protected_cidrs=[]), executor=DryRunExecutor(), reputation=rep)


def alert(ip, severity=Severity.LOW):
    return IncidentInput(source_sensor="netsentinel", event_type="port_scan", target_ip=ip, severity=severity)


def test_parse_feed_handles_txt_json_and_comments():
    ips, nets = parse_feed("# x\n; y\n1.2.3.4\n5.6.7.0/24 ; SBL\n{\"cidr\":\"9.9.9.9/32\"}\nlixo\n")
    assert ips == {"1.2.3.4", "9.9.9.9"}
    assert [str(n) for n in nets] == ["5.6.7.0/24"]


def test_listed_ip_in_several_feeds(tmp_path):
    rep = make_rep(tmp_path).check("45.9.148.10")
    assert rep.listed and rep.available
    assert rep.sources == ["c2", "attackers"]


def test_cidr_match(tmp_path):
    rep = make_rep(tmp_path).check("91.200.33.4")
    assert rep.sources == ["drop"]


def test_clean_ip(tmp_path):
    rep = make_rep(tmp_path).check("8.8.8.8")
    assert not rep.listed and rep.available
    assert "Não consta" in rep.note


def test_private_ip_is_not_checked(tmp_path):
    calls = []

    def spy(request):
        calls.append(request.url)
        return ok_handler(request)

    rep = make_rep(tmp_path, spy).check("192.168.0.10")
    assert not rep.public and not rep.listed
    assert calls == []  # nem chega a baixar listas


def test_falls_back_to_disk_cache_when_offline(tmp_path):
    make_rep(tmp_path).check("8.8.8.8")          # baixa e grava o cache
    rep = make_rep(tmp_path, down_handler).check("45.9.148.10")
    assert rep.listed and "c2" in rep.sources


def test_offline_without_cache_never_breaks(tmp_path):
    rep = make_rep(tmp_path, down_handler).check("45.9.148.10")
    assert not rep.listed and not rep.available
    assert "indisponíveis" in rep.note


def test_feeds_are_cached_between_checks(tmp_path):
    calls = []

    def spy(request):
        calls.append(request.url.path)
        return ok_handler(request)

    r = make_rep(tmp_path, spy)
    r.check("8.8.8.8")
    r.check("1.1.1.1")
    assert len(calls) == len(FEEDS)


def test_reputation_escalates_severity_and_audits(tmp_path):
    soar = make_soar(make_rep(tmp_path))
    inc = soar.ingest(alert("45.9.148.10"))
    assert inc.severity is Severity.HIGH
    assert inc.reputation["listed"]
    events = [e["event"] for e in soar.ledger.entries]
    assert "IP_REPUTATION" in events and "SEVERITY_ESCALATED" in events
    assert soar.ledger.verify_integrity()[0]


def test_tor_is_only_informative(tmp_path):
    soar = make_soar(make_rep(tmp_path))
    inc = soar.ingest(alert("185.220.101.7"))
    assert inc.reputation["sources"] == ["tor"]
    assert inc.severity is Severity.LOW  # não escala


def test_never_lowers_severity(tmp_path):
    soar = make_soar(make_rep(tmp_path))
    inc = soar.ingest(alert("77.88.1.2", Severity.CRITICAL))
    assert inc.severity is Severity.CRITICAL


def test_telegram_shows_reputation(tmp_path):
    soar = make_soar(make_rep(tmp_path))
    inc = soar.ingest(alert("45.9.148.10"))
    assert "Reputação" in format_alert(inc)
