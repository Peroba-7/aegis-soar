# Aegis SOAR

[![testes](https://github.com/Peroba-7/aegis-soar/actions/workflows/tests.yml/badge.svg)](https://github.com/Peroba-7/aegis-soar/actions/workflows/tests.yml)

Orquestrador de resposta a incidentes com guardrails, aprovação humana,
máquina de estados e cadeia de auditoria encadeada por SHA-256.

## Arquitetura

<p align="center"><img src="docs/arquitetura.gif" alt="Arquitetura animada do Aegis SOAR" width="560"></p>

> 💡 Cada pulso de luz é um incidente percorrendo o fluxo. Versão interativa: [`docs/arquitetura.html`](docs/arquitetura.html).

```mermaid
flowchart TD
    SENSOR["Sensores<br/>(NetSentinel, Suricata, ...)"] -->|"POST /api/incidents<br/>(chave sensor)"| API

    subgraph AEGIS["Aegis SOAR"]
        API["API FastAPI"] --> AUTH{"Autenticação<br/>por papel"}
        AUTH -->|analyst / sensor| ENGINE["Orquestrador"]
        ENGINE --> DEDUP{"IP já ativo?"}
        DEDUP -->|sim| MERGE["Soma ocorrência<br/>(escalona severidade)"]
        DEDUP -->|não| GUARD{"Guardrails<br/>(allowlist, IP protegido)"}
        GUARD -->|bloqueado| BLOCKED["BLOCKED_BY_POLICY"]
        GUARD -->|ok| APPROVAL["AWAITING_APPROVAL"]
        APPROVAL -->|analista aprova| EXEC["Executor (dry-run)"]
        EXEC --> CONTAINED["CONTAINED"]
        CONTAINED -->|TTL expira| ROLLBACK["ROLLED_BACK"]
        ENGINE -.registra tudo.-> LEDGER[("Cadeia de auditoria<br/>SHA-256 encadeada")]
        ENGINE --> DB[("SQLite")]
    end

    ANALYST["Analista"] -->|dashboard web| API
```

Fluxo: `RECEIVED → EVALUATING_GUARDRAILS → (BLOCKED_BY_POLICY | AWAITING_APPROVAL
→ APPROVED → EXECUTING → CONTAINED → ROLLED_BACK)`. Cada passo é registrado na
cadeia de auditoria, e qualquer alteração em um registro antigo quebra os hashes.

## Rodar

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m uvicorn src.api.main:app --reload --port 8090
```

- Dashboard: http://127.0.0.1:8090
- Documentação da API: http://127.0.0.1:8090/docs

A porta 8080 fica livre para o Caddy do NetSentinel. Use `127.0.0.1` em vez de `localhost`:
o NetSentinel envia HSTS para `localhost`, e o navegador passaria a exigir HTTPS também aqui.

Para o NetSentinel (no Docker) enviar incidentes, suba com `--host 0.0.0.0 --port 8090`.

## Inteligência de ameaça (CISA KEV + FIRST EPSS)

Quando um incidente traz uma **CVE** (campo `cve`, ou detectada no texto do evento),
o Aegis consulta duas fontes públicas e gratuitas, sem chave de API:

- **CISA KEV**: a CVE já está sendo explorada em ataques reais?
- **FIRST EPSS**: qual a probabilidade (0–100%) de ser explorada em 30 dias?

Com isso, a severidade é **escalada automaticamente** antes dos guardrails:
no KEV → `CRITICAL`; EPSS ≥ 50% → `HIGH`; EPSS ≥ 10% → `MEDIUM` (nunca rebaixa).
Tudo fica na cadeia de auditoria (`INCIDENT_ENRICHED`, `SEVERITY_ESCALATED`).
É tolerante a falha: se uma fonte não responde, usa o último catálogo em cache e
o incidente segue sem enriquecimento. Configure em `config/settings.yaml` → `enrichment`.

Exemplo para testar: envie um incidente com a CVE `CVE-2021-44228` (Log4Shell) —
ela está no KEV e com EPSS altíssimo, então o Aegis a eleva a `CRITICAL`.

## Reputação de IP

Cada IP público é checado em listas abertas e gratuitas, **baixadas e consultadas
localmente** (nenhum IP vai para terceiros), com cache em disco e fallback offline:

| Lista | O que indica | Piso de severidade |
|---|---|---|
| abuse.ch Feodo Tracker | servidor C2 de botnet | `HIGH` |
| Spamhaus DROP | rede sequestrada/criminosa | `HIGH` |
| blocklist.de | atacante reportado recentemente | `MEDIUM` |
| Saídas do Tor | anonimização | só etiqueta (não escala) |

Estar listado é um **sinal, não uma prova**: por isso os pisos são conservadores e
nunca rebaixam a severidade. IPs privados/reservados são ignorados. Eventos
`IP_REPUTATION` e `SEVERITY_ESCALATED` na auditoria; selo `REPUTAÇÃO`/`TOR` no painel.
Configure em `config/settings.yaml` → `reputation`.

## Resumo por IA local (Ollama)

Botão **🤖 IA** no painel: um modelo rodando **na sua máquina** (via [Ollama](https://ollama.com))
lê os fatos do incidente (evento, IP, CVE/KEV/EPSS, reputação, campanha) e devolve
um resumo, o nível de risco e uma sugestão de próximo passo. Nenhum dado sai da máquina.

- A IA **só sugere**: não muda estado, não aprova, não executa.
- O prompt recebe apenas fatos estruturados e é instruído a não inventar nada além deles.
- Cada resumo entra na auditoria (`AI_SUMMARY`) com o modelo usado e o hash SHA-256 do texto.
- Ollama fora do ar ou modelo ausente → erro claro (`503`), o resto do Aegis segue normal.

```powershell
ollama pull qwen2.5:3b   # leve e bom em português
```

Configure em `config/settings.yaml` → `ai`. Status: `GET /api/ai/status`.

## Docker

```powershell
docker compose up -d --build
docker compose exec aegis python -m src.cli criar carap analyst
```

Imagem `python:3.12-slim` com usuário sem privilégios, healthcheck em `/api/health`,
banco num volume (`aegis-data`) e o seu `config/settings.yaml` montado só-leitura
(crie a partir de `config/settings.example.yaml` antes de subir). A porta fica
presa em `127.0.0.1:8090`. O container fala com o Ollama do Windows/Mac por
`host.docker.internal` (variável `AEGIS_OLLAMA_URL`).

## Correlação e métricas

**Correlação de campanhas:** incidentes de IPs diferentes que compartilham a mesma
CVE ou o mesmo tipo de evento, numa janela recente, são agrupados como uma campanha
(selo `CAMPANHA ×N` e evento `INCIDENT_CORRELATED` na auditoria). Ajuda a ver 10
alertas soltos como um ataque coordenado. Janela em `config/settings.yaml` → `correlation`.

**Painel de métricas** (`GET /api/metrics`, seção *Métricas* no dashboard):
tempo médio até conter (MTTR), taxa de auto-aprovação, incidentes com exploração ativa
(KEV), número de campanhas, e distribuição por severidade, sensor e estado.

## Alertas e aprovação pelo Telegram

<p align="center"><img src="docs/telegram.png" alt="Alertas do Aegis no Telegram com aprovação pelo celular" width="320"></p>

*Alertas reais no celular: CVE explorada ativamente (KEV) ligada a ransomware, IP reconhecido como servidor C2 de botnet, e cada decisão registrada com o nome de quem aprovou ou rejeitou.*

Opcional. Quando um incidente entra em **AWAITING_APPROVAL** (a partir de
`alert_min_severity`), o Aegis manda uma mensagem ao analista com botões
**Aprovar / Rejeitar** que funcionam pelo celular — sem servidor público, via
long-polling (`getUpdates`). Só o `chat_id` configurado pode agir, e cada
decisão entra na auditoria como `telegram:<nome>`. Tolerante a falha e desligado
por padrão.

Para ativar:
1. Crie um bot no **@BotFather** e copie o token.
2. Descubra seu `chat_id` (ex.: fale com o bot e abra
   `https://api.telegram.org/bot<token>/getUpdates`).
3. Em `config/settings.yaml` → `telegram`: `enabled: true`, `bot_token`, `chat_id`.

## Acesso (chaves de API)

A API exige uma chave (`Authorization: Bearer aegis_...`). Só o hash SHA-256 fica no banco.

```powershell
python -m src.cli criar ana analyst        # vê, envia, aprova, executa, rollback
python -m src.cli criar vera viewer        # só vê
python -m src.cli criar netsentinel sensor # só envia incidentes
python -m src.cli listar
python -m src.cli revogar ana              # vale na hora, sem reiniciar
```

No dashboard, entre com a chave. A auditoria registra o nome do dono da chave.
Para desligar (só em desenvolvimento): `auth.enabled: false` em `config/settings.yaml`.

## Testes

```powershell
python -m pytest
```

O GitHub Actions roda a suíte inteira em Python 3.12 e 3.13 a cada push e pull request
(`.github/workflows/tests.yml`).

## Estrutura

| Pasta | Conteúdo |
|---|---|
| `src/domain` | Modelos e máquina de estados |
| `src/security` | Guardrails, cadeia de auditoria e chaves de API |
| `src/engine` | Orquestrador e carregamento de playbooks |
| `src/enrichment` | Inteligência de ameaça (CISA KEV + FIRST EPSS) e reputação de IP |
| `src/ai` | Resumo e sugestão por IA local (Ollama) |
| `src/notifications` | Alertas e aprovação pelo Telegram |
| `src/executors` | Executores de contenção (hoje só `dry-run`, simulado) |
| `src/storage` | Persistência SQLite (incidentes + auditoria) |
| `src/api` | API FastAPI + agendador de TTL |
| `src/cli.py` | Criar, listar e revogar chaves de API |
| `src/web` | Dashboard |
| `config/settings.yaml` | Redes protegidas, auto-aprovação, executor, banco, agendador |
| `playbooks/*.yaml` | Ação e TTL padrão por tipo de evento |

## Fluxo

`RECEIVED → EVALUATING_GUARDRAILS → (BLOCKED_BY_POLICY | AWAITING_APPROVAL | APPROVED)
→ EXECUTING → CONTAINED → ROLLED_BACK` (manual ou automático quando o TTL expira).

Incidentes e auditoria ficam em `data/aegis.db` e sobrevivem a reinícios.
Para começar do zero, pare o servidor e apague `data/aegis.db`.
O rollback por TTL roda sozinho em segundo plano (`scheduler.ttl_check_seconds`).
