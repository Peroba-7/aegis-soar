# Roadmap — Aegis SOAR

Estado atual: API + dashboard, guardrails, playbooks, maquina de estados,
auditoria SHA-256, SQLite, rollback por TTL, autenticacao por papeis,
deduplicacao, integracao com o NetSentinel, KEV/EPSS, correlacao, metricas,
Telegram, reputacao de IP e de dominio, IA local, Docker e CI. 116 testes. Tudo no GitHub.

> Nota: manter o Aegis SEPARADO do relatorio de pentest (nao integrar os dois).

## 1. Enxergar mais (inteligencia sobre o incidente)
- [x] Enriquecimento por CVE: CISA KEV (explorada ativamente) + FIRST EPSS (probabilidade)
- [x] Reputacao de IP por listas publicas locais (Feodo, Spamhaus DROP, blocklist.de, Tor)
- [x] Reputacao de dominio: Destroylist (phishdestroy, MIT), lista primary_active, baixada localmente como as de IP
- [ ] Enriquecimento de IP: pais, ASN, AbuseIPDB (com chave opcional)
- [x] Resumo e sugestao por IA local (Ollama), so consultivo e auditado
- [x] Correlacao: campanhas por CVE ou tipo de evento numa janela
- [~] Score de risco composto: severidade escala por KEV/EPSS e reputacao do IP (falta historico)

## 2. Agir de verdade (sair do dry-run com seguranca)
- [ ] Executor real plugavel (Windows Firewall / iptables), atras dos guardrails
- [ ] Dry-run continua padrao; real escolhido por playbook
- [ ] Resposta em camadas: isolar host, derrubar sessao, revogar credencial

## 3. Aguentar escala
- [ ] Fila de eventos (Redis) para picos de alertas
- [ ] Varios sensores ao mesmo tempo (Suricata, CrowdSec, honeypots)
- [ ] Migrar SQLite -> PostgreSQL quando o volume crescer
- [ ] Metricas com DuckDB (open-source, analitico embutido) se o volume crescer

## 4. Provar e medir
- [x] Painel de metricas: MTTR, por sensor, por severidade, taxa de auto-aprovacao
- [ ] Exportar auditoria assinada (prova da cadeia SHA-256)
- [ ] Linha do tempo por incidente, com evidencias

## 5. Fechar o ciclo humano
- [x] Alertas e aprovacao pelo Telegram (botoes Aprovar/Rejeitar pelo celular)
- [ ] Papeis mais finos (aprovar ate severidade X)
- [ ] Notas e anexos no incidente

## Prioridade sugerida (mais capacidade por menos esforco)
1. Enriquecimento de IP
2. Correlacao
3. Painel de metricas

## Extras / pendencias
- [ ] MITRE ATT&CK nos playbooks (T1046, T1110, ...)
- [x] Docker para o Aegis (falta empacotar junto com o NetSentinel)
- [x] GitHub Actions rodando os testes a cada push (Python 3.12 e 3.13)
- [ ] Revogar a chave 'netsentinel' duplicada
