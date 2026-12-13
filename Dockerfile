# Aegis SOAR em container: imagem enxuta, usuário sem privilégios.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY src ./src
COPY playbooks ./playbooks
COPY config/settings.example.yaml ./config/settings.example.yaml
# Configuração padrão segura (auth ligada, Telegram desligado). O docker-compose
# monta o seu config/settings.yaml real por cima deste.
COPY config/settings.example.yaml ./config/settings.yaml

RUN useradd --create-home --uid 1000 aegis \
    && mkdir -p /app/data \
    && chown -R aegis:aegis /app/data
USER aegis

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/api/health', timeout=4)"

CMD ["python", "-m", "uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8090"]
