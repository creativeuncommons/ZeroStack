FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/packages/ZeroMCP/zeromcp-py:/app/packages/ZeroLeak/zeroleak-py:/app/packages/ZeroLoop/zeroloop-py:/app/packages/AgentTrace/agenttrace-py:/app/packages/ZeroGuard/zeroguard-py:/app/packages/HyperGate/hypergate-py:/app

RUN groupadd --gid 10001 zerostack && \
    useradd --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin zerostack && \
    mkdir -p /var/lib/zerostack /etc/zerostack && \
    chown -R 10001:10001 /var/lib/zerostack /etc/zerostack

WORKDIR /app
COPY --chown=10001:10001 . /app/

USER 10001:10001

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/health', timeout=3).read()"]

CMD ["python3", "-m", "zerostack.cli", "gateway", "serve", "--config-dir", "/etc/zerostack", "--bind-container", "--host", "0.0.0.0", "--port", "8787", "--budget-db", "/var/lib/zerostack/budget.db"]

FROM base AS enterprise
USER root
COPY deploy/requirements-enterprise.txt /tmp/requirements-enterprise.txt
RUN python3 -m pip install --no-cache-dir --require-hashes -r /tmp/requirements-enterprise.txt && rm -f /tmp/requirements-enterprise.txt
USER 10001:10001
