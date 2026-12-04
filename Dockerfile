FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.source="https://github.com/KianBahasadri/linear-mcp-proxy"

WORKDIR /app
COPY requirements.txt /app/requirements.txt

RUN pip install --no-cache-dir -r /app/requirements.txt \
    && groupadd -g 10001 app \
    && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin app

COPY src /app/src

ENV PYTHONPATH="/app/src" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
CMD ["python", "-m", "linear_mcp"]
