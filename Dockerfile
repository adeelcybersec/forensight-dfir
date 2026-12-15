# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# libpcap for scapy live capture; build deps are not needed (all wheels are prebuilt).
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.lock .
RUN pip install -r requirements.lock

COPY pyproject.toml README.md ./
COPY app ./app
COPY rules ./rules
COPY .streamlit ./.streamlit
COPY build_model.py ./
RUN pip install --no-deps . \
    && python build_model.py > /dev/null \
    && useradd --create-home --uid 10001 forensight \
    && mkdir -p /app/data && chown -R forensight /app/data

USER forensight
ENV FORENSIGHT_DATA_DIR=/app/data
EXPOSE 8000 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health')" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
