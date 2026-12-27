# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Create unprivileged UID/GID 10001 user per spec Section 2
RUN groupadd --gid 10001 onboarding \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin --no-create-home onboarding \
    && mkdir -p /data \
    && chown 10001:10001 /data

# Install runtime dependencies first for fast Docker layer caching
RUN pip install --no-cache-dir \
    "fastapi>=0.115.0,<1.0.0" \
    "uvicorn>=0.32.0,<1.0.0" \
    "jinja2>=3.1.4,<4.0.0" \
    "python-multipart>=0.0.17,<1.0.0" \
    "httpx>=0.27.2,<1.0.0" \
    "ldap3>=2.9.1,<3.0.0" \
    "pydantic>=2.9.0,<3.0.0"

COPY pyproject.toml /app/pyproject.toml
COPY src /app/src

RUN pip install --no-cache-dir --no-deps /app

USER 10001:10001

# Test image (adds pytest for disposable container test runs)
FROM base AS test
USER root
RUN pip install --no-cache-dir "pytest>=8.3.0,<9.0.0"
COPY tests /app/tests
USER 10001:10001

# Runtime image (final default stage: single image for both web and provisioner services)
FROM base AS runtime
USER 10001:10001
