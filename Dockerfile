# syntax=docker/dockerfile:1.7
# Remy container image: the `remy` CLI by default, plus the optional web workspace.
#   docker run --rm -v "$PWD:/work" ghcr.io/jaybrownlee/remy report scan.json -o remy-report

FROM ghcr.io/astral-sh/uv:0.10.11 AS uv

FROM python:3.12-slim-bookworm AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project
COPY remy ./remy
COPY scripts ./scripts
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim-bookworm
ARG VERSION=dev
LABEL org.opencontainers.image.title="remy" \
      org.opencontainers.image.description="Turn Prowler AWS findings into reviewable remediation reports with HIPAA references and suggested Terraform." \
      org.opencontainers.image.source="https://github.com/jaybrownlee/remy" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
RUN useradd --create-home --uid 10001 remy
COPY --from=build /app/.venv /app/.venv
COPY --from=build /app/scripts /app/scripts
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    REMY_DATA_DIR=/data
RUN mkdir -p /data /work && chown remy:remy /data /work
USER remy
WORKDIR /work
ENTRYPOINT ["remy"]
CMD ["--help"]
