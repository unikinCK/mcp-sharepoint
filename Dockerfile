# Build stage: same Debian release and Python minor version as the runtime image.
# Base images are pinned by digest; Dependabot proposes updates (.github/dependabot.yml).
FROM python:3.11-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254 AS build

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# The wheels must match the runtime (distroless debian12 = Python 3.11).
RUN python -c "import sys; assert sys.version_info[:2] == (3, 11), sys.version"
WORKDIR /build
# Exact versions with verified hashes only (requirements.txt is generated from
# pyproject.toml with pip-compile --generate-hashes, see README).
COPY requirements.txt ./
RUN pip install --require-hashes --no-deps --only-binary=:all: --target /app/deps -r requirements.txt
# The service itself is pure Python: copied as is, no build backend needed.
COPY src/sharepoint_mcp /app/deps/sharepoint_mcp
RUN python -m compileall -q /app/deps

# Runtime: distroless (no shell, no package manager), runs as nonroot (65532).
FROM gcr.io/distroless/python3-debian12:nonroot@sha256:7d1042ce588ab97019fe95c24ffca7bc5a82ccdac572511d5e09bda4435c89c5

ENV PYTHONPATH=/app/deps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY --from=build /app/deps /app/deps
# Fails the build if a dependency does not import on the runtime Python.
RUN ["python3", "-c", "import sharepoint_mcp.server, sharepoint_mcp.sandbox, docx, openpyxl, pptx, pypdf"]

USER 65532:65532
EXPOSE 8000 9464
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
ENTRYPOINT ["python3", "-m", "sharepoint_mcp"]
