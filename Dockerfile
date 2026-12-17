# Daredevil container image (v10). Offline-first: the image carries the detections, the fixtures
# and the lab replays, so `docker run IMAGE demo` and `docker run IMAGE hunt --offline ...` work
# with no workspace. Live hunts read the same settings as the CLI (DAREDEVIL_* environment
# variables or a mounted daredevil.yaml) and need an Azure identity; Kingpin's guard still
# refuses every host that isn't a marked lab host.
#
#   docker build -t daredevil .
#   docker run --rm daredevil demo
#   docker run --rm -v "$PWD/export:/data:ro" daredevil hunt --offline /data --profile crowdstrike

ARG PYTHON_IMAGE=python:3.12-slim

FROM ${PYTHON_IMAGE} AS build
ARG UV_VERSION=0.11.32
RUN pip install --no-cache-dir --root-user-action=ignore "uv==${UV_VERSION}"
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PYTHON=python3.12
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="Daredevil" \
      org.opencontainers.image.description="Detects attacks that blind EDR by treating silence as a signal" \
      org.opencontainers.image.source="https://github.com/danielguillaumont/daredevil" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.authors="Daniel Guillaumont"
RUN useradd --create-home --uid 10001 daredevil
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY pyproject.toml daredevil.example.yaml LICENSE NOTICE ./
COPY detections ./detections
COPY tests/fixtures ./tests/fixtures
COPY lab/emulations ./lab/emulations
COPY evals ./evals
COPY docs/scorecard.json docs/scorecard-simulated.json docs/scorecard-recorded.json ./docs/
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1
USER daredevil
ENTRYPOINT ["daredevil"]
CMD ["demo"]
