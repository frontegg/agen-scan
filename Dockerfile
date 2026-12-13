# agen-scan in a container. Run it with --network none (docker-compose.yml does).
# Published image (image.yml): always EXTRA=model, CORE_SPEC = the core wheel, and the wheels come
# from dist-local only (PIP_NO_INDEX, PIP_FIND_LINKS). numpy is the one download, pinned by hash.
# The model weights are not in git: a local build from the clone has no model, so its scan needs
# --model off (the rules only). Use the published image for the default scan.
FROM python:3.13-alpine@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5
ARG EXTRA=
ARG PIP_FIND_LINKS
ARG PIP_NO_INDEX
ARG CORE_SPEC=/app
RUN adduser -D -u 10001 scan
WORKDIR /app
COPY pyproject.toml README.md LICENSE /app/
COPY docker/numpy-requirements.txt /app/docker/
COPY agenscan /app/agenscan
COPY dist-local /app/dist-local
RUN if [ -n "$EXTRA" ]; then env -u PIP_NO_INDEX -u PIP_FIND_LINKS pip install --no-cache-dir --no-deps --only-binary=:all: --require-hashes -r /app/docker/numpy-requirements.txt; fi
RUN pip install --no-cache-dir "${CORE_SPEC}${EXTRA:+[$EXTRA]}"
# Run from another folder: `python -m agenscan` in /app would import the source copy, not the installed package.
WORKDIR /home/scan
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER scan
ENTRYPOINT ["python", "-m", "agenscan"]
