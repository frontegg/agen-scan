# agen-scan in a container. docker-compose.yml runs the scan with network_mode: none.
# Rules only until the release: EXTRA stays empty, so pip installs no third-party package.
FROM python:3.13-alpine
# The release PR sets EXTRA=model. The release smoke test passes the core wheel as CORE_SPEC and installs
# from local wheels only (PIP_FIND_LINKS, PIP_NO_INDEX).
ARG EXTRA=
ARG PIP_FIND_LINKS
ARG PIP_NO_INDEX
ARG CORE_SPEC=/app
RUN adduser -D -u 10001 scan
WORKDIR /app
COPY pyproject.toml README.md LICENSE /app/
COPY agenscan /app/agenscan
COPY dist-local /app/dist-local
RUN pip install --no-cache-dir "${CORE_SPEC}${EXTRA:+[$EXTRA]}"
# Run from another folder: `python -m agenscan` in /app would import the source copy, not the installed package.
WORKDIR /home/scan
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER scan
ENTRYPOINT ["python", "-m", "agenscan"]
