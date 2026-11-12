# agen-scan: no third-party packages. The image holds Python and this code only.
FROM python:3.13-alpine
RUN adduser -D -u 10001 scan
WORKDIR /app
COPY agenscan /app/agenscan
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app
USER scan
ENTRYPOINT ["python", "-m", "agenscan"]
