# Base pinned tag@digest; Dependabot bumps it. Dependencies come from the
# fully pinned app/requirements.txt.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY app/requirements.txt /app/requirements.txt
RUN pip install --root-user-action=ignore -r /app/requirements.txt

COPY app/fetcher.py app/adapters.py app/sanitize.py app/extract_worker.py app/embedded.py /app/

# nobody. The service runs with a read-only root filesystem; nothing here
# needs to own anything.
USER 65534:65534
WORKDIR /app
EXPOSE 8080
CMD ["python", "/app/fetcher.py"]
