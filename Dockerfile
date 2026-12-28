# Arisec web app: public demo-only preview by default.
#
#   docker build -t arisec .
#   docker run -p 8000:8000 -v arisec-data:/data \
#     -e ARISEC_PUBLIC_ORIGIN=https://your-domain.example arisec
#
# The container must sit behind a proxy that terminates HTTPS; see docs/DEPLOY.md.
# python:3.12-slim, pinned to the digest that was tested (Python 3.12.16).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.lock ./
# Exact versions, and only files whose hashes match the ones PyPI published.
RUN pip install --no-deps --require-hashes -r requirements.lock && pip check
COPY arisec ./arisec
# Operator commands (grant a plan, erase an account), run with `python tools/arisec_admin.py --data /data ...`
COPY tools/arisec_admin.py ./tools/

# Run as an unprivileged user; the only writable place is the data volume.
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin arisec \
    && mkdir /data && chown arisec /data
USER arisec
# The upload reader must work inside its own limits on Linux; stop the build if it doesn't.
RUN python -m arisec.engine.codescan_worker --self-test
VOLUME ["/data"]

ENV ARISEC_HOST=0.0.0.0 \
    ARISEC_PORT=8000 \
    ARISEC_DATA=/data \
    ARISEC_DEMO_ONLY=1
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=4)"]

CMD ["python", "-m", "arisec.web"]
