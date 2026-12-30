# Hardened Dockerfile for CyberGuard Multi-Agent AI
# Strictly defensive, local-first, non-root (UID/GID 10001) container.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    CYBERGUARD_HOST=0.0.0.0 \
    CYBERGUARD_PORT=8000 \
    CYBERGUARD_DATA_DIR=/app/data \
    CYBERGUARD_PROMPTS_DIR=/app/prompts \
    CYBERGUARD_LLM_PROVIDER=offline

# Create dedicated unprivileged user/group (10001:10001)
RUN groupadd --gid 10001 cyberguard \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home cyberguard

WORKDIR /app

# Install Python dependencies first for better layer caching
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code, versioned defensive prompts, and license
COPY app ./app
COPY prompts ./prompts
COPY run.py LICENSE ./

# Prepare writable data mountpoint owned by non-root user
RUN mkdir -p /app/data \
    && chown -R 10001:10001 /app/data /app/app /app/prompts /app/run.py

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3); assert r.status == 200"]

CMD ["python", "run.py"]
