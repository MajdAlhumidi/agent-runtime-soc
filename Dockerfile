FROM node:24-alpine AS dashboard
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 soc \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /app --shell /usr/sbin/nologin soc \
    && install -d -m 0700 -o soc -g soc /app/data \
    && install -m 0600 -o soc -g soc /dev/null /app/data/.volume-initialized
COPY app ./app
COPY runtime_sdk ./runtime_sdk
COPY demo_agents ./demo_agents
COPY scripts/backup_sqlite.py scripts/verify_audit.py scripts/rotate_data_keys.py ./scripts/
COPY --from=dashboard /build/dist ./frontend/dist
USER 10001:10001
EXPOSE 8765
CMD ["sh","-c","umask 077; exec python -m uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8765 --no-access-log"]
