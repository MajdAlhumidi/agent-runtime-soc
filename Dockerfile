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
    && groupadd --system soc && useradd --system --gid soc --home /app soc \
    && mkdir -p /app/data && chown soc:soc /app/data
COPY app ./app
COPY runtime_sdk ./runtime_sdk
COPY demo_agents ./demo_agents
COPY --from=dashboard /build/dist ./frontend/dist
USER soc
EXPOSE 8765
CMD ["python","-m","uvicorn","app.main:create_app","--factory","--host","0.0.0.0","--port","8765","--no-access-log"]
