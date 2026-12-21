# Backend image: the FastAPI API and the scan/migrate engine it calls.   docker compose up --build
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    PQC_DATABASE_URL=sqlite:////data/pqc_web.db PQC_UPLOAD_DIR=/data/uploads
WORKDIR /app
COPY requirements-backend.txt requirements-docker.txt ./
RUN pip install --no-cache-dir -r requirements-docker.txt
COPY src ./src
COPY backend ./backend
COPY data ./data
COPY demo ./demo
COPY audio_stego ./audio_stego
COPY docker/backend-entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && mkdir -p /data
EXPOSE 8000
ENTRYPOINT ["/entrypoint.sh"]
