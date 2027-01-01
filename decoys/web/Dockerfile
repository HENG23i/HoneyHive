FROM python:3.10-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HONEYPOT_LOG_DIR=/logs
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY templates templates
COPY static static

USER 10001:10001
EXPOSE 8081
CMD ["gunicorn", "--bind=0.0.0.0:8081", "--workers=1", "--worker-class=sync", "--timeout=15", "app:create_app()"]
