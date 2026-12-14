FROM python:3.12-slim

WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.115.6 uvicorn==0.34.0 httpx==0.28.1 redis==5.2.1
COPY lab/service_demo/app.py lab/service_demo/permissions.py ./
COPY service_guard ./service_guard

CMD ["uvicorn", "app:app", "--uds", "/run/web-upstream/app.sock", "--no-access-log"]
