FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends openvpn iproute2 ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY quiet_port ./quiet_port
COPY static ./static
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
CMD ["uvicorn","quiet_port.main:app","--host","0.0.0.0","--port","8080","--no-proxy-headers","--no-access-log","--limit-concurrency","48"]
