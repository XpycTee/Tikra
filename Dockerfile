FROM python:3.14-alpine AS builder

WORKDIR /build
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.14-alpine AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TIKRA_DATA_DIR=/data

WORKDIR /app
COPY --from=builder /install/ /usr/local/
COPY tikra/ ./tikra/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint

RUN mkdir -p /data \
    && chmod 755 /usr/local/bin/docker-entrypoint

EXPOSE 8000 8443

HEALTHCHECK CMD ["wget", "-q", "--tries=1", "--spider", "http://localhost:8000/livez"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint"]
