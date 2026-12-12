FROM python:3.14-slim AS builder

WORKDIR /build
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.14-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TIKRA_DATA_DIR=/data

WORKDIR /app
COPY --from=builder /install/ /usr/local/
COPY tikra/ ./tikra/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint

RUN mkdir -p /data \
    && useradd --create-home --uid 10001 tikra \
    && chown -R tikra:tikra /app /data \
    && chmod 755 /usr/local/bin/docker-entrypoint

USER tikra

EXPOSE 8000

ENTRYPOINT ["/usr/local/bin/docker-entrypoint"]
CMD ["--host", "0.0.0.0", "--port", "8000"]
