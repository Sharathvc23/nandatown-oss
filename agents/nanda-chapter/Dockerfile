FROM python:3.13-slim

WORKDIR /app

# wheels/ is optional: when present (see README.md) the image installs
# offline from it, for build hosts whose containers cannot reach PyPI.
COPY requirements.txt wheels* /tmp/build/
RUN if ls /tmp/build/*.whl >/dev/null 2>&1; then \
        pip install --no-cache-dir --no-index --find-links /tmp/build -r /tmp/build/requirements.txt; \
    else \
        pip install --no-cache-dir -r /tmp/build/requirements.txt; \
    fi && rm -rf /tmp/build

COPY src/ /app

ENV PYTHONUNBUFFERED=1

EXPOSE 8000

# --host auto: :: where the host has IPv6 (Railway's private network), else 0.0.0.0.
CMD ["python", "__main__.py", "--host", "auto", "--port", "8000"]
