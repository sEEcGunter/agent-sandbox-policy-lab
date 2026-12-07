FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends make \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 lab

WORKDIR /lab
COPY pyproject.toml README.md LICENSE CHECKLIST.md Makefile ./
COPY labs ./labs
COPY tests ./tests
RUN pip install --no-cache-dir ".[dev]" \
    && chown -R lab:lab /lab

USER lab
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["make", "test", "demo"]
