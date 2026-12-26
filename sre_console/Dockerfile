FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.8.13 /uv /uvx /bin/

WORKDIR /srv

RUN useradd --create-home --uid 10001 appuser

COPY --chown=appuser:appuser ./pyproject.toml ./
RUN uv sync --no-dev --default-index https://pypi.org/simple

COPY --chown=appuser:appuser ./main.py ./main.py
COPY --chown=appuser:appuser ./static ./static

ENV PATH="/srv/.venv/bin:$PATH"
USER appuser
EXPOSE 8080

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
