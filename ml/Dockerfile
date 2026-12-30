FROM python:3.13-slim
RUN pip install --no-cache-dir uv
WORKDIR /app/ml
COPY ml/pyproject.toml ml/uv.lock ./
RUN uv sync --locked --no-dev --extra api --no-install-project
COPY ml/src src
RUN uv sync --locked --no-dev --extra api
COPY models/reference.json /app/models/
RUN useradd --no-create-home wiretell
USER wiretell
CMD [".venv/bin/uvicorn", "wiretell_ml.api:app", "--host", "0.0.0.0", "--port", "8000"]
