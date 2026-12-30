FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim
WORKDIR /app/ml
# LightGBM needs OpenMP.
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*
COPY ml/pyproject.toml ml/uv.lock ./
RUN uv sync --locked --no-dev --extra api --no-install-project
COPY ml/src src
RUN uv sync --locked --no-dev --extra api
COPY models/reference.json /app/models/
RUN useradd --no-create-home wiretell
USER wiretell
CMD [".venv/bin/uvicorn", "wiretell_ml.api:app", "--host", "0.0.0.0", "--port", "8000"]
