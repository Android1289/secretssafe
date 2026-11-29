FROM python:3.12-slim

WORKDIR /app

# Install git for repository history scanning
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml requirements.txt README.md ./
COPY secretssafe ./secretssafe
COPY fixtures ./fixtures
COPY scripts ./scripts

RUN pip install --no-cache-dir . && mkdir -p /app/data

ENV SECRETSSAFE_DB=/app/data/secretssafe.db
EXPOSE 8000

CMD ["python", "-m", "secretssafe.server", "run", "--host", "0.0.0.0", "--port", "8000"]
