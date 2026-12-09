# PipelineGuard AI - Production Multi-Stage Dockerfile
FROM node:20-alpine AS frontend-builder
WORKDIR /web
COPY web/package*.json ./
RUN npm ci --silent
COPY web/ ./
RUN npm run build

FROM python:3.12-slim AS runner
WORKDIR /app

# Install git for repo analysis and pre-commit hook support
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies
COPY pyproject.toml requirements.txt README.md ./
RUN pip install --no-cache-dir -e .

# Copy application backend & tests
COPY src/ ./src/
COPY tests/ ./tests/

# Copy built frontend assets from builder stage
COPY --from=frontend-builder /web/dist ./web/dist

ENV PYTHONUNBUFFERED=1
ENV PIPELINEGUARD_ENV=production
EXPOSE 8765

CMD ["python", "-m", "pipelineguard.cli", "serve", "--host", "0.0.0.0", "--port", "8765"]
