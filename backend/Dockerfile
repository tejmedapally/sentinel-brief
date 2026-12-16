# Sentinel Brief API — Lambda container (Function URL)
# Runtime: uvicorn + AWS Lambda Web Adapter
# Alternate entry: Mangum handler in lambda_handler.py (API Gateway style)
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
# Lambda Web Adapter extension
COPY --from=public.ecr.aws/awsguru/aws-lambda-adapter:0.9.1 /lambda-adapter /opt/extensions/lambda-adapter
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PORT=8080 \
    AWS_LWA_PORT=8080 \
    PYTHONUNBUFFERED=1
# Install deps first (better layer cache)
COPY pyproject.toml uv.lock ./
COPY README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev
# Evidence/ATT&CK can be baked in later or mounted; paths come from env
ENV PATH="/app/.venv/bin:$PATH"
# Web Adapter expects a process listening on PORT
CMD ["uvicorn", "sentinel_brief.api.main:app", "--host", "0.0.0.0", "--port", "8080"]
