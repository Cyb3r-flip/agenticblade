FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY demo_lab/ ./demo_lab/
COPY examples/ ./examples/

RUN pip install --no-cache-dir .

ENTRYPOINT ["agenticblade"]
CMD ["--help"]
