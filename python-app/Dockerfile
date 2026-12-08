FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd -m appuser && mkdir -p data/private data/papers && chown -R appuser:appuser /app
USER appuser

EXPOSE 7860

# 1 worker keeps the JSON file store consistent.
# Timeout 180 s: the real-key attack runs a full 60 s by design.
CMD ["gunicorn", "app:app", "--workers", "1", "--timeout", "180", "--bind", "0.0.0.0:7860"]
