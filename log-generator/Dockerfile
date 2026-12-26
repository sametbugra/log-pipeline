FROM python:3.12-slim

WORKDIR /app

COPY log_generator.py /app/log_generator.py

ENV RAW_LOG_DIR=/app/raw_logs

ENTRYPOINT ["python", "log_generator.py"]

CMD ["--count", "10"]
