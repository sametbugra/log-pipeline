# Log Pipeline

A pipeline that converts e-commerce logs in different formats
(JSON, Apache, key-value) into a common data model and stores
them in MongoDB.

## Tech Stack
Python · MongoDB · Docker Compose

## Architecture
log-generator → log-consumer → MongoDB (`normalized_logs`)

## Getting Started
Requirements: Docker and Docker Compose

```bash
git clone https://github.com/KULLANICI_ADIN/log-pipeline.git
cd log-pipeline
docker compose up --build
```

## Known Limitations
- Masking applies only to Apache client IP addresses.
- There is no general masking for passwords or tokens yet.