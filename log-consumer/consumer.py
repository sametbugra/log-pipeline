import json
import os
import re
import shlex
import uuid
from datetime import datetime, timezone
from pathlib import Path
from pymongo import MongoClient


REQUIRED_JSON_FIELDS = [
    "event_id",
    "time",
    "level",
    "service",
    "message"
]
# Apache erişim logunun beklenen yapısını tanımlar.
APACHE_LOG_PATTERN = re.compile(
            r'^(?P<client>\S+) (?P<ident>\S+) (?P<remote_user>\S+) '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<url>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) '
    r'"(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"$'
)

def utc_timestamp():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_json_log(raw_line):
    return json.loads(raw_line)

def parse_key_value_log(raw_line):
    parsed_log = {}

    for item in shlex.split(raw_line):
        if "=" not in item:
            raise ValueError(
                f"Invalid key-value field: {item}"
            )

        key, value = item.split("=", 1)
        parsed_log[key] = value

    missing_fields = [
        field
        for field in REQUIRED_JSON_FIELDS
        if not parsed_log.get(field)
    ]

    if missing_fields:
        raise ValueError(
            f"Required fields missing: {', '.join(missing_fields)}"
        )

    return parsed_log


def parse_apache_log(raw_line):
    # Ham satırın belirlediğimiz Apache formatına uyup uymadığını kontrol eder.
    match = APACHE_LOG_PATTERN.match(raw_line.strip())

    # Satır desene uymuyorsa hatayı üst katmana bildirir.
    if not match:
        raise ValueError("Unsupported Apache log format")

    # Regex içinde isim verdiğimiz alanları sözlüğe dönüştürür.
    parsed_log = match.groupdict()

    # Dosyadan gelen sayılar metindir; hesaplanabilmeleri için int yaparız.
    parsed_log["status"] = int(parsed_log["status"])

    # Apache cevap boyutunu bilmiyorsa "-" yazabilir; bunu 0 kabul ediyoruz.
    parsed_log["size"] = (
        0
        if parsed_log["size"] == "-"
        else int(parsed_log["size"])
    )

    return parsed_log

def normalize_apache_log(parsed_log, raw_line):
    status = parsed_log["status"]

    if status >= 500:
        severity = "ERROR"
    elif status >= 400:
        severity = "WARN"
    else:
        severity = "INFO"

    event_match = re.search(
        r"[?&]event_id=([^&\s]+)",
        parsed_log["url"]
    )

    event_id = (
        event_match.group(1)
        if event_match
        else f"missing-{uuid.uuid4()}"
    )

    log_time = datetime.strptime(
        parsed_log["time"],
        "%d/%b/%Y:%H:%M:%S %z"
    )

    timestamp = (
        log_time.astimezone(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )

    service_name = parsed_log["user_agent"].split("/", 1)[0]
    path = parsed_log["url"].split("?", 1)[0]

    redacted_raw_message = raw_line.replace(
        parsed_log["client"],
        "X.X.X.X",
        1
    )

    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "source_type": "web_access",
        "service_name": service_name,
        "severity": severity,
        "message": (
            f'{parsed_log["method"]} {path} returned {status}'
        ),
        "raw_message": redacted_raw_message,
        "parse_status": "success",
        "flags": {
            "is_error": severity == "ERROR",
            "required_field_missing": False,
            "sensitive_data_redacted": True
        }
    }


def normalize_json_log(parsed_log, raw_line):
    missing_fields = [
        field
        for field in REQUIRED_JSON_FIELDS
        if not parsed_log.get(field)
    ]

    severity = str(
        parsed_log.get("level", "UNKNOWN")
    ).upper()

    return {
        "event_id": parsed_log.get(
            "event_id",
            f"missing-{uuid.uuid4()}"
        ),
        "timestamp": parsed_log.get(
            "time",
            utc_timestamp()
        ),
        "source_type": "application",
        "service_name": parsed_log.get(
            "service",
            "unknown"
        ),
        "severity": severity,
        "message": parsed_log.get(
            "message",
            "Required field missing"
        ),
        "raw_message": raw_line,
        "parse_status": (
            "success" if not missing_fields else "partial"
        ),
        "flags": {
            "is_error": severity == "ERROR",
            "required_field_missing": bool(missing_fields),
            "sensitive_data_redacted": False
        }
    }


def extract_json_field(raw_line, field_name):
    pattern = rf'"{field_name}"\s*:\s*"([^"]*)"'
    match = re.search(pattern, raw_line)

    if match:
        return match.group(1)

    return None


def create_failed_json_log(raw_line, error):
    return {
        "event_id": (
            extract_json_field(raw_line, "event_id")
            or f"parse-error-{uuid.uuid4()}"
        ),
        "timestamp": (
            extract_json_field(raw_line, "time")
            or utc_timestamp()
        ),
        "source_type": "application",
        "service_name": "unknown",
        "severity": "ERROR",
        "message": f"Invalid JSON: {error.msg}",
        "raw_message": raw_line,
        "parse_status": "failed",
        "flags": {
            "is_error": True,
            "required_field_missing": True,
            "sensitive_data_redacted": False
        }
    }


def create_failed_apache_log(raw_line, error):
    redacted_raw_message = re.sub(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        "X.X.X.X",
        raw_line
    )

    return {
        "event_id": f"failed-{uuid.uuid4()}",
        "timestamp": utc_timestamp(),
        "source_type": "web_access",
        "service_name": "unknown",
        "severity": "UNKNOWN",
        "message": f"Apache log could not be parsed: {error}",
        "raw_message": redacted_raw_message,
        "parse_status": "failed",
        "flags": {
            "is_error": False,
            "required_field_missing": True,
            "sensitive_data_redacted": True
        }
    }


def create_failed_key_value_log(raw_line, error):
    return {
        "event_id": f"failed-{uuid.uuid4()}",
        "timestamp": utc_timestamp(),
        "source_type": "application",
        "service_name": "unknown",
        "severity": "UNKNOWN",
        "message": f"Key-Value log could not be parsed: {error}",
        "raw_message": raw_line,
        "parse_status": "failed",
        "flags": {
            "is_error": False,
            "required_field_missing": True,
            "sensitive_data_redacted": False
        }
    }


def process_key_value_file(file_path):
    normalized_logs = []
    success_count = 0
    failed_count = 0

    with file_path.open("r", encoding="utf-8") as file:
        for line_number, raw_line in enumerate(file, start=1):
            raw_line = raw_line.strip()

            if not raw_line:
                continue

            try:
                parsed_log = parse_key_value_log(raw_line)
                normalized_log = normalize_json_log(
                    parsed_log,
                    raw_line
                )
                success_count += 1

                print(
                    f"[SUCCESS] line={line_number} "
                    f"event_id={normalized_log['event_id']}"
                )

            except (ValueError, KeyError) as error:
                normalized_log = create_failed_key_value_log(
                    raw_line,
                    error
                )
                failed_count += 1

                print(
                    f"[FAILED] line={line_number} "
                    f"event_id={normalized_log['event_id']} "
                    f"reason={error}"
                )

            normalized_logs.append(normalized_log)

    return normalized_logs, success_count, failed_count


def process_apache_file(file_path):
    normalized_logs = []
    success_count = 0
    failed_count = 0

    with file_path.open("r", encoding="utf-8") as file:
        for line_number, raw_line in enumerate(file, start=1):
            raw_line = raw_line.strip()

            if not raw_line:
                continue

            try:
                parsed_log = parse_apache_log(raw_line)
                normalized_log = normalize_apache_log(
                    parsed_log,
                    raw_line
                )
                success_count += 1

                print(
                    f"[SUCCESS] line={line_number} "
                    f"event_id={normalized_log['event_id']}"
                )

            except (ValueError, KeyError) as error:
                normalized_log = create_failed_apache_log(
                    raw_line,
                    error
                )
                failed_count += 1

                print(
                    f"[FAILED] line={line_number} "
                    f"event_id={normalized_log['event_id']} "
                    f"reason={error}"
                )

            normalized_logs.append(normalized_log)

    return normalized_logs, success_count, failed_count


def process_json_file(file_path):
    normalized_logs = []
    success_count = 0
    failed_count = 0

    with file_path.open("r", encoding="utf-8") as file:
        for line_number, raw_line in enumerate(file, start=1):
            raw_line = raw_line.strip()

            if not raw_line:
                continue

            try:
                parsed_log = parse_json_log(raw_line)
                normalized_log = normalize_json_log(
                    parsed_log,
                    raw_line
                )
                success_count += 1

                print(
                    f"[SUCCESS] line={line_number} "
                    f"event_id={normalized_log['event_id']}"
                )

            except json.JSONDecodeError as error:
                normalized_log = create_failed_json_log(
                    raw_line,
                    error
                )
                failed_count += 1

                print(
                    f"[FAILED] line={line_number} "
                    f"event_id={normalized_log['event_id']} "
                    f"reason={error.msg}"
                )

            normalized_logs.append(normalized_log)

    return normalized_logs, success_count, failed_count


def write_logs_to_mongodb(normalized_logs):
    mongo_uri = os.getenv(
        "MONGO_URI",
        "mongodb://mongodb:27017"
    )

    database_name = os.getenv(
        "MONGO_DB",
        "log_pipeline"
    )

    client = MongoClient(
        mongo_uri,
        serverSelectionTimeoutMS=5000
    )

    try:
        client.admin.command("ping")

        database = client[database_name]
        collection = database["normalized_logs"]

        collection.create_index(
            "event_id",
            unique=True
        )

        inserted_count = 0
        updated_count = 0

        for normalized_log in normalized_logs:
            result = collection.update_one(
                {"event_id": normalized_log["event_id"]},
                {"$set": normalized_log},
                upsert=True
            )

            if result.upserted_id is not None:
                inserted_count += 1
            else:
                updated_count += result.modified_count

        return inserted_count, updated_count

    finally:
        client.close()


def main():
    raw_log_dir = Path(
        os.getenv("RAW_LOG_DIR", "/app/raw_logs")
    )

    json_file = raw_log_dir / "application.jsonl"
    apache_file = raw_log_dir / "apache_access.log"
    worker_file = raw_log_dir / "worker.log"

    for log_file in (json_file, apache_file, worker_file):
        if not log_file.exists():
            raise FileNotFoundError(
                f"Log file not found: {log_file}"
            )

    json_logs, json_success, json_failed = (
        process_json_file(json_file)
    )

    apache_logs, apache_success, apache_failed = (
        process_apache_file(apache_file)
    )

    worker_logs, worker_success, worker_failed = (
        process_key_value_file(worker_file)
    )

    normalized_logs = json_logs + apache_logs + worker_logs
    mongo_inserted, mongo_updated = write_logs_to_mongodb(
        normalized_logs
    )

    print("\nMongoDB write completed:")
    print(f"- Inserted: {mongo_inserted}")
    print(f"- Updated: {mongo_updated}")

    print("\nJSON processing completed:")
    print(f"- Successful: {json_success}")
    print(f"- Failed: {json_failed}")
    print(f"- Normalized records: {len(json_logs)}")

    print("\nApache processing completed:")
    print(f"- Successful: {apache_success}")
    print(f"- Failed: {apache_failed}")
    print(f"- Normalized records: {len(apache_logs)}")

    print("\nKey-Value processing completed:")
    print(f"- Successful: {worker_success}")
    print(f"- Failed: {worker_failed}")
    print(f"- Normalized records: {len(worker_logs)}")

    print("\nAll processing completed:")
    print(f"- Total records: {len(normalized_logs)}")

    if normalized_logs:
        print("Example normalized record:")
        print(
            json.dumps(
                normalized_logs[0],
                indent=2,
                ensure_ascii=False
            )
        )





if __name__ == "__main__":
    main()
