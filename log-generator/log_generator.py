import argparse
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path


JSON_TEMPLATES = [
    {
        "level": "INFO",
        "service": "product-service",
        "message": "Product list viewed successfully"
    },
    {
        "level": "WARN",
        "service": "inventory-service",
        "message": "Product stock is running low"
    },
    {
        "level": "ERROR",
        "service": "payment-service",
        "message": "Payment service timeout"
    }
]

APACHE_TEMPLATES = [
    {
        "method": "GET",
        "path": "/api/products",
        "status": 200,
        "response_size": 512
    },
    {
        "method": "GET",
        "path": "/api/orders/42",
        "status": 404,
        "response_size": 128
    },
    {
        "method": "POST",
        "path": "/api/orders",
        "status": 500,
        "response_size": 256
    }
]

KEY_VALUE_TEMPLATES = [
    {
        "level": "INFO",
        "service": "order-worker",
        "message": "Order processing completed"
    },
    {
        "level": "WARN",
        "service": "inventory-worker",
        "message": "Inventory synchronization delayed"
    },
    {
        "level": "ERROR",
        "service": "notification-worker",
        "message": "Customer notification failed"
    }
]


def create_event_id():
    return f"evt-{uuid.uuid4()}"


def utc_timestamp():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def create_json_log(index):
    template = JSON_TEMPLATES[index % len(JSON_TEMPLATES)]

    return {
        "event_id": create_event_id(),
        "time": utc_timestamp(),
        "level": template["level"],
        "service": template["service"],
        "message": template["message"]
    }


def create_apache_log(index):
    template = APACHE_TEMPLATES[index % len(APACHE_TEMPLATES)]
    event_id = create_event_id()
    timestamp = datetime.now(timezone.utc).strftime(
        "%d/%b/%Y:%H:%M:%S +0000"
    )
    client_ip = f"192.168.1.{(index % 20) + 10}"
    path = f'{template["path"]}?event_id={event_id}'

    return (
        f'{client_ip} - user [{timestamp}] '
        f'"{template["method"]} {path} HTTP/1.1" '
        f'{template["status"]} {template["response_size"]} '
        f'"-" "ecommerce-web/1.0"'
    )


def create_key_value_log(index):
    template = KEY_VALUE_TEMPLATES[index % len(KEY_VALUE_TEMPLATES)]

    return (
        f'event_id={create_event_id()} '
        f'time={utc_timestamp()} '
        f'level={template["level"]} '
        f'service={template["service"]} '
        f'message="{template["message"]}"'
    )


def write_invalid_json_log(raw_log_dir):
    event_id = create_event_id()

    invalid_record = (
        f'{{"event_id": "{event_id}", '
        f'"time": "{utc_timestamp()}", '
        f'"level": "ERROR", "service":'
    )

    output_file = raw_log_dir / "application.jsonl"

    with output_file.open("a", encoding="utf-8") as file:
        file.write(invalid_record + "\n")

    return event_id
def write_logs(count, raw_log_dir):
    json_file = raw_log_dir / "application.jsonl"
    apache_file = raw_log_dir / "apache_access.log"
    key_value_file = raw_log_dir / "worker.log"

    counts = {
        "json": 0,
        "apache": 0,
        "key_value": 0
    }

    with (
        json_file.open("a", encoding="utf-8") as json_output,
        apache_file.open("a", encoding="utf-8") as apache_output,
        key_value_file.open("a", encoding="utf-8") as key_value_output
    ):
        for index in range(count):
            format_index = index % 3

            if format_index == 0:
                record = create_json_log(counts["json"])
                json_output.write(
                    json.dumps(record, ensure_ascii=False) + "\n"
                )
                counts["json"] += 1

            elif format_index == 1:
                record = create_apache_log(counts["apache"])
                apache_output.write(record + "\n")
                counts["apache"] += 1

            else:
                record = create_key_value_log(counts["key_value"])
                key_value_output.write(record + "\n")
                counts["key_value"] += 1

    return counts


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Generate raw e-commerce logs."
    )
    parser.add_argument(
        "--count",
        type=int,
        default=10,
        help="Total number of valid logs to generate."
    )
    parser.add_argument(
        "--include-invalid",
        action="store_true",
        help="Add one intentionally invalid JSON log."
    )
    return parser.parse_args()


def main():
    args = parse_arguments()

    if args.count < 1:
        raise ValueError("--count must be greater than zero")

    raw_log_dir = Path(os.getenv("RAW_LOG_DIR", "/app/raw_logs"))
    raw_log_dir.mkdir(parents=True, exist_ok=True)

    counts = write_logs(args.count, raw_log_dir)

    invalid_event_id = None

    if args.include_invalid:
        invalid_event_id = write_invalid_json_log(raw_log_dir)

    print(f"Generated {args.count} logs:")
    print(f'- JSON: {counts["json"]}')
    print(f'- Apache: {counts["apache"]}')
    print(f'- Key-value: {counts["key_value"]}')

    if invalid_event_id:
        print(f"- Invalid JSON: 1 ({invalid_event_id})")


if __name__ == "__main__":
    main()
