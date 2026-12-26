import unittest

from consumer import (
    normalize_apache_log,
    parse_apache_log,
    parse_key_value_log,
)


class ConsumerTests(unittest.TestCase):
    def test_key_value_parser(self):
        raw_line = (
            "event_id=evt-test-worker "
            "time=2026-08-14T10:00:00Z "
            "level=INFO "
            "service=order-worker "
            'message="Order processing completed"'
        )

        parsed_log = parse_key_value_log(raw_line)

        self.assertEqual(
            parsed_log["event_id"],
            "evt-test-worker"
        )
        self.assertEqual(
            parsed_log["message"],
            "Order processing completed"
        )

    def test_apache_normalization(self):
        raw_line = (
            "203.0.113.10 - user "
            "[14/Aug/2026:10:00:00 +0000] "
            '"GET /api/items?event_id=evt-test-apache '
            'HTTP/1.1" 404 128 "-" "ecommerce-web/1.0"'
        )

        parsed_log = parse_apache_log(raw_line)
        normalized_log = normalize_apache_log(
            parsed_log,
            raw_line
        )

        self.assertEqual(parsed_log["status"], 404)
        self.assertEqual(
            normalized_log["event_id"],
            "evt-test-apache"
        )
        self.assertEqual(
            normalized_log["severity"],
            "WARN"
        )
        self.assertNotIn(
            "203.0.113.10",
            normalized_log["raw_message"]
        )


if __name__ == "__main__":
    unittest.main()
