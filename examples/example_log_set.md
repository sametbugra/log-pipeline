# Example Log Set

Bu dosya, projede kullanılan üç ham log formatını, bir geçersiz logu ve bunların normalize edilmiş MongoDB karşılıklarını gösterir.

MongoDB tarafından otomatik oluşturulan `_id` alanı örneklerde gösterilmemiştir.

## 1. JSON Application Log

Ham log:

```json
{"event_id":"evt-json-001","time":"2026-08-18T12:00:00Z","level":"WARN","service":"inventory-service","message":"Product stock is running low"}
```

Normalize edilmiş MongoDB kaydı:

```json
{
  "event_id": "evt-json-001",
  "timestamp": "2026-08-18T12:00:00Z",
  "source_type": "application",
  "service_name": "inventory-service",
  "severity": "WARN",
  "message": "Product stock is running low",
  "raw_message": "{\"event_id\":\"evt-json-001\",\"time\":\"2026-08-18T12:00:00Z\",\"level\":\"WARN\",\"service\":\"inventory-service\",\"message\":\"Product stock is running low\"}",
  "parse_status": "success",
  "flags": {
    "is_error": false,
    "required_field_missing": false,
    "sensitive_data_redacted": false
  }
}
```

## 2. Apache Access Log

Ham log:

```text
192.168.1.10 - user [18/Aug/2026:12:00:00 +0000] "GET /api/orders/42?event_id=evt-apache-001 HTTP/1.1" 404 128 "-" "ecommerce-web/1.0"
```

Normalize edilmiş MongoDB kaydı:

```json
{
  "event_id": "evt-apache-001",
  "timestamp": "2026-08-18T12:00:00Z",
  "source_type": "web_access",
  "service_name": "ecommerce-web",
  "severity": "WARN",
  "message": "GET /api/orders/42 returned 404",
  "raw_message": "X.X.X.X - user [18/Aug/2026:12:00:00 +0000] \"GET /api/orders/42?event_id=evt-apache-001 HTTP/1.1\" 404 128 \"-\" \"ecommerce-web/1.0\"",
  "parse_status": "success",
  "flags": {
    "is_error": false,
    "required_field_missing": false,
    "sensitive_data_redacted": true
  }
}
```

Apache kaydındaki istemci IP adresi, MongoDB'ye yazılmadan önce `X.X.X.X` olarak maskelenir.

## 3. Key-Value Worker Log

Ham log:

```text
event_id=evt-worker-001 time=2026-08-18T12:00:00Z level=ERROR service=notification-worker message="Customer notification failed"
```

Normalize edilmiş MongoDB kaydı:

```json
{
  "event_id": "evt-worker-001",
  "timestamp": "2026-08-18T12:00:00Z",
  "source_type": "application",
  "service_name": "notification-worker",
  "severity": "ERROR",
  "message": "Customer notification failed",
  "raw_message": "event_id=evt-worker-001 time=2026-08-18T12:00:00Z level=ERROR service=notification-worker message=\"Customer notification failed\"",
  "parse_status": "success",
  "flags": {
    "is_error": true,
    "required_field_missing": false,
    "sensitive_data_redacted": false
  }
}
```

## 4. Invalid JSON Log

Ham ve tamamlanmamış log:

```text
{"event_id":"evt-invalid-001","time":"2026-08-18T12:00:00Z","level":"ERROR","service":
```

Consumer bu satır nedeniyle durmaz. Aşağıdaki hata kaydını üretip sonraki logları işlemeye devam eder.

Normalize edilmiş MongoDB kaydı:

```json
{
  "event_id": "evt-invalid-001",
  "timestamp": "2026-08-18T12:00:00Z",
  "source_type": "application",
  "service_name": "unknown",
  "severity": "ERROR",
  "message": "Invalid JSON: Expecting value",
  "raw_message": "{\"event_id\":\"evt-invalid-001\",\"time\":\"2026-08-18T12:00:00Z\",\"level\":\"ERROR\",\"service\":",
  "parse_status": "failed",
  "flags": {
    "is_error": true,
    "required_field_missing": true,
    "sensitive_data_redacted": false
  }
}
```

Bu örnekler, farklı ham log formatlarının aynı veri modeline dönüştürüldüğünü ve geçersiz bir kaydın consumer'ı durdurmadan yönetildiğini gösterir.
