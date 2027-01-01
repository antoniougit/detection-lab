#!/usr/bin/env python3
"""Query Elasticsearch for simple web-attack patterns and print an alert summary. Lab use only."""
import sys
import requests

ES = "http://localhost:9200"
INDEX = "filebeat-*"
WINDOW = "now-1h"
SCAN_THRESHOLD = 5
LOGIN_THRESHOLD = 10

SENSITIVE_PATH_PATTERNS = [
    "*/.git*", "*/.env*", "*wp-login*", "*phpmyadmin*", "*admin.php*",
    "*backup*", "*.bak*", "*.sql*", "*server-status*", "*.zip*",
]
SQLI_PATTERNS = ["*union*select*", "*drop*table*", "*%27*"]


def search(body):
    try:
        r = requests.get(f"{ES}/{INDEX}/_search", json=body, timeout=30)
        r.raise_for_status()
    except requests.RequestException as e:
        sys.exit(f"Could not query Elasticsearch at {ES}: {e}")
    return r.json()


def _time_filter():
    return {"range": {"@timestamp": {"gte": WINDOW}}}


def _ci_wildcards(field, patterns):
    return [{"wildcard": {field: {"value": p, "case_insensitive": True}}} for p in patterns]


def scanning():
    body = {"size": 0, "query": {"bool": {
        "filter": [_time_filter()],
        "should": _ci_wildcards("url.original", SENSITIVE_PATH_PATTERNS),
        "minimum_should_match": 1}},
        "aggs": {"by_ip": {"terms": {"field": "source.ip", "size": 20}}}}
    buckets = search(body)["aggregations"]["by_ip"]["buckets"]
    return [(b["key"], b["doc_count"]) for b in buckets if b["doc_count"] >= SCAN_THRESHOLD]


def sqli():
    body = {"size": 0, "query": {"bool": {
        "filter": [_time_filter()],
        "should": _ci_wildcards("url.original", SQLI_PATTERNS),
        "minimum_should_match": 1}},
        "aggs": {"by_ip": {"terms": {"field": "source.ip", "size": 20}}}}
    buckets = search(body)["aggregations"]["by_ip"]["buckets"]
    return [(b["key"], b["doc_count"]) for b in buckets]


def brute_force():
    body = {"size": 0, "query": {"bool": {"filter": [
        _time_filter(),
        {"term": {"http.request.method": "POST"}},
        {"wildcard": {"url.original": {"value": "*/rest/user/login*", "case_insensitive": True}}}]}},
        "aggs": {"by_ip": {"terms": {"field": "source.ip", "size": 20}}}}
    buckets = search(body)["aggregations"]["by_ip"]["buckets"]
    return [(b["key"], b["doc_count"]) for b in buckets if b["doc_count"] >= LOGIN_THRESHOLD]


def report(title, rows, unit):
    print(f"\n== {title} ==")
    if not rows:
        print("  no alerts")
        return
    for ip, count in rows:
        print(f"  ALERT  {ip:<16} {count} {unit}")


if __name__ == "__main__":
    print(f"Detection summary (last hour, index {INDEX})")
    report("Sensitive-path scanning", scanning(), "suspicious requests")
    report("SQL injection attempts", sqli(), "matching requests")
    report("Login brute force", brute_force(), "login attempts")
    print()
