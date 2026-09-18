#!/usr/bin/env python3
"""Unsigned path-style S3 GET through the ShadowMatrix logging proxy.

Installed by provision.sh at /opt/shadowmatrix-wazuh-lab/bin/s3get.py.

Why this exists (documented choice): the sensor does not need the AWS CLI.
LocalStack does not enforce IAM by default and the lab objects are uploaded
with a public-read ACL, so an anonymous, unsigned, path-style request
(GET /<bucket>/<key>) is accepted. The request traverses nginx, which logs
$uri = "/<bucket>/<key>" as request_path -> the CDB canonical key for W1.
If apt provides the awscli package it is installed too (see
provision-versions.json, key "awscli"); interactions may use either client.

Usage:
  s3get.py s3://shadowmatrix-public-assets/readme.txt
  s3get.py --endpoint http://127.0.0.1:18080 s3://bucket/key
Exit status: 0 on HTTP 2xx, 22 on other HTTP status (like curl -f), 1 on error.
Prints the body to stdout; one status line to stderr.
"""
import argparse
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_ENDPOINT = "http://127.0.0.1:18080"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("uri", help="s3://bucket/key")
    ap.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    ap.add_argument("--timeout", type=float, default=15.0)
    a = ap.parse_args()

    p = urllib.parse.urlparse(a.uri)
    if p.scheme != "s3" or not p.netloc or not p.path or p.path == "/":
        print("expected s3://bucket/key", file=sys.stderr)
        return 1
    bucket = p.netloc.lower()
    key = p.path.lstrip("/")
    # Path-style; key percent-encoded with slashes preserved; no query string.
    url = "{}/{}/{}".format(a.endpoint.rstrip("/"), bucket, urllib.parse.quote(key, safe="/"))
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "shadowmatrix-s3get/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=a.timeout) as r:
            body = r.read()
            sys.stdout.buffer.write(body)
            print("HTTP {} {} bytes {}".format(r.status, len(body), url), file=sys.stderr)
            return 0
    except urllib.error.HTTPError as e:
        print("HTTP {} {}".format(e.code, url), file=sys.stderr)
        return 22
    except Exception as e:  # noqa: BLE001
        print("ERROR {} {}".format(e, url), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
