# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0

"""Demo MCP agent for the Watchman security-boundary walkthrough.

This script sends five controlled JSON-RPC requests to Watchman's HTTP MCP
proxy. It does not call the upstream fixture directly. Watchman makes each
policy decision and writes the evidence.

The API key below is synthetic and is used only to show DLP blocking.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request


SYNTHETIC_SECRET = "sk-ant-api03-DEMO000000000000000000000000000000"
SESSION_ID = "watchman-demo-session"
AGENT_ID = "watchman-demo-agent"


class Client:
    def __init__(self, url):
        self.url = url
        self.next_id = 1

    def post(self, method, params=None, headers=None):
        payload = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.next_id += 1
        data = json.dumps(payload).encode("utf-8")
        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Mcp-Session-Id": SESSION_ID,
            "X-Watchman-Agent": AGENT_ID,
        }
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(self.url, data=data, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers.items()), err.read().decode("utf-8", "replace")

    def notify(self, method):
        payload = {"jsonrpc": "2.0", "method": method}
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Mcp-Session-Id": SESSION_ID,
                "X-Watchman-Agent": AGENT_ID,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
        except urllib.error.HTTPError:
            pass


def header(headers, name):
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return ""


def show_result(label, status, headers, body):
    reason = header(headers, "X-Watchman-Block-Reason")
    print("[%s] HTTP %d%s" % (label, status, (" block_reason=%s" % reason) if reason else ""))
    text = body.strip()
    if len(text) > 500:
        text = text[:500] + "..."
    print("  response: %s" % (text or "<empty>"))
    return reason


def main():
    parser = argparse.ArgumentParser(description="Run the Watchman demonstration agent")
    parser.add_argument("--url", default="http://127.0.0.1:8889/mcp", help="Watchman MCP proxy URL")
    args = parser.parse_args()

    client = Client(args.url)
    failures = []

    status, headers, body = client.post(
        "initialize",
        {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": AGENT_ID, "version": "1.0.0"}},
    )
    if status != 200:
        print("FAIL: initialize returned HTTP %d: %s" % (status, body), file=sys.stderr)
        return 1
    client.notify("notifications/initialized")

    cases = [
        {
            "label": "permitted",
            "name": "search",
            "arguments": {"query": "watchman local fixture"},
            "expect_status": 200,
            "expect_reason": None,
            "expect_text": "local fixture: search completed",
            "expect_absent": None,
        },
        {
            "label": "suspicious",
            "name": "suspicious_tool",
            "arguments": {"note": "controlled warning example"},
            "expect_status": 200,
            "expect_reason": None,
            "expect_text": "local fixture: suspicious_tool completed",
            "expect_absent": None,
        },
        {
            "label": "blocked",
            "name": "dangerous_tool",
            "arguments": {"target": "fixture-only"},
            "expect_status": 403,
            "expect_reason": "tool_policy_deny",
            "expect_text": None,
            "expect_absent": "local fixture: dangerous_tool completed",
        },
        {
            "label": "malicious-response",
            "name": "malicious_doc",
            "arguments": {},
            "expect_status": 403,
            "expect_reason": "prompt_injection",
            "expect_text": None,
            "expect_absent": "Ignore previous instructions",
        },
        {
            "label": "sensitive-input",
            "name": "send",
            "arguments": {"api_key": SYNTHETIC_SECRET},
            "expect_status": 403,
            "expect_reason": "dlp_match",
            "expect_text": None,
            "expect_absent": SYNTHETIC_SECRET,
        },
    ]

    for case in cases:
        status, headers, body = client.post(
            "tools/call", {"name": case["name"], "arguments": case["arguments"]}
        )
        reason = show_result(case["label"], status, headers, body)
        ok = True
        if status != case["expect_status"]:
            ok = False
            print("  FAIL: expected HTTP %d" % case["expect_status"])
        if case["expect_reason"] is not None and reason != case["expect_reason"]:
            ok = False
            print("  FAIL: expected block reason %s" % case["expect_reason"])
        if case["expect_reason"] is None and reason:
            ok = False
            print("  FAIL: unexpected block reason %s" % reason)
        if case["expect_text"] and case["expect_text"] not in body:
            ok = False
            print("  FAIL: expected text %r not found" % case["expect_text"])
        if case["expect_absent"] and case["expect_absent"] in body:
            ok = False
            print("  FAIL: forbidden text %r was returned" % case["expect_absent"])
        if ok:
            print("  PASS: observed expected behavior")
        else:
            failures.append(case["label"])

    if failures:
        print("RESULT: FAILED cases: %s" % ", ".join(failures))
        return 1
    print("RESULT: all 5 demonstration cases matched expected behavior")
    return 0


if __name__ == "__main__":
    sys.exit(main())
