#!/usr/bin/env python3
"""Containment responder for the DATN identity/session lab.

Reads incident_summary.json and performs a minimal response:
  * revoke all web sessions
  * revoke all API tokens
  * blacklist the attacker source IP
  * delete the malicious forwarding rule (when mailbox_hijack is present)

The responder sends one Telegram message per action plus a summary. It
continues after a failed action and reports the failed step. It is a
manual (Mức 2) responder: run it after detect.py, not a daemon.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DEFAULT_INCIDENT = "/home/ubuntu/incident/incident_summary.json"
DEFAULT_PORTAL = "http://victim-portal:8000"
DEFAULT_ADMIN_TOKEN = "datn-admin-demo-token"
DEFAULT_STATE = "/home/ubuntu/incident/response_state.json"
DEFAULT_REPORT = "/home/ubuntu/incident/response_report.json"
TELEGRAM_MAX_CHARS = 3800


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def read_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def send_telegram(text, dry_run=False):
    """Send via the Telegram Bot API; never print the token."""
    if dry_run:
        print("--- telegram dry-run ---")
        print(text)
        print("--- end telegram dry-run ---")
        return True

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        print("telegram: TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID not set; "
              "message not sent", file=sys.stderr)
        return False

    api_base = os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org")
    url = "%s/bot%s/sendMessage" % (api_base.rstrip("/"), token)
    payload = urllib.parse.urlencode({
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": "true",
    }).encode("utf-8")
    last_error = None
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, data=payload, method="POST")
            with urllib.request.urlopen(request, timeout=20) as response:
                body = response.read().decode("utf-8", "replace")
            data = json.loads(body)
            if data.get("ok"):
                result = data.get("result") or {}
                print("telegram: sent message_id=%s" % result.get("message_id"))
                return True
            last_error = data.get("description") or "unknown Telegram error"
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            try:
                data = json.loads(body)
            except ValueError:
                data = {}
            last_error = data.get("description") or ("HTTP %s" % exc.code)
            retry_after = (data.get("parameters") or {}).get("retry_after")
            if retry_after:
                time.sleep(min(int(retry_after), 5))
        except Exception as exc:
            last_error = str(exc).replace(token, "<redacted>")
        if attempt < 2:
            time.sleep(attempt + 1)
    print("telegram: send failed: %s" % (last_error or "unknown error"),
          file=sys.stderr)
    return False


def admin_post(portal, token, path, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        portal.rstrip("/") + path,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", "X-Admin-Token": token},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def choose_ip(incident, summary):
    expected = summary.get("expected_baseline_ip", "172.26.0.4")
    monitor = "172.26.0.5"
    iocs = summary.get("iocs") or {}
    candidates = iocs.get("non_baseline_src_ips") or incident.get("src_ips") or []
    for ip in candidates:
        if ip and ip not in (expected, monitor):
            return ip
    return ""


def planned_actions(incident, summary):
    signals = {item.get("type") for item in incident.get("signals", [])}
    actions = [
        {"action": "revoke_sessions", "status": "planned"},
        {"action": "revoke_tokens", "status": "planned"},
    ]
    ip = choose_ip(incident, summary)
    if ip:
        actions.append({"action": "blacklist_ip", "ip": ip, "status": "planned"})
    if "mailbox_hijack" in signals:
        actions.append({"action": "delete_forwarding_rule", "status": "planned"})
    return actions


def action_text(action, incident, index, total):
    status = str(action.get("status") or "success").upper()
    name = action.get("action", "unknown")
    lines = [
        "[DATN][CONTAIN][%s] %s" % (status, name),
        "Incident: %s" % (incident.get("incident_id") or "-"),
        "User: %s" % (incident.get("user_id") or "-"),
        "Action: %s" % name,
    ]
    if name == "revoke_sessions":
        lines.append("Result: %s sessions revoked" % action.get("count", 0))
    elif name == "revoke_tokens":
        lines.append("Result: %s active tokens revoked" % action.get("count", 0))
    elif name == "blacklist_ip":
        lines.append("IP: %s" % action.get("ip", "-"))
        lines.append("Reason: containment")
    elif name == "delete_forwarding_rule":
        lines.append("Old rule: %s" % (action.get("old_rule") or "(none)"))
        lines.append("New rule: (none)")
        lines.append("Result: rule deleted")
    if action.get("reason"):
        lines.append("Reason: %s" % action["reason"])
    lines.append("Progress: %d/%d" % (index, total))
    lines.append("Time: %s" % utc_now())
    return "\n".join(lines)


def summary_text(incident, actions):
    statuses = [str(a.get("status", "")).lower() for a in actions]
    failed = [a["action"] for a in actions
              if str(a.get("status")).lower() == "failed"]
    ok = [a for a in actions if str(a.get("status")).lower() == "success"]
    planned = [a for a in actions if str(a.get("status")).lower() == "planned"]
    if planned:
        status = "planned"
    elif failed:
        status = "incomplete"
    elif ok:
        status = "complete"
    else:
        status = "incomplete"
    lines = [
        "[DATN][SUMMARY] Containment %s" % status,
        "Incident: %s" % (incident.get("incident_id") or "-"),
        "User: %s" % (incident.get("user_id") or "-"),
    ]
    if planned:
        lines.append("Actions: %d planned" % len(planned))
    else:
        lines.append("Actions: %d/%d success" % (len(ok), len(actions)))
    if failed:
        lines.append("Failed: %s" % ", ".join(failed))
        lines.append("Action required: manual check")
    elif ok:
        lines.append("Result: attacker session/token blocked; IP blacklisted; rule removed where applicable")
    lines.append("Time: %s" % utc_now())
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="DATN containment responder")
    parser.add_argument("--incident-file", default=DEFAULT_INCIDENT)
    parser.add_argument("--incident", default=None,
                        help="only respond to this incident_id")
    parser.add_argument("--latest", action="store_true",
                        help="use the latest incident (default)")
    parser.add_argument("--dry-run", action="store_true",
                        help="print planned actions without calling the API")
    parser.add_argument("--no-notify", action="store_true",
                        help="do not send Telegram messages")
    parser.add_argument("--force", action="store_true",
                        help="ignore response_state.json")
    parser.add_argument("--portal", default=os.environ.get(
        "DATN_PORTAL_URL", DEFAULT_PORTAL))
    parser.add_argument("--state", default=os.environ.get(
        "DATN_RESPONSE_STATE", DEFAULT_STATE))
    parser.add_argument("--report", default=os.environ.get(
        "DATN_RESPONSE_REPORT", DEFAULT_REPORT))
    args = parser.parse_args(argv)

    if not os.path.isfile(args.incident_file):
        print("ERROR: incident file not found: %s" % args.incident_file,
              file=sys.stderr)
        return 1
    summary = read_json(args.incident_file)
    incidents = summary.get("incidents") or []
    if args.incident:
        incidents = [i for i in incidents
                     if i.get("incident_id") == args.incident]
    if not incidents:
        print("no incident to contain")
        return 0

    admin_token = os.environ.get("DATN_ADMIN_TOKEN", DEFAULT_ADMIN_TOKEN)
    state = {}
    if os.path.isfile(args.state) and not args.force:
        try:
            state = read_json(args.state)
        except ValueError:
            state = {}

    all_results = []
    notify = not args.no_notify
    for incident in incidents:
        actions = planned_actions(incident, summary)
        if args.dry_run:
            for index, action in enumerate(actions, 1):
                if notify:
                    send_telegram(action_text(action, incident, index, len(actions)),
                                  dry_run=True)
            if notify:
                send_telegram(summary_text(incident, actions), dry_run=True)
            all_results.append({"incident_id": incident.get("incident_id"),
                                "actions": actions, "dry_run": True})
            continue

        payload = {
            "user_id": incident.get("user_id"),
            "src_ip": choose_ip(incident, summary),
            "incident_id": incident.get("incident_id"),
            "delete_rule": "mailbox_hijack" in {
                item.get("type") for item in incident.get("signals", [])
            },
        }
        try:
            response = admin_post(args.portal, admin_token,
                                  "/admin/contain/incident", payload)
            actions = response.get("actions") or actions
        except Exception as exc:
            actions = [{"action": "admin_api", "status": "failed",
                        "reason": str(exc)}]

        for index, action in enumerate(actions, 1):
            key = "%s:%s:%s" % (
                incident.get("incident_id"), action.get("action"),
                action.get("ip") or action.get("old_rule") or "")
            already = key in state and not args.force
            action["notified"] = False
            if notify and not already:
                action["notified"] = send_telegram(
                    action_text(action, incident, index, len(actions)))
                if action["notified"]:
                    state[key] = "sent"
            elif notify and already:
                print("telegram: skipped duplicate %s" % key)
        if notify:
            send_telegram(summary_text(incident, actions))
        all_results.append({"incident_id": incident.get("incident_id"),
                            "user_id": incident.get("user_id"),
                            "actions": actions})

    write_json(args.report, {
        "generated_at": utc_now(),
        "incident_file": args.incident_file,
        "results": all_results,
    })
    write_json(args.state, state)
    print("response report: %s" % args.report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
