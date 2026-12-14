"""hp-trail-watcher: emails hp-ops about risky account activity (ADR-0006).

The Free plan has no GuardDuty, so this reads CloudTrail instead. Every
account's `hp-trail` (hub, B and C) delivers its log files to the hub's
`hp-cloudtrail-<suffix>` bucket, and S3 invokes this function for each new
file. It reads the file and sends one email to `hp-ops` if any record is:

1. an action by the root user;
2. a failed console sign-in, or one without MFA;
3. an IAM user or access key being created;
4. `hp-trail` being stopped, deleted or changed;
5. a budget, budget action or budget notification being changed or deleted
   (the kill switch, and the alerts);
6. a write in a region we don't use.

Skipped:
- calls AWS services make on their own (`userIdentity.type` `AWSService`,
  and `AwsServiceEvent` records);
- trail and budget changes by the approved deploy: `gha-apply` in the hub
  and `hp-deploy` in B and C. They were reviewed in a PR and approved, and a
  deploy that replaces a sensor updates its kill switch every time.

Its logs hold counts and the file's key, never the records.
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import json
import logging
import os
import re
from datetime import datetime
from urllib.parse import unquote_plus

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

TOPIC_ARN = os.environ.get("TOPIC_ARN", "")
BUCKET = os.environ.get("BUCKET", "")
# {"<account ID>": "<name>"}; set by Terraform, never in git.
ACCOUNTS: dict = json.loads(os.environ.get("ACCOUNTS", "{}"))
USED_REGIONS = frozenset(
    r for r in os.environ.get("USED_REGIONS", "").split(",") if r.strip()
)

SUBJECT = "[honeypot] Account activity to check"  # fixed: never record text
DEPLOY_ROLES = frozenset({"gha-apply", "hp-deploy"})
TRAIL_NAME = "hp-trail"
MAX_COMPRESSED = 20 * 1024 * 1024  # a CloudTrail file is usually a few kB
MAX_JSON = 100 * 1024 * 1024
MAX_FINDINGS = 20  # per email; the rest are counted
FIELD_LIMIT = 120  # characters per field in the email

# A log file, not a digest: AWSLogs/<account>/CloudTrail/<region>/<y>/<m>/<d>/<name>.json.gz
_LOG_KEY = re.compile(
    r"^AWSLogs/(\d{12})/CloudTrail/([a-z0-9-]{1,30})/\d{4}/\d{2}/\d{2}/[^/]+\.json\.gz$"
)

TRAIL_CHANGES = frozenset(
    {
        "StopLogging",
        "DeleteTrail",
        "UpdateTrail",
        "PutEventSelectors",
        "PutInsightSelectors",
    }
)
BUDGET_CHANGES = frozenset(
    {
        "UpdateBudget",
        "DeleteBudget",
        "UpdateBudgetAction",
        "DeleteBudgetAction",
        "ExecuteBudgetAction",
        "UpdateNotification",
        "DeleteNotification",
        "UpdateSubscriber",
        "DeleteSubscriber",
    }
)
IAM_CREATES = {
    "CreateUser": "An IAM user was created",
    "CreateAccessKey": "An access key was created",
}

# Characters that change how text looks rather than what it says: C0 and C1
# controls, zero-width characters and the bidi overrides (as in hp-alerter).
_INVISIBLE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)

_s3 = None
_sns = None


class FileTooBig(ValueError):
    """The trail file is over the limit: someone has to look at it by hand."""


def handler(event, context) -> dict:
    results = []
    for record in event.get("Records", []) if isinstance(event, dict) else []:
        s3 = record.get("s3", {})
        bucket = s3.get("bucket", {}).get("name", "")
        key = unquote_plus(s3.get("object", {}).get("key", ""))
        if BUCKET and bucket != BUCKET:
            log.warning("Skipped an event from another bucket")
            continue
        results.append(check_file(bucket, key))
    return {"files": results}


def check_file(bucket: str, key: str) -> dict:
    match = _LOG_KEY.match(key)
    if not match:
        # Digest files (CloudTrail-Digest/) and anything else that isn't a log.
        log.info("Not a trail log file, skipped: %s", key)
        return {"key": key, "checked": False}

    records = read_records(bucket, key)
    found = []
    for record in records:
        reasons = classify(record)
        if reasons:
            found.append((record, reasons))

    if found:
        _sns_client().publish(
            TopicArn=TOPIC_ARN, Subject=SUBJECT, Message=build_body(key, found)
        )
    log.info("%s: %d records, %d to check", key, len(records), len(found))
    return {"key": key, "checked": True, "records": len(records), "found": len(found)}


def read_records(bucket: str, key: str) -> list:
    body = _s3_client().get_object(Bucket=bucket, Key=key)["Body"]
    raw = body.read(MAX_COMPRESSED + 1)
    if len(raw) > MAX_COMPRESSED:
        raise FileTooBig(f"{key} is over {MAX_COMPRESSED} bytes compressed")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as file:
        data = file.read(MAX_JSON + 1)
    if len(data) > MAX_JSON:
        raise FileTooBig(f"{key} is over {MAX_JSON} bytes")
    parsed = json.loads(data)
    records = parsed.get("Records") if isinstance(parsed, dict) else None
    if not isinstance(records, list):
        raise TypeError(f"{key} has no Records list")
    return [r for r in records if isinstance(r, dict)]


# --- The rules ---------------------------------------------------------------


def classify(record: dict) -> list[str]:
    """Why this record needs a look (ADR-0006's list); empty if it doesn't."""
    identity = record.get("userIdentity")
    identity = identity if isinstance(identity, dict) else {}
    kind = identity.get("type")
    if kind == "AWSService" or record.get("eventType") == "AwsServiceEvent":
        return []

    source = record.get("eventSource")
    name = record.get("eventName")
    reasons = []

    if kind == "Root":
        reasons.append("Done by the root user")

    if source == "signin.amazonaws.com" and name == "ConsoleLogin":
        outcome = _dict(record.get("responseElements")).get("ConsoleLogin")
        mfa = _dict(record.get("additionalEventData")).get("MFAUsed")
        if outcome == "Failure":
            reasons.append("A console sign-in failed")
        elif kind in ("IAMUser", "Root") and mfa != "Yes":
            reasons.append("A console sign-in without MFA")

    if source == "iam.amazonaws.com" and name in IAM_CREATES:
        reasons.append(IAM_CREATES[name])

    deploy = _is_deploy(identity)
    if (
        source == "cloudtrail.amazonaws.com"
        and name in TRAIL_CHANGES
        and not deploy
        and _names_our_trail(_dict(record.get("requestParameters")))
    ):
        reasons.append(f"{TRAIL_NAME} was stopped, deleted or changed")

    if source == "budgets.amazonaws.com" and name in BUDGET_CHANGES and not deploy:
        reasons.append("A budget, kill switch or budget alert was changed")

    region = record.get("awsRegion")
    if (
        USED_REGIONS
        and record.get("readOnly") is False
        and source != "signin.amazonaws.com"
        and isinstance(region, str)
        and region not in USED_REGIONS
    ):
        reasons.append("A write in a region we don't use")

    return reasons


def _is_deploy(identity: dict) -> bool:
    """An approved deploy: gha-apply in the hub, or hp-deploy in B or C."""
    if identity.get("type") != "AssumedRole":
        return False
    issuer = _dict(_dict(identity.get("sessionContext")).get("sessionIssuer"))
    return issuer.get("type") == "Role" and issuer.get("userName") in DEPLOY_ROLES


def _names_our_trail(params: dict) -> bool:
    """The trail a request names, by name or ARN. A request that names none
    counts as ours: it's safer to email once too often."""
    named = params.get("name") or params.get("trailName")
    if not isinstance(named, str) or not named:
        return True
    return named.rsplit("/", 1)[-1] == TRAIL_NAME


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


# --- The email ---------------------------------------------------------------


def build_body(key: str, found: list) -> str:
    lines = [f"CloudTrail recorded {len(found)} event(s) to check (ADR-0006).", ""]
    for number, (record, reasons) in enumerate(found[:MAX_FINDINGS], start=1):
        lines += [f"{number}. {'; '.join(reasons)}", *describe(record), ""]
    if len(found) > MAX_FINDINGS:
        lines += [f"... and {len(found) - MAX_FINDINGS} more in the same file.", ""]
    lines += [
        f"File: {clean(key, 200)}",
        "In the hub's hp-cloudtrail bucket. Each event is also in CloudTrail >",
        "Event history, in its account and region, for 90 days.",
        "Expected? Nothing to do. If not, follow the incident runbook.",
    ]
    return "\n".join(lines) + "\n"


def describe(record: dict) -> list[str]:
    identity = _dict(record.get("userIdentity"))
    account = record.get("recipientAccountId") or identity.get("accountId")
    account_name = ACCOUNTS.get(account, "an unknown account")
    event = f"{clean(record.get('eventSource'))} {clean(record.get('eventName'))}"
    error = record.get("errorCode")
    if error:
        event += f" (refused: {clean(error)})"
    who = identity.get("arn") or identity.get("userName") or identity.get("type")
    return [
        f"   When:    {_when(record.get('eventTime'))}",
        f"   Where:   {account_name}, {clean(record.get('awsRegion'))}",
        f"   Event:   {event}",
        f"   Who:     {clean(who)}",
        f"   From:    {_source(record.get('sourceIPAddress'))}",
    ]


def _when(value: object) -> str:
    if isinstance(value, str):
        try:
            moment = datetime.fromisoformat(value)
            return moment.strftime("%Y-%m-%d %H:%M:%S UTC")
        except ValueError:
            pass
    return clean(value)


def _source(value: object) -> str:
    """An IP is defanged, so mail clients don't link it; a service name isn't."""
    text = clean(value)
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return text
    return text.replace(".", "[.]")


def clean(value: object, limit: int = FIELD_LIMIT) -> str:
    """One line, no invisible or reordering characters, at most `limit` long."""
    if not isinstance(value, str) or not value:
        return "unknown"
    text = " ".join(_INVISIBLE.sub(" ", value).split())
    return text[:limit] + " [truncated]" if len(text) > limit else text


# --- Clients -----------------------------------------------------------------


def _s3_client():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3")
    return _s3


def _sns_client():
    global _sns
    if _sns is None:
        _sns = boto3.client("sns")
    return _sns
