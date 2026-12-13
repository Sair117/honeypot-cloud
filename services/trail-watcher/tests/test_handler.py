"""Tests for hp-trail-watcher, against moto (S3) and a fake SNS client.

Records follow CloudTrail's format, as seen in our own trail files.
"""

from __future__ import annotations

import copy
import gzip
import json
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import handler

HUB, SPOKE_B = "111111111111", "222222222222"
BUCKET = "hp-cloudtrail-test"
TOPIC = "arn:aws:sns:us-east-1:111111111111:hp-ops"
KEY = f"AWSLogs/{SPOKE_B}/CloudTrail/us-east-1/2026/12/13/{SPOKE_B}_CloudTrail_us-east-1_20261213T1545Z_abc.json.gz"


def record(**overrides) -> dict:
    """An ordinary read by an IAM user in a region we use."""
    base = {
        "eventVersion": "1.11",
        "userIdentity": {
            "type": "IAMUser",
            "arn": f"arn:aws:iam::{SPOKE_B}:user/someone",
            "accountId": SPOKE_B,
            "userName": "someone",
        },
        "eventTime": "2026-12-13T15:44:10Z",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.9",
        "readOnly": True,
        "eventType": "AwsApiCall",
        "recipientAccountId": SPOKE_B,
    }
    for key, value in overrides.items():
        base[key] = value
    return base


def assumed(role: str) -> dict:
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{SPOKE_B}:assumed-role/{role}/session",
        "accountId": SPOKE_B,
        "sessionContext": {
            "sessionIssuer": {"type": "Role", "userName": role, "accountId": SPOKE_B}
        },
    }


ROOT = {"type": "Root", "arn": f"arn:aws:iam::{SPOKE_B}:root", "accountId": SPOKE_B}


@pytest.fixture(autouse=True)
def config(monkeypatch):
    monkeypatch.setattr(
        handler, "USED_REGIONS", frozenset({"us-east-1", "eu-west-1", "ap-south-1"})
    )
    monkeypatch.setattr(handler, "ACCOUNTS", {HUB: "hub (A)", SPOKE_B: "account B"})
    monkeypatch.setattr(handler, "TOPIC_ARN", TOPIC)
    monkeypatch.setattr(handler, "BUCKET", BUCKET)


# --- The rules ---------------------------------------------------------------


def test_an_ordinary_read_is_fine():
    assert handler.classify(record()) == []


def test_any_root_action():
    assert handler.classify(record(userIdentity=ROOT)) == ["Done by the root user"]


def test_failed_console_sign_in():
    failed = record(
        eventSource="signin.amazonaws.com",
        eventName="ConsoleLogin",
        readOnly=False,
        eventType="AwsConsoleSignIn",
        responseElements={"ConsoleLogin": "Failure"},
        additionalEventData={"MFAUsed": "No"},
    )
    assert handler.classify(failed) == ["A console sign-in failed"]


def test_console_sign_in_without_mfa():
    no_mfa = record(
        eventSource="signin.amazonaws.com",
        eventName="ConsoleLogin",
        readOnly=False,
        responseElements={"ConsoleLogin": "Success"},
        additionalEventData={"MFAUsed": "No"},
    )
    assert handler.classify(no_mfa) == ["A console sign-in without MFA"]


def test_console_sign_in_with_mfa_is_fine():
    with_mfa = record(
        eventSource="signin.amazonaws.com",
        eventName="ConsoleLogin",
        readOnly=False,
        responseElements={"ConsoleLogin": "Success"},
        additionalEventData={"MFAUsed": "Yes"},
    )
    assert handler.classify(with_mfa) == []


def test_root_sign_in_with_mfa_is_still_root():
    root_login = record(
        userIdentity=ROOT,
        eventSource="signin.amazonaws.com",
        eventName="ConsoleLogin",
        responseElements={"ConsoleLogin": "Success"},
        additionalEventData={"MFAUsed": "Yes"},
    )
    assert handler.classify(root_login) == ["Done by the root user"]


def test_switch_role_sign_in_needs_no_mfa_field():
    # A role session's sign-in carries no MFAUsed; the IAM user's own did.
    role_login = record(
        userIdentity=assumed("hp-team"),
        eventSource="signin.amazonaws.com",
        eventName="ConsoleLogin",
        responseElements={"ConsoleLogin": "Success"},
    )
    assert handler.classify(role_login) == []


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("CreateUser", "An IAM user was created"),
        ("CreateAccessKey", "An access key was created"),
    ],
)
def test_iam_user_or_key_created(name, reason):
    created = record(eventSource="iam.amazonaws.com", eventName=name, readOnly=False)
    assert handler.classify(created) == [reason]


def test_refused_key_creation_still_counts():
    refused = record(
        eventSource="iam.amazonaws.com",
        eventName="CreateAccessKey",
        readOnly=False,
        errorCode="AccessDenied",
    )
    assert handler.classify(refused) == ["An access key was created"]


@pytest.mark.parametrize(
    "params",
    [
        {"name": "hp-trail"},
        {"name": f"arn:aws:cloudtrail:us-east-1:{SPOKE_B}:trail/hp-trail"},
        {"trailName": "hp-trail"},
        {},
    ],
)
def test_our_trail_stopped(params):
    stopped = record(
        eventSource="cloudtrail.amazonaws.com",
        eventName="StopLogging",
        readOnly=False,
        requestParameters=params,
    )
    assert handler.classify(stopped) == ["hp-trail was stopped, deleted or changed"]


def test_another_trail_is_not_ours():
    other = record(
        eventSource="cloudtrail.amazonaws.com",
        eventName="DeleteTrail",
        readOnly=False,
        requestParameters={"name": "someone-elses-trail"},
    )
    assert handler.classify(other) == []


def test_budget_action_changed():
    changed = record(
        eventSource="budgets.amazonaws.com",
        eventName="DeleteBudgetAction",
        readOnly=False,
    )
    assert handler.classify(changed) == [
        "A budget, kill switch or budget alert was changed"
    ]


@pytest.mark.parametrize("role", ["gha-apply", "hp-deploy"])
def test_the_approved_deploy_may_change_trails_and_budgets(role):
    # Every deploy that replaces a sensor updates its kill switch.
    budget = record(
        userIdentity=assumed(role),
        eventSource="budgets.amazonaws.com",
        eventName="UpdateBudgetAction",
        readOnly=False,
    )
    trail = record(
        userIdentity=assumed(role),
        eventSource="cloudtrail.amazonaws.com",
        eventName="PutEventSelectors",
        readOnly=False,
        requestParameters={"trailName": "hp-trail"},
    )
    assert handler.classify(budget) == []
    assert handler.classify(trail) == []


def test_another_role_may_not():
    by_team = record(
        userIdentity=assumed("hp-team"),
        eventSource="budgets.amazonaws.com",
        eventName="UpdateBudget",
        readOnly=False,
    )
    assert handler.classify(by_team) == [
        "A budget, kill switch or budget alert was changed"
    ]


def test_a_user_named_like_a_deploy_role_is_not_one():
    impostor = record(
        userIdentity={"type": "IAMUser", "userName": "hp-deploy", "accountId": SPOKE_B},
        eventSource="budgets.amazonaws.com",
        eventName="DeleteBudget",
        readOnly=False,
    )
    assert handler.classify(impostor) == [
        "A budget, kill switch or budget alert was changed"
    ]


def test_write_in_an_unused_region():
    write = record(eventName="RunInstances", awsRegion="eu-north-1", readOnly=False)
    assert handler.classify(write) == ["A write in a region we don't use"]


def test_reads_in_unused_regions_are_fine():
    # AWS Resource Explorer reads every region all day.
    assert handler.classify(record(awsRegion="eu-north-1")) == []


def test_writes_in_used_regions_are_fine():
    assert handler.classify(record(eventName="RunInstances", readOnly=False)) == []


def test_aws_services_acting_on_their_own_are_skipped():
    service = record(
        userIdentity={
            "type": "AWSService",
            "invokedBy": "resource-explorer-2.amazonaws.com",
        },
        eventSource="sts.amazonaws.com",
        eventName="AssumeRole",
        awsRegion="eu-north-1",
        readOnly=False,
    )
    event = record(eventType="AwsServiceEvent", userIdentity=ROOT)
    assert handler.classify(service) == []
    assert handler.classify(event) == []


def test_several_reasons_at_once():
    root_key = record(
        userIdentity=ROOT,
        eventSource="iam.amazonaws.com",
        eventName="CreateAccessKey",
        awsRegion="sa-east-1",
        readOnly=False,
    )
    assert handler.classify(root_key) == [
        "Done by the root user",
        "An access key was created",
        "A write in a region we don't use",
    ]


def test_malformed_fields_dont_crash():
    odd = record(
        userIdentity="not a dict", responseElements=None, requestParameters=[1]
    )
    odd["eventSource"] = "cloudtrail.amazonaws.com"
    odd["eventName"] = "StopLogging"
    assert handler.classify(odd) == ["hp-trail was stopped, deleted or changed"]


# --- The email ---------------------------------------------------------------


def test_body_format():
    root = record(userIdentity=ROOT, eventName="TerminateInstances", readOnly=False)
    body = handler.build_body(KEY, [(root, handler.classify(root))])
    assert body == (
        "CloudTrail recorded 1 event(s) to check (ADR-0006).\n"
        "\n"
        "1. Done by the root user\n"
        "   When:    2026-12-13 15:44:10 UTC\n"
        "   Where:   account B, us-east-1\n"
        "   Event:   ec2.amazonaws.com TerminateInstances\n"
        f"   Who:     arn:aws:iam::{SPOKE_B}:root\n"
        "   From:    203[.]0[.]113[.]9\n"
        "\n"
        f"File: {KEY}\n"
        "In the hub's hp-cloudtrail bucket. Each event is also in CloudTrail >\n"
        "Event history, in its account and region, for 90 days.\n"
        "Expected? Nothing to do. If not, follow the incident runbook.\n"
    )


def test_body_shows_refusals_and_unknown_accounts():
    refused = record(
        eventSource="iam.amazonaws.com",
        eventName="CreateUser",
        errorCode="AccessDenied",
        recipientAccountId="999999999999",
        sourceIPAddress="iam.amazonaws.com",
    )
    body = handler.build_body(KEY, [(refused, ["An IAM user was created"])])
    assert "Event:   iam.amazonaws.com CreateUser (refused: AccessDenied)" in body
    assert "Where:   an unknown account, us-east-1" in body
    assert "From:    iam.amazonaws.com\n" in body


def test_body_caps_the_list():
    many = [(record(userIdentity=ROOT), ["Done by the root user"])] * (
        handler.MAX_FINDINGS + 3
    )
    body = handler.build_body(KEY, many)
    assert f"CloudTrail recorded {handler.MAX_FINDINGS + 3} event(s)" in body
    assert f"{handler.MAX_FINDINGS}. Done by the root user" in body
    assert f"{handler.MAX_FINDINGS + 1}. " not in body
    assert "... and 3 more in the same file." in body


def test_record_text_is_one_clean_line():
    # Someone with stolen keys picks the user name and the session name.
    sneaky = copy.deepcopy(ROOT)
    sneaky["arn"] = "evil\nSubject: fake\u202egnp.exe" + "x" * 300
    lines = handler.describe(record(userIdentity=sneaky))
    who = next(line for line in lines if line.startswith("   Who:"))
    assert "\n" not in who and "\u202e" not in who
    assert who.endswith(" [truncated]")
    assert len(who) < 160


# --- The handler -------------------------------------------------------------


class FakeSNS:
    def __init__(self, fail=False):
        self.fail, self.messages = fail, []

    def publish(self, **kwargs):
        if self.fail:
            raise RuntimeError("SNS is down")
        self.messages.append(kwargs)
        return {"MessageId": "1"}


@pytest.fixture
def s3(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=BUCKET)
        monkeypatch.setattr(handler, "_s3", client)
        yield client


@pytest.fixture
def sns(monkeypatch):
    fake = FakeSNS()
    monkeypatch.setattr(handler, "_sns", fake)
    return fake


def put(s3, key: str, records: list) -> None:
    body = gzip.compress(json.dumps({"Records": records}).encode())
    s3.put_object(Bucket=BUCKET, Key=key, Body=body)


def s3_event(key: str, bucket: str = BUCKET) -> dict:
    # S3 URL-encodes the key in its event; a space becomes +.
    from urllib.parse import quote_plus

    return {
        "Records": [
            {
                "eventSource": "aws:s3",
                "s3": {
                    "bucket": {"name": bucket},
                    "object": {"key": quote_plus(key, safe="/")},
                },
            }
        ]
    }


def test_one_email_per_file(s3, sns):
    root = record(userIdentity=ROOT)
    put(s3, KEY, [record(), root, root])
    result = handler.handler(s3_event(KEY), None)
    assert result == {
        "files": [{"key": KEY, "checked": True, "records": 3, "found": 2}]
    }
    assert len(sns.messages) == 1
    message = sns.messages[0]
    assert message["TopicArn"] == TOPIC
    assert message["Subject"] == "[honeypot] Account activity to check"
    assert message["Message"].startswith("CloudTrail recorded 2 event(s) to check")


def test_nothing_to_check_sends_nothing(s3, sns):
    put(s3, KEY, [record(), record(awsRegion="eu-north-1")])
    result = handler.handler(s3_event(KEY), None)
    assert result["files"][0]["found"] == 0
    assert sns.messages == []


def test_digest_files_are_skipped(s3, sns):
    digest = f"AWSLogs/{SPOKE_B}/CloudTrail-Digest/us-east-1/2026/12/13/{SPOKE_B}_CloudTrail-Digest_us-east-1_x.json.gz"
    result = handler.handler(s3_event(digest), None)
    assert result == {"files": [{"key": digest, "checked": False}]}
    assert sns.messages == []


def test_other_buckets_are_ignored(s3, sns):
    assert handler.handler(s3_event(KEY, bucket="someone-else"), None) == {"files": []}


def test_a_file_too_big_fails_loudly(s3, sns, monkeypatch):
    monkeypatch.setattr(handler, "MAX_COMPRESSED", 10)
    put(s3, KEY, [record()])
    with pytest.raises(handler.FileTooBig):
        handler.handler(s3_event(KEY), None)


def test_a_file_without_records_fails(s3, sns):
    s3.put_object(Bucket=BUCKET, Key=KEY, Body=gzip.compress(b'{"nope": 1}'))
    with pytest.raises(TypeError, match="no Records"):
        handler.handler(s3_event(KEY), None)


def test_a_failed_publish_raises_so_lambda_retries(s3, monkeypatch):
    monkeypatch.setattr(handler, "_sns", FakeSNS(fail=True))
    put(s3, KEY, [record(userIdentity=ROOT)])
    with pytest.raises(RuntimeError):
        handler.handler(s3_event(KEY), None)


def test_not_an_s3_event():
    assert handler.handler("hello", None) == {"files": []}
