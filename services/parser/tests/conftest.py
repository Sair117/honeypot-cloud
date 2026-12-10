"""Fake AWS (moto) shaped like the hub, shared by the parser's tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

REPO = Path(__file__).resolve().parents[3]
for folder in ("services/parser", "services/geo/layer/python", "scripts"):
    sys.path.insert(0, str(REPO / folder))

import handler
import rawlog
import sessions

BUCKET = "hp-raw-logs-test"


def _index(name, hash_key, range_key, include):
    return {
        "IndexName": name,
        "KeySchema": [
            {"AttributeName": hash_key, "KeyType": "HASH"},
            {"AttributeName": range_key, "KeyType": "RANGE"},
        ],
        "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": include},
    }


class Hub:
    def __init__(self):
        self.s3 = boto3.client("s3")
        self.s3.create_bucket(Bucket=BUCKET)
        db = boto3.resource("dynamodb")
        # Keys and indexes as in infra/live/hub/tables.
        self.events = db.create_table(
            TableName="hp-events",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[
                {"AttributeName": "session_id", "KeyType": "HASH"},
                {"AttributeName": "event_key", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "session_id", "AttributeType": "S"},
                {"AttributeName": "event_key", "AttributeType": "S"},
            ],
        )
        self.sessions = db.create_table(
            TableName="hp-sessions",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "session_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": n, "AttributeType": "S"}
                for n in ("session_id", "open_shard", "last_event_ts")
            ],
            GlobalSecondaryIndexes=[
                _index(
                    "open",
                    "open_shard",
                    "last_event_ts",
                    ["sensor", "src_ip", "login_success", "commands_count"],
                )
            ],
        )
        self.sfn = boto3.client("stepfunctions")
        self.machine = self.sfn.create_state_machine(
            name="hp-workflow",
            definition=json.dumps(
                {"StartAt": "Done", "States": {"Done": {"Type": "Succeed"}}}
            ),
            roleArn="arn:aws:iam::123456789012:role/test",
        )["stateMachineArn"]

    def put(self, key: str, log_lines: list[str], body: bytes | None = None) -> None:
        self.s3.put_object(
            Bucket=BUCKET,
            Key=key,
            Body=rawlog.pack(log_lines) if body is None else body,
        )

    def session(self, session_id: str) -> dict | None:
        return self.sessions.get_item(Key={"session_id": session_id}).get("Item")

    def all(self, table) -> list[dict]:
        return table.scan()["Items"]  # tests only: the code never scans

    def executions(self) -> dict[str, dict]:
        """Execution name -> its input."""
        found = self.sfn.list_executions(stateMachineArn=self.machine)["executions"]
        return {
            e["name"]: json.loads(
                self.sfn.describe_execution(executionArn=e["executionArn"])["input"]
            )
            for e in found
        }


@pytest.fixture
def hub(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.delenv("HP_GEO_BUCKET", raising=False)
    with mock_aws():
        sessions._dynamodb = sessions._stepfunctions = handler._s3 = None
        fake = Hub()
        monkeypatch.setattr(handler, "RAW_BUCKET", BUCKET)
        monkeypatch.setattr(sessions, "STATE_MACHINE_ARN", fake.machine)
        yield fake
        sessions._dynamodb = sessions._stepfunctions = handler._s3 = None
