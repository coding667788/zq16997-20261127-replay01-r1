"""Shared scenario builders for the unittest suite."""
from journalverdict import frames
from journalverdict.engine import Engine

DEVICE_KEY = "device-secret-key-0001"
APPROVER_KEYS = {
    "alice": "key-alice-0001",
    "bob": "key-bob-0002",
    "carol": "key-carol-0003",
    "dave": "key-dave-0004",
}

DOMAINS = ["D1", "D2", "D3", "D4", "D5"]
# J1 on D1/D3, J2 on D2/D5, D4 is the spare.
MIRRORS = {frames.J1: ["D1", "D3"], frames.J2: ["D2", "D5"]}


def base_scenario() -> dict:
    return {
        "device_key": DEVICE_KEY,
        "approver_keys": dict(APPROVER_KEYS),
        "domains": list(DOMAINS),
        "mirrors": {str(k): list(v) for k, v in MIRRORS.items()},
        "spare_domain": "D4",
        "frame_size": frames.DEFAULT_FRAME_SIZE,
        "baseline": [
            {
                "id": "boot_doc1",
                "ftype": "BOOT",
                "payload": {
                    "object_id": "doc1",
                    "acl": {"owner": ["read", "write"],
                            "auditor": ["read"]},
                    "lock": "owner",
                    "roles": {"sec": ["alice", "bob", "carol"]},
                    "quorum": 2,
                    "revoked": [],
                },
            },
            {
                "id": "token_tk7",
                "ftype": "TOKEN_ISSUE",
                "payload": {"token": "TK7", "principal": "auditor"},
            },
        ],
        "transactions": [
            {
                "receipt_id": "R-REVOKE-1",
                "object_id": "doc1",
                "operation": "REVOKE_TOKEN",
                "params": {"token": "TK7"},
                "required_roles": ["sec"],
                "approvers": ["alice", "bob"],
            },
        ],
        "queries": [
            {"object_id": "doc1", "principal": "auditor",
             "permission": "read"},
            {"object_id": "doc1", "principal": "auditor",
             "permission": "read", "token": "TK7"},
        ],
    }


def fresh_engine(scenario: dict | None = None) -> Engine:
    return Engine(scenario or base_scenario())
