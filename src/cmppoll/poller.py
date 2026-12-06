"""CMP polling: transaction binding, poll nonces and terminal states."""

from __future__ import annotations

import hashlib

ERROR = "invalid cmp polling exchange"
STAGES = ("request", "pending", "poll", "reply", "confirmation", "issued")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
STATUSES = ("waiting", "confirmed", "rejected")
HEX = frozenset("0123456789abcdef")
MAX_IDENTITY = 64
MAX_SUBJECT = 128
MAX_ATTEMPTS = 4
MAX_REPLIES = 8
MIN_RETRY = 1
MAX_RETRY = 300
STRICT_RETRY = 5


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _nonce(prefix, transaction_id, attempt):
    material = (prefix + "|" + transaction_id + "|" + str(attempt)).encode("ascii")
    return hashlib.sha256(material).hexdigest()[:32]


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary and the polling budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "max_attempts": MAX_ATTEMPTS,
        "min_retry": MIN_RETRY,
        "max_retry": MAX_RETRY,
    }


def parse_request(document):
    """Validate one initial request and freeze its transaction window."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {
        "transaction_id",
        "sender",
        "recipient",
        "nonce",
        "subject",
        "not_before",
        "not_after",
    }:
        raise ValueError(ERROR)
    transaction_id = _hex(document["transaction_id"], 32)
    sender = _text(document["sender"], MAX_IDENTITY)
    recipient = _text(document["recipient"], MAX_IDENTITY)
    if sender == recipient:
        raise ValueError(ERROR)
    nonce = _hex(document["nonce"], 32)
    subject = _text(document["subject"], MAX_SUBJECT)
    not_before = _count(document["not_before"], 0, 10**10)
    not_after = _count(document["not_after"], 0, 10**10)
    if not_after <= not_before:
        raise ValueError(ERROR)
    return {
        "state": "request",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "transaction_id": transaction_id,
        "sender": sender,
        "recipient": recipient,
        "nonce": nonce,
        "subject": subject,
        "not_before": not_before,
        "not_after": not_after,
        "attempts": 0,
        "last": 0,
        "status": "",
        "poll_nonce": "",
        "retry_after": 0,
        "confirm": False,
    }


def pending(state):
    """Move one validated request into the waiting state."""
    if state.get("state") != "request":
        return state
    out = dict(state)
    out["state"] = "pending"
    out["stage"] = "pending"
    out["stages"] = list(STAGES[:2])
    out["status"] = "waiting"
    out["attempts"] = 0
    out["last"] = state["not_before"]
    return out


def build_poll(state, now=0):
    """Prepare one poll request and its fresh nonce."""
    if state.get("state") != "pending" and state.get("state") != "reply":
        return state
    now = _count(now, 0, 10**10)
    if state["attempts"] >= MAX_ATTEMPTS:
        raise ValueError(ERROR)
    if now < state["last"]:
        raise ValueError(ERROR)
    if not state["not_before"] <= now <= state["not_after"]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "poll"
    out["stage"] = "poll"
    out["stages"] = list(STAGES[:3])
    out["attempts"] = state["attempts"] + 1
    out["last"] = now
    out["poll_nonce"] = _nonce("poll", state["transaction_id"], out["attempts"])
    return out


def apply_reply(state, reply, now=0, policy=DEFAULT_POLICY):
    """Check one poll reply against the in flight poll request."""
    if state.get("state") != "poll":
        return state
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(reply, dict) or set(reply) != {
        "transaction_id",
        "sender",
        "recipient",
        "nonce",
        "status",
        "retry_after",
        "confirm",
    }:
        raise ValueError(ERROR)
    now = _count(now, 0, 10**10)
    if now < state["last"] or now > state["not_after"]:
        raise ValueError(ERROR)
    if not state["not_before"] <= now:
        raise ValueError(ERROR)
    if reply["transaction_id"] != state["transaction_id"]:
        raise ValueError(ERROR)
    if reply["sender"] != state["recipient"] or reply["recipient"] != state["sender"]:
        raise ValueError(ERROR)
    nonce = _hex(reply["nonce"], 32)
    if nonce == state["nonce"] or nonce == state["poll_nonce"]:
        raise ValueError(ERROR)
    status = reply["status"]
    if status not in STATUSES:
        raise ValueError(ERROR)
    retry_after = _count(reply["retry_after"], 0, MAX_RETRY)
    if reply["confirm"] is not True and reply["confirm"] is not False:
        raise ValueError(ERROR)
    if status == "waiting":
        if not MIN_RETRY <= retry_after <= MAX_RETRY:
            raise ValueError(ERROR)
        if policy == "strict" and retry_after < STRICT_RETRY:
            raise ValueError(ERROR)
        if now + retry_after > state["not_after"]:
            raise ValueError(ERROR)
    if status == "confirmed" and reply["confirm"] is not True:
        raise ValueError(ERROR)
    if status == "rejected" and reply["confirm"] is not False:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "reply"
    out["stage"] = "reply"
    out["stages"] = list(STAGES[:4])
    out["status"] = status
    out["retry_after"] = retry_after
    out["confirm"] = reply["confirm"]
    out["last"] = now
    return out


def confirm(state, now=0):
    """Close an implicitly confirmed transaction."""
    if state.get("state") != "reply":
        return state
    now = _count(now, 0, 10**10)
    if state["status"] != "confirmed":
        raise ValueError(ERROR)
    if not state["not_before"] <= now <= state["not_after"]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "confirmation"
    out["stage"] = "confirmation"
    out["stages"] = list(STAGES[:5])
    out["confirm"] = True
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "transaction_id": "",
        "subject": "",
        "sender": "",
        "recipient": "",
        "attempts": 0,
        "status": "",
        "retry_after": 0,
        "confirm": False,
    }


def run_polling(document, replies, policy=DEFAULT_POLICY, now=0):
    """Walk request, pending, poll, reply, confirmation and issuance."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_request(document)
    except ValueError:
        return _reject("request", "malformed_request")
    state = pending(parsed)
    if not isinstance(replies, list) or not 1 <= len(replies) <= MAX_REPLIES:
        raise ValueError(ERROR)
    for reply in replies:
        if not isinstance(reply, dict) or "at" not in reply:
            raise ValueError(ERROR)
        moment = _count(reply["at"], 0, 10**10)
        try:
            state = build_poll(state, moment)
        except ValueError:
            return _reject("poll", "poll_not_due")
        body = {key: value for key, value in reply.items() if key != "at"}
        try:
            state = apply_reply(state, body, moment, policy)
        except ValueError:
            return _reject("reply", "reply_rejected")
        if state["status"] != "waiting":
            break
    if state.get("state") == "poll":
        return _reject("poll", "poll_exhausted")
    if state["status"] == "rejected":
        return _reject("reply", "transaction_rejected")
    if state["status"] != "confirmed":
        return _reject("poll", "poll_exhausted")
    try:
        done = confirm(state, state["last"])
    except ValueError:
        return _reject("confirmation", "confirmation_window")
    return {
        "state": "issued",
        "stage": "issued",
        "reason": "",
        "stages": list(STAGES),
        "transaction_id": done["transaction_id"],
        "subject": done["subject"],
        "sender": done["recipient"],
        "recipient": done["sender"],
        "attempts": done["attempts"],
        "status": done["status"],
        "retry_after": done["retry_after"],
        "confirm": True,
        "policy": policy,
    }
