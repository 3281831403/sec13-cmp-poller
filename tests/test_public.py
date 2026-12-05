"""Public smoke tests for the CMP polling exchange."""

from __future__ import annotations

import hashlib

import pytest

from cmppoll import (
    STAGES,
    apply_reply,
    build_poll,
    confirm,
    parse_request,
    pending,
    profile,
    run_polling,
)

NOW = 1_700_000_000
END = NOW + 900
TID = hashlib.sha256(b"transaction-7").hexdigest()[:32]
SENDER = "client-7"
RECIPIENT = "ca-9"


def request(not_before=NOW - 100, not_after=END, nonce=None):
    return {
        "transaction_id": TID,
        "sender": SENDER,
        "recipient": RECIPIENT,
        "nonce": hashlib.sha256(b"request-nonce").hexdigest()[:32] if nonce is None else nonce,
        "subject": "device-7.example.com",
        "not_before": not_before,
        "not_after": not_after,
    }


def body_of(item):
    return {key: value for key, value in item.items() if key != "at"}


def poll_nonce(attempt, transaction_id=TID):
    return hashlib.sha256(("poll|" + transaction_id + "|" + str(attempt)).encode("ascii")).hexdigest()[:32]


def reply_nonce(attempt, transaction_id=TID):
    return hashlib.sha256(("reply|" + transaction_id + "|" + str(attempt)).encode("ascii")).hexdigest()[:32]


def reply(status="waiting", attempt=1, retry_after=30, confirm=False, at=NOW, **overrides):
    body = {
        "transaction_id": TID,
        "sender": RECIPIENT,
        "recipient": SENDER,
        "nonce": reply_nonce(attempt),
        "status": status,
        "retry_after": retry_after,
        "confirm": confirm,
    }
    body.update(overrides)
    return dict(body, at=at)


def waiting(attempt, at):
    return reply(status="waiting", attempt=attempt, at=at)


def confirmed(attempt, at):
    return reply(status="confirmed", attempt=attempt, retry_after=0, confirm=True, at=at)


def test_profile_and_request_shape():
    assert profile()["stages"] == list(STAGES)
    assert profile()["max_attempts"] == 4 and profile()["min_retry"] == 1
    parsed = parse_request(request())
    assert parsed["state"] == "request" and parsed["stages"] == ["request"]
    assert parsed["transaction_id"] == TID and parsed["attempts"] == 0
    with pytest.raises(ValueError):
        parse_request(dict(request(), extra=1))
    with pytest.raises(ValueError):
        parse_request(request(not_after=NOW - 100))
    with pytest.raises(ValueError):
        parse_request(request(not_before=END, not_after=END))
    with pytest.raises(ValueError):
        parse_request(request(nonce="abc"))
    with pytest.raises(ValueError):
        parse_request(dict(request(), sender=RECIPIENT))
    with pytest.raises(ValueError):
        profile("loose")


def test_pending_and_poll_nonce():
    state = pending(parse_request(request()))
    assert state["state"] == "pending" and state["stages"] == list(STAGES[:2])
    assert state["attempts"] == 0 and state["status"] == "waiting"
    first = build_poll(state, NOW)
    assert first["state"] == "poll" and first["stages"] == list(STAGES[:3])
    assert first["attempts"] == 1 and first["poll_nonce"] == poll_nonce(1)
    checked = apply_reply(first, body_of(reply(at=NOW + 5)), NOW + 5)
    with pytest.raises(ValueError):
        build_poll(checked, NOW + 4)
    second = build_poll(checked, NOW + 10)
    assert second["attempts"] == 2 and second["poll_nonce"] == poll_nonce(2)
    with pytest.raises(ValueError):
        build_poll(checked, END + 1)


def test_reply_binding_and_freshness():
    state = build_poll(pending(parse_request(request())), NOW)
    good = reply(at=NOW + 5)
    checked = apply_reply(state, {k: v for k, v in good.items() if k != "at"}, NOW + 5)
    assert checked["state"] == "reply" and checked["stages"] == list(STAGES[:4])
    assert checked["status"] == "waiting" and checked["retry_after"] == 30

    same_way = reply(at=NOW + 5, recipient=RECIPIENT, sender=SENDER)
    with pytest.raises(ValueError):
        apply_reply(state, {k: v for k, v in same_way.items() if k != "at"}, NOW + 5)
    with pytest.raises(ValueError):
        apply_reply(state, {k: v for k, v in reply(at=NOW + 5).items() if k != "at"}, NOW - 1)
    with pytest.raises(ValueError):
        apply_reply(state, {k: v for k, v in reply(at=NOW + 5, status="pending").items() if k != "at"}, NOW + 5)
    with pytest.raises(ValueError):
        apply_reply(
            state,
            {k: v for k, v in reply(at=NOW + 5, status="confirmed", confirm=False).items() if k != "at"},
            NOW + 5,
        )
    replayed = dict(reply(at=NOW + 5), nonce=state["nonce"])
    with pytest.raises(ValueError):
        apply_reply(state, {k: v for k, v in replayed.items() if k != "at"}, NOW + 5)


def test_confirmation_window_and_terminal_states():
    state = build_poll(pending(parse_request(request())), NOW)
    done = apply_reply(state, {k: v for k, v in confirmed(1, NOW + 5).items() if k != "at"}, NOW + 5)
    assert done["state"] == "reply" and done["status"] == "confirmed"
    closed = confirm(done, NOW + 5)
    assert closed["state"] == "confirmation" and closed["stages"] == list(STAGES[:5])
    assert confirm(done, END)["state"] == "confirmation"
    with pytest.raises(ValueError):
        confirm(done, END + 1)
    waiting_state = apply_reply(state, {k: v for k, v in reply(at=NOW + 5).items() if k != "at"}, NOW + 5)
    with pytest.raises(ValueError):
        confirm(waiting_state, NOW + 6)


def test_full_polling_sequence_and_exhaustion():
    replies = [waiting(1, NOW), waiting(2, NOW + 10), confirmed(3, NOW + 20)]
    out = run_polling(request(), replies, now=NOW)
    assert out["state"] == "issued" and out["stages"] == list(STAGES)
    assert out["attempts"] == 3 and out["status"] == "confirmed"
    assert out["confirm"] is True

    stalled = [waiting(1, NOW), waiting(2, NOW + 10), waiting(3, NOW + 20), waiting(4, NOW + 30)]
    stuck = run_polling(request(), stalled, now=NOW, policy="relaxed")
    assert stuck["state"] == "rejected" and stuck["stage"] == "poll"
    assert stuck["attempts"] == 0 and stuck["transaction_id"] == ""

    rejected = [reply(status="rejected", attempt=1, retry_after=0, at=NOW)]
    refused = run_polling(request(), rejected, now=NOW)
    assert refused["stage"] == "reply" and refused["status"] == ""

    broken = run_polling(request(not_after=NOW - 100), replies, now=NOW)
    assert broken["stage"] == "request" and broken["stages"] == ["request"]

    tight = [reply(attempt=1, retry_after=2, at=NOW), confirmed(2, NOW + 2)]
    assert run_polling(request(), tight, now=NOW, policy="strict")["stage"] == "reply"
    assert run_polling(request(), tight, now=NOW, policy="relaxed")["state"] == "issued"
