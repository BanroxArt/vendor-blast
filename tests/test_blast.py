from __future__ import annotations

from vendorblast.blast import assess, capability
from vendorblast.model import Credential

from .conftest import BASE_VENDOR, inv_from


def _codes(findings, cred):  # type: ignore[no-untyped-def]
    return {f.code for f in findings if f.subject.startswith(cred + " ")}


def test_example_statuses(inv, inc) -> None:  # type: ignore[no-untyped-def]
    findings, queue = assess(inv, inc)
    status = {q.credential: q.status for q in queue}
    assert status == {
        "cxp-mail-key": "live",
        "cxp-crm-oauth": "refresh-only",
        "cxp-push-key": "vendor-only",
        "cxp-dwh-sa": "revoked-late",
        "cxp-sms-key": "revoked",
        "cxp-stg-mail": "live",
    }
    # oldmail is not the breached vendor and shares nothing with it.
    assert "oldmail-smtp" not in status
    assert {"BL-LIVE", "BL-WRITE", "BL-STALE", "BL-NOEXPIRY"} <= _codes(findings, "cxp-mail-key")
    assert "BL-VENDOR-ONLY" in _codes(findings, "cxp-push-key")
    assert "BL-LIVE" not in _codes(findings, "cxp-push-key")
    assert "BL-REFRESH-ONLY" in _codes(findings, "cxp-crm-oauth")
    assert "BL-LATE" in _codes(findings, "cxp-dwh-sa")
    assert "BL-SHARED" in _codes(findings, "cxp-sms-key")
    assert "BL-WRITE" not in _codes(findings, "cxp-sms-key")


def test_queue_puts_live_prod_senders_first(inv, inc) -> None:  # type: ignore[no-untyped-def]
    _, queue = assess(inv, inc)
    assert queue[0].credential == "cxp-mail-key"
    assert [q.rank for q in queue] == list(range(1, len(queue) + 1))
    assert queue[-1].status in ("revoked", "revoked-late")
    live = [q for q in queue if q.status in ("live", "vendor-only", "refresh-only")]
    assert all(q.revoke_by is not None for q in live)
    assert all(q.revoke_by is None for q in queue if q.status in ("revoked", "revoked-late"))


def test_non_prod_drops_one_step(inv, inc) -> None:  # type: ignore[no-untyped-def]
    findings, _ = assess(inv, inc)
    stg = [f for f in findings if f.subject.startswith("cxp-stg-mail") and f.code == "BL-LIVE"]
    assert stg and stg[0].severity == "medium"


def test_dry_run_without_incident_covers_every_vendor(inv) -> None:  # type: ignore[no-untyped-def]
    _, queue = assess(inv, None)
    assert {q.credential for q in queue} == {c.id for c in inv.credentials}
    assert all(q.revoke_by is None for q in queue)


def test_late_threshold_from_inventory() -> None:
    inv = inv_from(
        BASE_VENDOR.replace('name = "t"', 'name = "t"\nrevoke_target_hours = 1')
        + '[[credential]]\nid="k"\nvendor="v"\nservice="s"\nissuer="console"\n'
        'revoked_at="2026-11-13T03:00:00+00:00"\nexpires="2027-01-01T00:00:00+00:00"\n'
    )
    from vendorblast.model import incident_from_dict

    inc = incident_from_dict(
        {
            "incident": {
                "vendor": "v",
                "compromise_start": "2026-11-13T00:00:00+00:00",
                "notice_received": "2026-11-13T01:00:00+00:00",
            }
        }
    )
    findings, queue = assess(inv, inc)
    assert queue[0].status == "revoked-late"
    late = [f for f in findings if f.code == "BL-LATE"]
    assert late and late[0].evidence["latency_hours"] == 2.0


def test_refresh_with_access_revocation_is_plain_revoked() -> None:
    inv = inv_from(
        BASE_VENDOR + '[[credential]]\nid="o"\nvendor="v"\nservice="s"\nkind="oauth_refresh"\n'
        'issuer="x"\nrevoked_at="2026-11-13T00:30:00+00:00"\naccess_token_revocation=true\n'
    )
    from vendorblast.model import incident_from_dict

    inc = incident_from_dict({"incident": {"vendor": "v", "compromise_start": "2026-11-13T00:00:00+00:00"}})
    findings, queue = assess(inv, inc)
    assert queue[0].status == "revoked"
    assert "BL-REFRESH-ONLY" not in {f.code for f in findings}


def test_credentials_with_categories_without_credentials_are_out_of_scope(inv) -> None:  # type: ignore[no-untyped-def]
    from vendorblast.model import incident_from_dict

    inc = incident_from_dict(
        {
            "incident": {
                "vendor": "cxp",
                "compromise_start": "2026-11-13T00:00:00+00:00",
                "categories": ["linked"],
            }
        }
    )
    findings, queue = assess(inv, inc)
    assert queue == [] and findings == []


def test_shared_fingerprint_pulls_in_other_vendor() -> None:
    text = (
        BASE_VENDOR
        + '[[vendor]]\nid="w"\n'
        + '[[credential]]\nid="a"\nvendor="v"\nservice="mail"\nfingerprint="0123456789abcdef"\n'
        + '[[credential]]\nid="b"\nvendor="w"\nservice="mail"\nfingerprint="0123456789abcdef"\n'
    )
    inv = inv_from(text)
    from vendorblast.model import incident_from_dict

    inc = incident_from_dict({"incident": {"vendor": "v", "compromise_start": "2026-11-13T00:00:00+00:00"}})
    findings, queue = assess(inv, inc)
    assert {q.credential for q in queue} == {"a", "b"}
    shared = {f.subject.split()[0] for f in findings if f.code == "BL-SHARED"}
    assert shared == {"a", "b"}


def _c(**kw: object) -> Credential:
    base: dict[str, object] = {"id": "x", "vendor": "v", "service": "s", "kind": "api_key"}
    base.update(kw)
    return Credential(**base)  # type: ignore[arg-type]


def test_capability_from_scopes() -> None:
    assert capability(_c(scopes=("contacts.read",))) == "read"
    assert capability(_c(scopes=("contacts.read", "contacts.write"))) == "write"
    assert capability(_c(scopes=("mail.send",))) == "send"
    assert capability(_c(scopes=("push:send",))) == "send"
    assert capability(_c(scopes=("*",))) == "admin"
    assert capability(_c(scopes=("account:owner",))) == "admin"
    assert capability(_c(scopes=("dataset.export",))) == "read"
    # "spread" must not read as "read"; unknown scope falls back to the kind default.
    assert capability(_c(scopes=("spreadsheet",))) == "write"


def test_capability_from_kind_and_override() -> None:
    assert capability(_c(kind="smtp_password")) == "send"
    assert capability(_c(kind="service_account_key")) == "admin"
    assert capability(_c(kind="db_password")) == "admin"
    assert capability(_c(kind="api_key")) == "write"
    assert capability(_c(kind="api_key", scopes=("mail.send",), capability="read")) == "read"
