"""Finding codes, each tied to the source sentence it rests on.

Sources:
  plaid1116  PLAID, Inc. (TSE 4165), notice of 16 November 2026 on the KARTE leak.
  plaid1120  PLAID, Inc., TDnet filing of 20 November 2026: investigation results and restart.
  status     KARTE status page, update of 15 November 2026, 16:01 JST.
  mufg1118   MUFG Bank, notice of 18 November 2026 on unauthorised access at its contractor.
  mufg1130   MUFG Bank, follow-up notice of 30 November 2026.
  tprm       Interagency Guidance on Third-Party Relationships: Risk Management, 88 FR 37920
             (9 June 2023).
  rfc7009    RFC 7009, OAuth 2.0 Token Revocation.
  nistir8053 NIST IR 8053, De-Identification of Personal Information (October 2015).
  own        Engineering judgement in this package; no outside claim.

Japanese quotes are copied from the notices as published. docs/codes.md gives an English
gloss next to each one. docs/codes.md repeats this table for readers; tests/test_docs.py keeps
the two in step.
"""

from __future__ import annotations

from typing import NamedTuple

SEVERITIES = ("info", "low", "medium", "high")


class Code(NamedTuple):
    family: str  # BL credential blast radius, HU log hunt, FD data fields, OB offboarding
    severity: str  # default severity; a finding can move it by one step
    source: str
    title: str
    quote: str


SOURCES = {
    "plaid1116": "PLAID, Inc., notice on the KARTE leak, 16 Nov 2026",
    "plaid1120": "PLAID, Inc., TDnet filing on investigation results, 20 Nov 2026",
    "status": "KARTE status page, update of 15 Nov 2026 16:01 JST",
    "mufg1118": "MUFG Bank, notice on unauthorised access at a contractor, 18 Nov 2026",
    "mufg1130": "MUFG Bank, follow-up notice, 30 Nov 2026",
    "tprm": "Interagency Guidance on Third-Party Relationships, 88 FR 37920, 9 Jun 2023",
    "rfc7009": "RFC 7009, OAuth 2.0 Token Revocation, August 2013",
    "nistir8053": "NIST IR 8053, De-Identification of Personal Information, October 2015",
    "own": "this package",
}

SOURCE_URLS = {
    "plaid1116": "https://pdf.irpocket.com/C4165/xoA3/Laiu/fPWu/c2dr.pdf",
    "plaid1120": "https://www2.jpx.co.jp/disc/41650/140120261119583758.pdf",
    "status": "https://status.karte.io/",
    "mufg1118": "https://www.bk.mufg.jp/news/news2026/pdf/news1118.pdf",
    "mufg1130": "https://www.bk.mufg.jp/news/news2026/pdf/news1130.pdf",
    "tprm": "https://www.federalregister.gov/documents/2023/06/09/2023-12340/interagency-guidance-on-third-party-relationships-risk-management",
    "rfc7009": "https://www.rfc-editor.org/rfc/rfc7009",
    "nistir8053": "https://nvlpubs.nist.gov/nistpubs/ir/2015/NIST.IR.8053.pdf",
}

_REVOKE = (
    "KARTEと外部サービスとの連携機能をご利用の場合は、被害の拡大を防ぐため、"
    "該当する連携用の認証情報の無効化をお願いいたします。"
)
_WRITE = (
    "無効化されない場合、連携先のサービスへの不正アクセスにより、"
    "意図しないデータの書き込みや漏えいなどの被害が生じるおそれがあります。"
)

CODES: dict[str, Code] = {
    # Credentials the vendor held for other services.
    "BL-LIVE": Code(
        "BL",
        "high",
        "plaid1116",
        "credential held by the breached vendor is not revoked at the service that issued it",
        _REVOKE,
    ),
    "BL-VENDOR-ONLY": Code(
        "BL",
        "high",
        "own",
        "credential was removed or disabled on the vendor side only; the issuing service still accepts it",
        "",
    ),
    "BL-WRITE": Code(
        "BL",
        "high",
        "plaid1116",
        "exposed credential can write, send, delete or administer on the downstream service",
        _WRITE,
    ),
    "BL-REFRESH-ONLY": Code(
        "BL",
        "medium",
        "rfc7009",
        "refresh token revoked, but access tokens from the same grant may still be valid",
        "If the authorization server does not support access token revocation, access tokens will not "
        "be immediately invalidated when the corresponding refresh token is revoked.",
    ),
    "BL-SHARED": Code(
        "BL",
        "high",
        "own",
        "the same secret is also held by another vendor or system, so exposure and revocation reach both",
        "",
    ),
    "BL-BROAD": Code(
        "BL",
        "medium",
        "own",
        "credential carries a wildcard, admin or full-access scope",
        "",
    ),
    "BL-STALE": Code(
        "BL",
        "medium",
        "own",
        "credential was not rotated within the rotation limit before the incident",
        "",
    ),
    "BL-NOEXPIRY": Code("BL", "low", "own", "credential has no expiry", ""),
    "BL-NOPATH": Code(
        "BL",
        "medium",
        "own",
        "no issuing service or revocation method is recorded for the credential",
        "",
    ),
    "BL-LATE": Code(
        "BL",
        "medium",
        "status",
        "credential was revoked at the issuer later than the response target after the vendor's notice",
        "KARTEと外部サービスとの連携用認証情報（シークレットキー、アクセストークン等）について"  # noqa: RUF001
        "無効化作業を実施いただきますよう改めてお願いいたします。",
    ),
    # Downstream audit logs.
    "HU-DARK": Code(
        "HU",
        "high",
        "plaid1120",
        "vendor-held credential used after the vendor said it had stopped all of its services",
        "KARTEの全サービスを停止するとともに、不正に取得された認証情報の無効化",
    ),
    "HU-OFFNET": Code(
        "HU",
        "high",
        "own",
        "vendor-held credential used from outside the vendor's declared egress ranges after compromise start",
        "",
    ),
    "HU-POSTREVOKE-OK": Code(
        "HU",
        "high",
        "rfc7009",
        "a call with the credential succeeded after it was revoked (plus the propagation grace)",
        "Implementations should minimize that window, and clients must not try to use the token after "
        "receipt of an HTTP 200 response from the server.",
    ),
    "HU-POSTREVOKE-DENIED": Code(
        "HU",
        "medium",
        "own",
        "calls with the credential are still arriving after revocation, so someone still holds it",
        "",
    ),
    "HU-WRITE": Code(
        "HU",
        "high",
        "plaid1116",
        "write, send, delete or export action with a vendor-held credential inside the exposure window",
        _WRITE,
    ),
    "HU-VOLUME": Code(
        "HU",
        "medium",
        "own",
        "hourly call volume far above the credential's pre-incident baseline (Poisson tail)",
        "",
    ),
    "HU-NEWIP": Code(
        "HU",
        "low",
        "own",
        "source address not seen for this credential during the baseline period",
        "",
    ),
    "HU-UNINVENTORIED": Code(
        "HU",
        "medium",
        "own",
        "credential label appears in downstream logs but not in the inventory",
        "",
    ),
    # Data the vendor held.
    "FD-DIRECT": Code(
        "FD",
        "high",
        "nistir8053",
        "feed sent direct identifiers (name, government or account number) to the vendor",
        "Whereas direct identifiers can be removed from the dataset, quasi-identifiers generally convey "
        "some sort of information that might be important for a later analysis",
    ),
    "FD-CONTACT": Code(
        "FD",
        "high",
        "mufg1118",
        "feed sent contact data (email, phone, postal address); expect phishing that cites the breach",
        "本件の公表等に便乗し、当行や関係会社などを装った不審な連絡が偶発的に届く可能性がございます。",
    ),
    "FD-FINANCIAL": Code(
        "FD",
        "high",
        "own",
        "feed sent financial attributes (account, card, income, credit limit or balance)",
        "",
    ),
    "FD-QUASI": Code(
        "FD",
        "medium",
        "nistir8053",
        "quasi-identifier combination is small enough to single people out (k below the threshold)",
        "Quasi-identifiers, also called indirect identifiers or indirectly identifying variables, are "
        "identifiers that by themselves do not identify a specific individual but can be aggregated and "
        "“linked” with other information to identify data subjects.",
    ),
    "FD-PSEUDO-UNKEYED": Code(
        "FD",
        "high",
        "nistir8053",
        "pseudonym is an unkeyed hash of a small identifier space; it can be reversed by enumeration",
        "Users of the dataset discovered the hash algorithm and were able to reverse the pseudonymization "
        "by iterating through all possible medallion numbers and license numbers",
    ),
    "FD-PSEUDO-REVIEW": Code(
        "FD",
        "info",
        "mufg1130",
        "transformed identifier was sent; confirm the transform is keyed and the key never left you",
        "元の番号が分からないよう変換処理を行ったもの",
    ),
    "FD-CACHE": Code(
        "FD",
        "medium",
        "plaid1120",
        "vendor cache was in scope; every field that can pass through it is treated as possibly leaked",
        "漏えいしたデータと漏えいしていないデータを判別することができません。",
    ),
    "FD-FORMER": Code(
        "FD",
        "medium",
        "own",
        "feed included former customers whose data had no business reason to stay at the vendor",
        "",
    ),
    "FD-LOW": Code(
        "FD",
        "info",
        "mufg1118",
        "feed held no identifying or contact data; the record of why the tier is low",
        "第三者がお客さまを特定できる情報やお客さまに連絡するための情報は含まれておりません。",
    ),
    # Ended relationships.
    "OB-NODELETE": Code(
        "OB",
        "high",
        "plaid1120",
        "relationship ended but deletion of your data at the vendor is not confirmed",
        "本来、利用規約に基づき、契約または利用の終了後に削除されるべきものでしたが、"
        "人的オペレーションおよび管理体制の不備により保管されておりました。",
    ),
    "OB-LIVECRED": Code(
        "OB",
        "high",
        "tprm",
        "relationship ended but credentials issued to the vendor are still live",
        "Managing risks associated with data retention and destruction, information system connections "
        "and access control",
    ),
    "OB-FEED-ACTIVE": Code(
        "OB",
        "high",
        "own",
        "data was still sent to the vendor after the relationship ended",
        "",
    ),
    "OB-CONTRACT": Code(
        "OB",
        "medium",
        "tprm",
        "no return-or-destruction clause recorded for the relationship",
        "Provide for the timely return or destruction of the banking organization's data, information, "
        "and other resources;",
    ),
}


def bump(severity: str, steps: int) -> str:
    """Move a severity up or down by whole steps, clamped to the scale."""
    i = SEVERITIES.index(severity) + steps
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, i))]


def at_least(severity: str, floor: str) -> bool:
    return SEVERITIES.index(severity) >= SEVERITIES.index(floor)
