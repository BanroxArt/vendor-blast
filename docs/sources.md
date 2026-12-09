# Sources

Every source was downloaded and read on 30 November 2026. Japanese documents were read in
Japanese; English in the README and in `docs/codes.md` glosses is our translation. Times in the
PLAID and MUFG documents are Japan Standard Time (UTC+9).

## The incident

- PLAID, Inc. (TSE Growth 4165), "当社サービスへの不正アクセスに関するお知らせ", 13 November 2026.
  https://pdf.irpocket.com/C4165/xoA3/Laiu/qCUD/WYIe.pdf
  Used: unauthorised access to KARTE detected; every KARTE function stopped, in sequence rather
  than at once.
- PLAID, Inc., "不正アクセスによる個人情報を含む可能性のある情報の漏えいに関するお詫びとお知らせ",
  16 November 2026. https://pdf.irpocket.com/C4165/xoA3/Laiu/fPWu/c2dr.pdf
  Used: entry through a server vulnerability, theft of connection credentials, data read out of
  databases, takeover of PLAID accounts to reach the admin screens; detection 08:59, shutdown
  from about 14:27, containment by about 15:23 on 13 November; leaked items include the
  integration credentials (secret keys, access tokens) KARTE used with external services; the
  request that clients revoke them and the warning about unintended writing or leaking of data
  at connected services (codes `BL-LIVE`, `BL-WRITE`, `HU-WRITE`).
- PLAID, Inc., TDnet filing "「KARTE」への不正アクセスに関する調査結果およびサービス再開の見通しのお知らせ",
  20 November 2026. https://www2.jpx.co.jp/disc/41650/140120261119583758.pdf
  Used: entry through a flaw in the internal processing of part of a public data-retrieval
  route (the 16 November notice words it differently and both are kept); the four categories with
  company counts (linked data 570, analytics 487, cache up to 409 as an estimated maximum,
  integration credentials 754). PLAID's note says companies can fall in several categories, so
  the counts do not sum to the number of companies in scope, and no unique total was published;
  they must not be added. Cache contents cannot be
  separated into leaked and not leaked (`FD-CACHE`); data of clients whose contracts had ended
  was held in breach of the terms of use (`OB-NODELETE`); all services stopped and stolen
  credentials revoked (`HU-DARK`); phased restart targeted for mid-January 2027.
- KARTE status page, update of 15 November 2026, 16:01 JST. https://status.karte.io/
  Used: the repeated request to revoke integration credentials (`BL-LATE`). As fetched on
  30 November 2026 (PT) the incident was still listed as unresolved and its last update was
  19 November, 11:08 JST; it carried no update for the 20 November investigation results.
- MUFG Bank, Ltd. (株式会社三菱UFJ銀行), "当行委託先が提供するサービスへの不正アクセスについて",
  18 November 2026.
  https://www.bk.mufg.jp/news/news2026/pdf/news1118.pdf
  Used: a confirmed leak of about 6.5 million records of gender, age and region provided to
  PLAID under an outsourcing contract; no information that identifies or contacts a customer
  (`FD-LOW`); not an intrusion into the bank's own systems; no fraudulent use confirmed as of the
  notice;
  warning about suspicious contacts exploiting the announcement (`FD-CONTACT`).
- MUFG Bank, Ltd., "（続報）当行委託先が提供するサービスへの不正アクセスについて",
  30 November 2026.
  https://www.bk.mufg.jp/news/news2026/pdf/news1130.pdf
  Used: a possible additional leak of about 50,000 customer management numbers on which
  transformation was performed so that the original number would not be known
  (`FD-PSEUDO-REVIEW`). This figure appears only in this follow-up, not in the 18 November
  notice. The notice does not describe the
  transform; this package makes no claim about it.

Context read, not quoted in codes: Money Forward's notice of 20 November 2026 with an addendum
of 30 November 2026 on the same page (https://corp.moneyforward.com/news/info/20261120-mf-press-1/),
which covers Money Forward, Inc. and Money Forward X Co., Ltd. and concerns internal system
identifiers and email addresses; the addendum revises the counts and adds employee details;
the two companies said they stopped the KARTE data link and invalidated the integration
credentials on 14 November; SQAT (LAC) explainer on integration
credentials and RFC 7009 (https://www.sqat.jp/kawaraban/51267/); TechBag's summary of 13 client
notices (https://www.thetechbag.com/blog/karte-breach-570-companies-mufg-6-5m-customers). Client
counts other than MUFG's come from those summaries and are not used in the code.

## Controls

- Interagency Guidance on Third-Party Relationships: Risk Management, 88 FR 37920, 9 June 2023
  (Board, FDIC, OCC).
  https://www.federalregister.gov/documents/2023/06/09/2023-12340/interagency-guidance-on-third-party-relationships-risk-management
  Used: contract provisions for the timely return or destruction of data (`OB-CONTRACT`); at
  termination, managing data retention and destruction, information system connections and
  access control (`OB-LIVECRED`).
- RFC 7009, OAuth 2.0 Token Revocation, August 2013. https://www.rfc-editor.org/rfc/rfc7009
  Used: section 2.2 on the propagation window and not using a token after revocation
  (`HU-POSTREVOKE-OK`); section 5 on access tokens that survive refresh-token revocation
  (`BL-REFRESH-ONLY`).
- NIST IR 8053, De-Identification of Personal Information, October 2015.
  https://nvlpubs.nist.gov/nistpubs/ir/2015/NIST.IR.8053.pdf
  Used: direct identifiers and quasi-identifiers (`FD-DIRECT`, `FD-QUASI`); the New York taxi
  dataset whose hashed medallion and licence numbers were reversed by enumeration
  (`FD-PSEUDO-UNKEYED`); k-anonymity.

## Not available

No source we read confirms that the stolen integration keys were used against a connected
service. PLAID warned of the risk; MUFG Bank and Money Forward said they had not confirmed
fraudulent use or other harm arising from the incident as of their notices.

No attribution, indicators of compromise or attacker infrastructure have been published for the
KARTE intrusion. The package ships no indicators.
