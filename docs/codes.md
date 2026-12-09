# Finding codes

Every code has a default severity. A finding can move one step: non-production credentials drop one,
denied calls after revocation from outside the vendor's ranges rise one, an unkeyed hash of an open
value (email, phone) drops one because it is guessed from lists rather than enumerated.

Codes marked `own` are engineering judgement in this package. The others quote the source sentence
they rest on. Japanese quotes are copied from the notices as published, followed by our English gloss
in italics; the gloss is a translation, not the source.

## Credentials the vendor held (`vblast blast`)

### `BL-LIVE`

Severity high. Credential held by the breached vendor is not revoked at the service that issued it.

Source: [PLAID, Inc., notice on the KARTE leak, 16 Nov 2026](https://pdf.irpocket.com/C4165/xoA3/Laiu/fPWu/c2dr.pdf)

> KARTEと外部サービスとの連携機能をご利用の場合は、被害の拡大を防ぐため、該当する連携用の認証情報の無効化をお願いいたします。

*If you use KARTE's integrations with external services, please revoke the relevant integration credentials to keep the damage from spreading.*

### `BL-VENDOR-ONLY`

Severity high. Credential was removed or disabled on the vendor side only; the issuing service still accepts it.

Source: own.

### `BL-WRITE`

Severity high. Exposed credential can write, send, delete or administer on the downstream service.

Source: [PLAID, Inc., notice on the KARTE leak, 16 Nov 2026](https://pdf.irpocket.com/C4165/xoA3/Laiu/fPWu/c2dr.pdf)

> 無効化されない場合、連携先のサービスへの不正アクセスにより、意図しないデータの書き込みや漏えいなどの被害が生じるおそれがあります。

*If they are not revoked, unauthorised access to the connected services may cause unintended writing or leaking of data.*

### `BL-REFRESH-ONLY`

Severity medium. Refresh token revoked, but access tokens from the same grant may still be valid.

Source: [RFC 7009, OAuth 2.0 Token Revocation, August 2013](https://www.rfc-editor.org/rfc/rfc7009)

> If the authorization server does not support access token revocation, access tokens will not be immediately invalidated when the corresponding refresh token is revoked.

### `BL-SHARED`

Severity high. The same secret is also held by another vendor or system, so exposure and revocation reach both.

Source: own.

### `BL-BROAD`

Severity medium. Credential carries a wildcard, admin or full-access scope.

Source: own.

### `BL-STALE`

Severity medium. Credential was not rotated within the rotation limit before the incident.

Source: own.

### `BL-NOEXPIRY`

Severity low. Credential has no expiry.

Source: own.

### `BL-NOPATH`

Severity medium. No issuing service or revocation method is recorded for the credential.

Source: own.

### `BL-LATE`

Severity medium. Credential was revoked at the issuer later than the response target after the vendor's notice.

Source: [KARTE status page, update of 15 Nov 2026 16:01 JST](https://status.karte.io/)

> KARTEと外部サービスとの連携用認証情報（シークレットキー、アクセストークン等）について無効化作業を実施いただきますよう改めてお願いいたします。

*We ask again that you revoke the credentials (secret keys, access tokens and so on) used to connect KARTE with external services.*

## Downstream logs (`vblast hunt`)

### `HU-DARK`

Severity high. Vendor-held credential used after the vendor said it had stopped all of its services.

Source: [PLAID, Inc., TDnet filing on investigation results, 20 Nov 2026](https://www2.jpx.co.jp/disc/41650/140120261119583758.pdf)

> KARTEの全サービスを停止するとともに、不正に取得された認証情報の無効化

*...stopped all KARTE services, and revoked the credentials that had been obtained without authorisation...*

### `HU-OFFNET`

Severity high. Vendor-held credential used from outside the vendor's declared egress ranges after compromise start.

Source: own.

### `HU-POSTREVOKE-OK`

Severity high. A call with the credential succeeded after it was revoked (plus the propagation grace).

Source: [RFC 7009, OAuth 2.0 Token Revocation, August 2013](https://www.rfc-editor.org/rfc/rfc7009)

> Implementations should minimize that window, and clients must not try to use the token after receipt of an HTTP 200 response from the server.

### `HU-POSTREVOKE-DENIED`

Severity medium. Calls with the credential are still arriving after revocation, so someone still holds it.

Source: own.

### `HU-WRITE`

Severity high. Write, send, delete or export action with a vendor-held credential inside the exposure window.

Source: [PLAID, Inc., notice on the KARTE leak, 16 Nov 2026](https://pdf.irpocket.com/C4165/xoA3/Laiu/fPWu/c2dr.pdf)

> 無効化されない場合、連携先のサービスへの不正アクセスにより、意図しないデータの書き込みや漏えいなどの被害が生じるおそれがあります。

*If they are not revoked, unauthorised access to the connected services may cause unintended writing or leaking of data.*

### `HU-VOLUME`

Severity medium. Hourly call volume far above the credential's pre-incident baseline (Poisson tail).

Source: own.

### `HU-NEWIP`

Severity low. Source address not seen for this credential during the baseline period.

Source: own.

### `HU-UNINVENTORIED`

Severity medium. Credential label appears in downstream logs but not in the inventory.

Source: own.

## Data the vendor held (`vblast fields`, `vblast pseudo`)

### `FD-DIRECT`

Severity high. Feed sent direct identifiers (name, government or account number) to the vendor.

Source: [NIST IR 8053, De-Identification of Personal Information, October 2015](https://nvlpubs.nist.gov/nistpubs/ir/2015/NIST.IR.8053.pdf)

> Whereas direct identifiers can be removed from the dataset, quasi-identifiers generally convey some sort of information that might be important for a later analysis

### `FD-CONTACT`

Severity high. Feed sent contact data (email, phone, postal address); expect phishing that cites the breach.

Source: [MUFG Bank, notice on unauthorised access at a contractor, 18 Nov 2026](https://www.bk.mufg.jp/news/news2026/pdf/news1118.pdf)

> 本件の公表等に便乗し、当行や関係会社などを装った不審な連絡が偶発的に届く可能性がございます。

*Suspicious contacts posing as the bank or its group companies may arrive, taking advantage of the announcement.*

### `FD-FINANCIAL`

Severity high. Feed sent financial attributes (account, card, income, credit limit or balance).

Source: own.

### `FD-QUASI`

Severity medium. Quasi-identifier combination is small enough to single people out (k below the threshold).

Source: [NIST IR 8053, De-Identification of Personal Information, October 2015](https://nvlpubs.nist.gov/nistpubs/ir/2015/NIST.IR.8053.pdf)

> Quasi-identifiers, also called indirect identifiers or indirectly identifying variables, are identifiers that by themselves do not identify a specific individual but can be aggregated and “linked” with other information to identify data subjects.

### `FD-PSEUDO-UNKEYED`

Severity high. Pseudonym is an unkeyed hash of a small identifier space; it can be reversed by enumeration.

Source: [NIST IR 8053, De-Identification of Personal Information, October 2015](https://nvlpubs.nist.gov/nistpubs/ir/2015/NIST.IR.8053.pdf)

> Users of the dataset discovered the hash algorithm and were able to reverse the pseudonymization by iterating through all possible medallion numbers and license numbers

### `FD-PSEUDO-REVIEW`

Severity info. Transformed identifier was sent; confirm the transform is keyed and the key never left you.

Source: [MUFG Bank, follow-up notice, 30 Nov 2026](https://www.bk.mufg.jp/news/news2026/pdf/news1130.pdf)

> 元の番号が分からないよう変換処理を行ったもの

*(customer management numbers) on which transformation was performed so that the original number would not be known.* The bank reported these as a possible additional leak of about 50,000; its notice does not describe the transform.

### `FD-CACHE`

Severity medium. Vendor cache was in scope; every field that can pass through the cache is treated as possibly leaked.

Source: [PLAID, Inc., TDnet filing on investigation results, 20 Nov 2026](https://www2.jpx.co.jp/disc/41650/140120261119583758.pdf)

> 漏えいしたデータと漏えいしていないデータを判別することができません。

*We cannot tell leaked data from data that did not leak.*

### `FD-FORMER`

Severity medium. Feed included former customers whose data had no business reason to stay at the vendor.

Source: own.

### `FD-LOW`

Severity info. Feed held no identifying or contact data; the record of why the tier is low.

Source: [MUFG Bank, notice on unauthorised access at a contractor, 18 Nov 2026](https://www.bk.mufg.jp/news/news2026/pdf/news1118.pdf)

> 第三者がお客さまを特定できる情報やお客さまに連絡するための情報は含まれておりません。

*It contains no information that lets a third party identify a customer or contact them.* (MUFG Bank's statement about its own data; the code records why a feed's tier is low and is not a claim about any other bank.)

## Ended relationships (`vblast offboard`)

### `OB-NODELETE`

Severity high. Relationship ended but deletion of your data at the vendor is not confirmed.

Source: [PLAID, Inc., TDnet filing on investigation results, 20 Nov 2026](https://www2.jpx.co.jp/disc/41650/140120261119583758.pdf)

> 本来、利用規約に基づき、契約または利用の終了後に削除されるべきものでしたが、人的オペレーションおよび管理体制の不備により保管されておりました。

*Under the terms of use this information should have been deleted after the contract or use ended, but it was kept because of failings in human operations and in the management system.*

### `OB-LIVECRED`

Severity high. Relationship ended but credentials issued to the vendor are still live.

Source: [Interagency Guidance on Third-Party Relationships, 88 FR 37920, 9 Jun 2023](https://www.federalregister.gov/documents/2023/06/09/2023-12340/interagency-guidance-on-third-party-relationships-risk-management)

> Managing risks associated with data retention and destruction, information system connections and access control

### `OB-FEED-ACTIVE`

Severity high. Data was still sent to the vendor after the relationship ended.

Source: own.

### `OB-CONTRACT`

Severity medium. No return-or-destruction clause recorded for the relationship.

Source: [Interagency Guidance on Third-Party Relationships, 88 FR 37920, 9 Jun 2023](https://www.federalregister.gov/documents/2023/06/09/2023-12340/interagency-guidance-on-third-party-relationships-risk-management)

> Provide for the timely return or destruction of the banking organization's data, information, and other resources;
