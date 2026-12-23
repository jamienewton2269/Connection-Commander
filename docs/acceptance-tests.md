# Acceptance test register

All cases below are pending; no v2.0 runtime tests have been executed.

| ID | Test | Pass condition |
|---|---|---|
| CC-01 | Enrollment | Approved endpoints enroll; expired/reused keys fail |
| CC-02 | Access policy | Authorized viewer reaches RU TCP 5650; unauthorized peer cannot |
| CC-03 | IPv6 | Direct encrypted connection over reachable IPv6 |
| CC-04 | IPv4 | Direct or negotiated encrypted connection over IPv4 |
| CC-05 | Restrictive NAT | Encrypted relay fallback succeeds |
| CC-06 | UDP blocked | HTTPS relay fallback succeeds where supported |
| CC-07 | Roaming | Stable overlay identity and reconnection after endpoint change |
| CC-08 | RU | Stock Viewer connects to stock Host by overlay IP with normal authentication, no RU Server dependency |
| CC-09 | Revocation | Revoked node loses access within documented bounds |
| CC-10 | Recovery | Broker and clients recover after reboot; persistent identities retained |
| CC-11 | Isolation | Existing services remain unaffected; no public RU port |
| CC-12 | Backup | Restore tested on isolated instance |
