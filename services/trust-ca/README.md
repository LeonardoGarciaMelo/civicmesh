# trust-ca — the certificate authority service

Registers agencies and issues their certificates. It serves HTTPS on port 8443, and needs PostgreSQL and an issuing
CA token (see [Getting started](../../README.md#getting-started) and the
[key ceremony](../../tools/ca-cli/README.md)).

| Endpoint | Caller | Purpose |
|---|---|---|
| `POST /v1/agencies` | operator certificate | Register an agency |
| `GET /v1/agencies/{code}` | operator certificate | Show an agency |
| `POST /v1/agencies/{code}/enrollment-tokens` | operator certificate | Create a one-time enrollment token, valid for 4 hours |
| `GET /v1/agencies/{code}/certificates` | operator certificate | List an agency's unexpired certificates |
| `POST /v1/agencies/{code}/suspension` | operator certificate | Suspend an agency and revoke all its certificates |
| `DELETE /v1/agencies/{code}/suspension` | operator certificate | Let it enroll again, with a new token |
| `POST /v1/certificates/{serial}/revocation` | operator certificate | Revoke one certificate |
| `GET /.well-known/est/cacerts` | anyone | Download the CA certificates |
| `GET /.well-known/est/csrattrs` | anyone | What a certificate request must look like: a P-256 key, SHA-256 |
| `POST /.well-known/est/simpleenroll` | agency code + token (HTTP Basic) | Exchange a certificate request for a certificate |
| `POST /.well-known/est/simplereenroll` | the agency's current certificate | Renew: exchange a request with a **new key** for the next certificate |

On a second port, 8080, it serves over plain HTTP what the addresses in the certificates point to, all of it signed:
`GET /crl/issuing-ca.crl`, `GET /crl/root-ca.crl`, `GET /ca/issuing-ca.crt` and the OCSP responder, `/ocsp`.

`/v1` answers with RFC 9457 problem details; writes accept an `Idempotency-Key`
([ADR-0015](../../docs/adr/0015-management-api-idempotency-and-csrf.md)). The `/.well-known/est` endpoints follow EST, RFC 7030
([ADR-0011](../../docs/adr/0011-certificate-enrollment-with-est.md)).

## Onboarding an agency with curl

The steps below show what happens underneath. An agency would normally run an EST client instead; `EstInteroperabilityIT`
does this with GlobalSign's.

**1. As the operator** (`alice`, from the key ceremony): register the agency and create its token. The token is shown only
once. curl asks for the passphrase of the operator's key.

```bash
cd ~/.civicmesh
curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key --json '{"code": "traffic-department", "displayName": "Traffic Department"}' https://localhost:8443/v1/agencies
curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key -X POST https://localhost:8443/v1/agencies/traffic-department/enrollment-tokens
```

**2. As the agency:** create a key, which never leaves its machine, and a certificate request.

```bash
mkdir -p ~/.civicmesh/agency && cd ~/.civicmesh/agency
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -subj "/CN=traffic-department" -keyout agency.key -outform DER -out agency.csr
openssl base64 -in agency.csr -out agency.csr.b64
```

**3. Enroll.** curl asks for a password: paste the token. This way it stays out of the shell history.

```bash
curl --fail --cacert ../ca/root-ca.crt -u traffic-department -H "Content-Type: application/pkcs10" --data-binary @agency.csr.b64 -o agency.p7.b64 https://localhost:8443/.well-known/est/simpleenroll
openssl base64 -d -in agency.p7.b64 | openssl pkcs7 -inform DER -print_certs -out agency.crt
```

**4. Add the CA certificates and check.** EST returns only the agency's certificate. To be recognised over mTLS the agency
must also present the issuing CA's, right after its own. `cacerts` returns it together with the root in no particular order,
which is fine for checking but not for presenting, so it is fetched by itself.

```bash
curl --fail --cacert ../ca/root-ca.crt https://localhost:8443/.well-known/est/cacerts | openssl base64 -d | openssl pkcs7 -inform DER -print_certs -out ca-chain.crt
(cat agency.crt; curl -s http://localhost:8080/ca/issuing-ca.crt | openssl x509 -inform DER) > agency-chain.crt
openssl verify -CAfile ../ca/root-ca.crt -untrusted ca-chain.crt agency.crt
curl --cacert ../ca/root-ca.crt --cert agency-chain.crt --key agency.key https://localhost:8443/v1/agencies/traffic-department
```

The last command answers `403`: trust-ca recognises the agency, but the management API is for operators only.

## Renewing a certificate

An agency's certificate lasts 24 hours. While it is valid, it is all the agency needs to get the next one; after that, an
operator must create a new token. Software would do this after 16 hours (two thirds of the lifetime). By hand:

```bash
cd ~/.civicmesh/agency
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -subj "/O=CivicMesh/OU=Agencies/CN=traffic-department" -keyout agency-new.key -outform DER -out agency-new.csr
openssl base64 -in agency-new.csr -out agency-new.csr.b64
curl --fail --cacert ../ca/root-ca.crt --cert agency-chain.crt --key agency.key -H "Content-Type: application/pkcs10" --data-binary @agency-new.csr.b64 -o agency-new.p7.b64 https://localhost:8443/.well-known/est/simplereenroll
openssl base64 -d -in agency-new.p7.b64 | openssl pkcs7 -inform DER -print_certs -out agency-new.crt
openssl x509 -in agency-new.crt -noout -subject -serial -dates
```

Every renewal needs a new key: asking again with a key that already has a certificate answers `409`. Repeating the very
same request is safe and returns the same certificate.

## Revoking

Rules and reasons are in [ADR-0016](../../docs/adr/0016-certificate-revocation.md). Find the serial number, then revoke:

```bash
cd ~/.civicmesh
curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key https://localhost:8443/v1/agencies/traffic-department/certificates
curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key --json '{"reason": "SUPERSEDED"}' https://localhost:8443/v1/certificates/SERIAL/revocation
```

`KEY_COMPROMISE` also revokes every certificate renewed from that one. To cut an agency off completely, suspend it:

```bash
curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key --json '{"reason": "PRIVILEGE_WITHDRAWN"}' https://localhost:8443/v1/agencies/traffic-department/suspension
curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key -X DELETE https://localhost:8443/v1/agencies/traffic-department/suspension
```

For an operator's certificate, whose serial number is in the ceremony log, add `"unrecorded": true`.

Within a minute the serial number appears in the published list. This checks the list's signature, then prints it:

```bash
curl -s http://localhost:8080/ca/issuing-ca.crt | openssl x509 -inform DER -out ca/issuing-ca-published.crt
curl -s http://localhost:8080/crl/issuing-ca.crl | openssl crl -inform DER -CAfile ca/issuing-ca-published.crt -noout -text
```

OCSP answers about one certificate, without the wait. The answer is `good`, `revoked`, or `unknown` for a certificate that
is not in trust-ca's records, such as an operator's:

```bash
openssl ocsp -issuer ca/issuing-ca-published.crt -CAfile ca/issuing-ca-published.crt -partial_chain -cert agency/agency.crt -url http://localhost:8080/ocsp
```
