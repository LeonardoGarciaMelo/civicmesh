# trust-ca — the certificate authority service

Registers agencies and issues their certificates. It serves HTTPS only, on port 8443, and needs PostgreSQL and an issuing
CA token (see [Getting started](../../README.md#getting-started) and the
[key ceremony](../../tools/ca-cli/README.md)).

| Endpoint | Caller | Purpose |
|---|---|---|
| `POST /v1/agencies` | operator certificate | Register an agency |
| `GET /v1/agencies/{code}` | operator certificate | Show an agency |
| `POST /v1/agencies/{code}/enrollment-tokens` | operator certificate | Create a one-time enrollment token, valid for 4 hours |
| `GET /.well-known/est/cacerts` | anyone | Download the CA certificates |
| `GET /.well-known/est/csrattrs` | anyone | What a certificate request must look like: a P-256 key, SHA-256 |
| `POST /.well-known/est/simpleenroll` | agency code + token (HTTP Basic) | Exchange a certificate request for a certificate |
| `POST /.well-known/est/simplereenroll` | the agency's current certificate | Renew: exchange a request with a **new key** for the next certificate |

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
must also present the issuing CA's, which `cacerts` provides.

```bash
curl --fail --cacert ../ca/root-ca.crt https://localhost:8443/.well-known/est/cacerts | openssl base64 -d | openssl pkcs7 -inform DER -print_certs -out ca-chain.crt
cat agency.crt ca-chain.crt > agency-chain.crt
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
