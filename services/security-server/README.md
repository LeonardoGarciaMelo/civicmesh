# security-server — an agency's door to the others

Every agency runs one, with its own certificate. It accepts connections from other agencies' security servers and calls
them, over mutual TLS: each side proves who it is, and each asks trust-ca whether the other's certificate was revoked. If
there is no answer, the other side is refused. Why it works this way is in
[ADR-0017](../../docs/adr/0017-security-server-and-inter-agency-mtls.md).

| Endpoint | Port | Caller | Purpose |
|---|---|---|---|
| `GET /v1/identity` | 9443, mutual TLS | agency certificate | Which agency this is, and which one it recognised in the caller |
| `GET /actuator/health` | 9080, this machine only | anyone | Health probes |

| Variable | Meaning |
|---|---|
| `SECURITY_SERVER_CERTIFICATE` | The agency's certificate followed by the issuing CA's, PEM |
| `SECURITY_SERVER_PRIVATE_KEY` | Its private key, PEM (PKCS #8) |
| `SECURITY_SERVER_ROOT_CERTIFICATE` | The CivicMesh root CA certificate |
| `SECURITY_SERVER_PEERS` | Other agencies' addresses, comma-separated. Optional |
| `SECURITY_SERVER_PORT`, `SECURITY_SERVER_MANAGEMENT_PORT` | 9443 and 9080 by default |

## Two agencies on one machine

**1. Names.** The agencies' addresses do not exist in DNS. Point them at this machine by adding a line to `/etc/hosts`:

```
127.0.0.1 traffic-department.agencies.civicmesh.test civil-registry.agencies.civicmesh.test pki.civicmesh.test
```

**2. Certificates.** Enroll both agencies as shown in the [trust-ca README](../trust-ca/README.md#onboarding-an-agency-with-curl),
each in its own folder, `~/.civicmesh/traffic-department` and `~/.civicmesh/civil-registry`. The steps leave
`agency.key` and `agency-chain.crt` in each. Certificates last 24 hours.

**3. Revocation.** The certificates say that it is checked at `http://pki.civicmesh.test`, port 80, but trust-ca listens on
8080. While you try this out, pass one on to the other in a separate terminal (Ctrl+C ends it and leaves nothing behind):

```bash
docker run --rm --network host alpine/socat TCP-LISTEN:80,bind=127.0.0.1,fork,reuseaddr TCP:127.0.0.1:8080
```

trust-ca must also publish the root CA's revocation list: set `TRUST_CA_ROOT_CRL` as described in the
[key ceremony](../../tools/ca-cli/README.md). To see that both answer:

```bash
curl -s http://pki.civicmesh.test/crl/root-ca.crl | openssl crl -inform DER -noout -issuer -nextupdate
```

**4. Start them,** each in its own terminal, from the repository root:

```bash
./mvnw -pl services/security-server -am package -DskipTests
```

```bash
export SECURITY_SERVER_CERTIFICATE=~/.civicmesh/traffic-department/agency-chain.crt
export SECURITY_SERVER_PRIVATE_KEY=~/.civicmesh/traffic-department/agency.key
export SECURITY_SERVER_ROOT_CERTIFICATE=~/.civicmesh/ca/root-ca.crt
export SECURITY_SERVER_PEERS=https://civil-registry.agencies.civicmesh.test:9444
java -jar services/security-server/target/security-server-0.1.0-SNAPSHOT.jar
```

```bash
export SECURITY_SERVER_CERTIFICATE=~/.civicmesh/civil-registry/agency-chain.crt
export SECURITY_SERVER_PRIVATE_KEY=~/.civicmesh/civil-registry/agency.key
export SECURITY_SERVER_ROOT_CERTIFICATE=~/.civicmesh/ca/root-ca.crt
export SECURITY_SERVER_PEERS=https://traffic-department.agencies.civicmesh.test:9443
export SECURITY_SERVER_PORT=9444 SECURITY_SERVER_MANAGEMENT_PORT=9081
java -jar services/security-server/target/security-server-0.1.0-SNAPSHOT.jar
```

Within a minute both log `Connected to agency ...: each side verified the other`. To ask by hand, as the civil registry:

```bash
cd ~/.civicmesh
curl --cacert ca/root-ca.crt --cert civil-registry/agency-chain.crt --key civil-registry/agency.key https://traffic-department.agencies.civicmesh.test:9443/v1/identity
```

Now [revoke](../trust-ca/README.md#revoking) the civil registry's certificate and ask again: the answer is `401`, and the
traffic department's log says `REVOKED`.
