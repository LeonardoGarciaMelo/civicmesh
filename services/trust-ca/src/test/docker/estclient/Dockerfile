# GlobalSign's EST client: software CivicMesh did not write, to prove trust-ca follows RFC 7030 (EstInteroperabilityIT).
# It is published as source only. `go install` checks the download against Go's public checksum database.
FROM golang:1.27-trixie AS build
RUN go install github.com/globalsign/est/cmd/estclient@v1.0.7

FROM debian:trixie-slim
COPY --from=build /go/bin/estclient /usr/local/bin/estclient
USER nobody
# Kept running: the test executes one command after another in it.
CMD ["sleep", "infinity"]
