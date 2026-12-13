# Static binary in a scratch image: no shell, no libc, nothing to
# exploit beyond the guard itself.
FROM golang:1.27-alpine AS build
ARG VERSION=0.1.0
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /caddy-admin-guard . \
 && mkdir -p /state && chown 65534:65534 /state

FROM scratch
COPY --from=build /caddy-admin-guard /caddy-admin-guard
# State dir for the generated TLS certificate; mount a volume
# here. Pre-created and owned by the runtime user (nobody,
# 65534) so a fresh named volume inherits writable ownership —
# otherwise the volume mountpoint is root-owned and the guard
# cannot write its certificate.
COPY --from=build --chown=65534:65534 /state /state
ENV TLS_CERT=/state/guard-cert.pem TLS_KEY=/state/guard-key.pem
VOLUME ["/state"]
USER 65534:65534
EXPOSE 2020
ENTRYPOINT ["/caddy-admin-guard"]
