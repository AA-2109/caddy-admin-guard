# Static binary in a scratch image: no shell, no libc, nothing to
# exploit beyond the guard itself.
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /caddy-admin-guard .

FROM scratch
COPY --from=build /caddy-admin-guard /caddy-admin-guard
# State dir for the generated TLS certificate; mount a volume here.
# Runs as nobody (65534); the volume must be writable by it.
ENV TLS_CERT=/state/guard-cert.pem TLS_KEY=/state/guard-key.pem
VOLUME ["/state"]
USER 65534:65534
EXPOSE 2020
ENTRYPOINT ["/caddy-admin-guard"]
