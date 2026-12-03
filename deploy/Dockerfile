# Stage 1: Static zero-CGO Go 1.24+ build (zero external module downloads required!)
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/qveil-server ./cmd/qveil-server \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/qveil-client ./cmd/qveil-client

# Stage 2: Minimal distroless static image (<8 MB, non-root capable)
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/qveil-server /usr/local/bin/qveil-server
COPY --from=builder /out/qveil-client /usr/local/bin/qveil-client
EXPOSE 443/udp 1080/tcp
ENTRYPOINT ["/usr/local/bin/qveil-server"]
CMD ["-c", "/etc/qveil/server.jsonc"]
