GO       ?= go
GOFLAGS  ?= -trimpath -ldflags="-s -w"
BINDIR   ?= bin

.PHONY: all build server client test race keygen linux-amd64 linux-arm64 clean

all: build

build: server client

server:
	@mkdir -p $(BINDIR)
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o $(BINDIR)/qveil-server ./cmd/qveil-server

client:
	@mkdir -p $(BINDIR)
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o $(BINDIR)/qveil-client ./cmd/qveil-client

linux-amd64:
	@mkdir -p $(BINDIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o $(BINDIR)/qveil-server-linux-amd64 ./cmd/qveil-server
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o $(BINDIR)/qveil-client-linux-amd64 ./cmd/qveil-client

linux-arm64:
	@mkdir -p $(BINDIR)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o $(BINDIR)/qveil-server-linux-arm64 ./cmd/qveil-server
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o $(BINDIR)/qveil-client-linux-arm64 ./cmd/qveil-client

test:
	$(GO) test -v ./...

race:
	$(GO) test -race -v ./...

keygen: server
	./$(BINDIR)/qveil-server keygen --host YOUR_SERVER_IP --port 443 --sni www.cloudflare.com

clean:
	rm -rf $(BINDIR)
