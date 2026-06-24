GO ?= go
BINARY ?= rootwatch

.PHONY: test build replay metrics clean

test:
	$(GO) test ./...

build:
	$(GO) build -o bin/$(BINARY) ./cmd/rootwatch

replay:
	$(GO) run ./cmd/rootwatch replay --events examples/events.ndjson --rules examples/rules.json

metrics:
	$(GO) run ./cmd/rootwatch metrics --events examples/events.ndjson --rules examples/rules.json

clean:
	rm -rf bin report.json report.html report.txt

