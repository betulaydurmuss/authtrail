BIN     := bin/authtrail
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint demo serve docker clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/authtrail

test:
	go test -race ./...

lint:
	golangci-lint run ./...

demo: build
	$(BIN) demo -seed 7 -end 2026-11-30T21:00:00Z -out testdata/demo.log

serve: build
	$(BIN) serve -demo

docker:
	docker build --build-arg VERSION=$(VERSION) -t authtrail:$(VERSION) .

clean:
	rm -rf bin dist
