VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)
IMAGE   ?= lictor-server:local

.PHONY: build test vet check dist docker clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o lictor ./cmd/lictor

vet:
	go vet ./...

test:
	go test ./...

check: vet test
	sh test/bootstrap_test.sh

dist:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/lictor-linux-amd64 ./cmd/lictor
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/lictor-linux-arm64 ./cmd/lictor

docker: dist
	docker build -t $(IMAGE) .

clean:
	rm -rf dist lictor
