export GOFLAGS := -mod=vendor
export GOPROXY := off
export CGO_ENABLED := 1

build:
	go build -trimpath -o bin/tls-observer ./cmd/tls-observer
test:
	go vet ./cmd/... ./internal/...
	go test -count=1 ./cmd/... ./internal/...
.PHONY: build test
