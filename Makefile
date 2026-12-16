.PHONY: build build-windows test vet check clean

BINARY := bin/aion-guard
WIN_BINARY := bin/aion-guard.exe

build:
	@mkdir -p bin
	go build -o $(BINARY) ./cmd/aion-guard

build-windows:
	@mkdir -p bin
	GOOS=windows GOARCH=amd64 go build -o $(WIN_BINARY) ./cmd/aion-guard

test:
	go test -race ./...

vet:
	go vet ./...

check: vet test build build-windows

clean:
	rm -rf bin
