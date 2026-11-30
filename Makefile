APP_NAME := k666s
VERSION  := $(shell git describe --tags --always --dirty 2>/dev/null || echo "v0.1.0-dev")
LDFLAGS  := -s -w -X main.version=$(VERSION)

.PHONY: all build test vet install clean run

all: build

build:
	@mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/$(APP_NAME) ./cmd/k666s

install:
	go install -ldflags "$(LDFLAGS)" ./cmd/k666s

test:
	go test -v -race ./...

vet:
	go vet ./...

clean:
	rm -rf bin/

run: build
	./bin/$(APP_NAME)
