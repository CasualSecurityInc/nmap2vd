BINARY := nmap2vd
PKG := .
VERSION ?= dev
DIST_DIR := dist

.PHONY: build test lint dist clean

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/$(BINARY) $(PKG)

test:
	go test ./...

lint:
	go vet ./...

dist: clean
	mkdir -p $(DIST_DIR)
	GOOS=linux GOARCH=amd64 go build -ldflags "-X main.version=$(VERSION)" -o $(DIST_DIR)/$(BINARY)-linux-amd64 $(PKG)
	GOOS=linux GOARCH=arm64 go build -ldflags "-X main.version=$(VERSION)" -o $(DIST_DIR)/$(BINARY)-linux-arm64 $(PKG)
	GOOS=darwin GOARCH=amd64 go build -ldflags "-X main.version=$(VERSION)" -o $(DIST_DIR)/$(BINARY)-darwin-amd64 $(PKG)
	GOOS=darwin GOARCH=arm64 go build -ldflags "-X main.version=$(VERSION)" -o $(DIST_DIR)/$(BINARY)-darwin-arm64 $(PKG)
	GOOS=windows GOARCH=amd64 go build -ldflags "-X main.version=$(VERSION)" -o $(DIST_DIR)/$(BINARY)-windows-amd64.exe $(PKG)
	cd $(DIST_DIR) && shasum -a 256 * > checksums.txt

clean:
	rm -rf bin $(DIST_DIR)
