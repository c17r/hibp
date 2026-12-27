BINARY := hibp
DIST := dist

.PHONY: build build-dev check lint test clean

build:
	blood build hibp.main --release -o $(BINARY)

build-dev:
	blood build hibp.main --dev -o $(BINARY)

check:
	blood check

lint:
	blood lint

test:
	blood test

clean:
	rm -rf $(BINARY) $(DIST)
