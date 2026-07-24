# Build the wisp-agent, panel included. `make build` runs the frontend build
# then the Go build so the binary embeds a fresh web/dist via //go:embed.

.PHONY: build panel binary vet test clean

# Full build: control panel (web/dist) then the embedding binary.
build:
	sh scripts/build.sh

# Just the browser control panel (Vite/React → web/dist).
panel:
	npm --prefix web ci
	npm --prefix web run build

# Just the Go binary (embeds whatever is currently in web/dist).
binary:
	go build ./...

vet:
	go vet ./...

test:
	go test ./...

clean:
	rm -rf web/dist web/node_modules
