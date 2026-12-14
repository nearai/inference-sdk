.PHONY: check test
check:
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)
	go run ./scripts/gen-inference-aliases.go -check
	go vet ./...
	go test -race ./...
	go test -tags=e2e ./e2e -run '^TestSelectedModels$$'

test:
	go test -race -cover ./...
