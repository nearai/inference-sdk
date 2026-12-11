.PHONY: check test
check:
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)
	go run ./scripts/gen-request-aliases.go -check
	go vet ./...
	go test -race ./...
	go test -tags=e2e ./e2e -run '^Test(SelectedModels|ReceiptRetry)$$'

test:
	go test -race -cover ./...
