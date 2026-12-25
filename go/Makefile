.PHONY: check fmt fmt-check lint test check-e2e

check: fmt-check lint test check-e2e

fmt:
	go fmt ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)

lint:
	go vet ./...

test:
	go test -race -cover ./...

check-e2e:
	go test -tags=e2e ./e2e -run '^Test(SelectedModels|ReceiptRetry)$$'
