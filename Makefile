.PHONY: generate test verify integration lint lint-bin
generate:
	controller-gen object:headerFile=/dev/null paths=./api/...
	controller-gen crd paths=./api/... output:crd:artifacts:config=config/crd/bases
	cp config/crd/bases/*.yaml charts/forgejo-operator/crds/

test:
	go test ./...

verify: generate test
	go vet ./...
	helm lint charts/forgejo-operator
	helm template forgejo-operator charts/forgejo-operator >/dev/null
	python3 charts/forgejo-operator/rollout_test.py

# Needs FORGEJO_BIN: the forgejo binary to run a throwaway instance from. The locked
# nixpkgs carries 15.0.5: nix build --inputs-from . nixpkgs#forgejo-lts
integration:
	go test ./internal/controller/ -run TestIntegration -count=1 -v

# Lint gate: only code changed since the branch left the default branch (the
# merge-base, not its tip) must be clean (.golangci.yml). Old findings are fixed when their lines are touched.
LINT_BASE ?= origin/main
bin/golangci-lint-custom: .custom-gcl.yml .golangci.yml
	CGO_ENABLED=0 golangci-lint custom

lint-bin: bin/golangci-lint-custom

lint: bin/golangci-lint-custom
	CGO_ENABLED=0 ./bin/golangci-lint-custom run --new-from-rev=$$(git merge-base HEAD $(LINT_BASE) 2>/dev/null || echo $(LINT_BASE)) ./...
