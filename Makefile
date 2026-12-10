# Offline verification entry points. None of these targets contacts live
# infrastructure, builds service artifacts or changes the host.
.DEFAULT_GOAL := help

PYTHON ?= python3
# Locally cached upstream-pinned base image; the root-mode run uses --network none.
ROOT_TEST_IMAGE ?= python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

.PHONY: help test test-root lint verify

help: ## Show available targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

test: ## Run fixture and static contract tests (unprivileged)
	cd tests && $(PYTHON) -m unittest discover -s . -v

test-root: ## Run root-only ownership tests in a disposable, network-less container
	docker run --rm --network none --pull never -e ETERNAL_ROOT_TESTS=1 -v "$(CURDIR):/src:ro" $(ROOT_TEST_IMAGE) \
	  sh -c 'cp -r /src /w && cd /w/tests && python3 -m unittest test_root_mode -v'

lint: ## Lint Python (ruff via uvx) and Markdown (markdownlint-cli2 via npx)
	uvx ruff check lib tests bin/eternalctl
	npx --yes markdownlint-cli2 "**/*.md"

verify: lint test test-root ## Run lint and all tests (lint tools may download if uncached)
