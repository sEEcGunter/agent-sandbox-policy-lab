.PHONY: test demo

ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

test:
	@cd $(ROOT) && python3 -m pytest

demo:
	@cd $(ROOT) && python3 labs/shell-policy/demo.py
