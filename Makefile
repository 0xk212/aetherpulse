# AetherPulse — developer tasks
#
# Usage:
#   make install     install the package in editable mode
#   make dev         install development dependencies
#   make test        run the test suite
#   make lint        run ruff
#   make format      format the code
#   make coverage    run tests with coverage
#   make build       build sdist and wheel
#   make check       lint + test + build
#   make clean       remove build artefacts

PYTHON ?= python3
PIP ?= $(PYTHON) -m pip

.PHONY: help install dev test lint format coverage build check clean

help:
	@printf '%s\n' \
		'make install    install AetherPulse in editable mode' \
		'make dev        install development dependencies' \
		'make test       run the test suite' \
		'make lint       run ruff' \
		'make format     format with ruff' \
		'make coverage   run tests with coverage' \
		'make build      build sdist and wheel' \
		'make check      lint + test + build' \
		'make clean      remove build artefacts'

install:
	$(PIP) install -e .

dev:
	$(PIP) install -e ".[dev]"

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check aetherpulse tests

format:
	$(PYTHON) -m ruff format aetherpulse tests
	$(PYTHON) -m ruff check --fix aetherpulse tests

coverage:
	$(PYTHON) -m pytest --cov=aetherpulse --cov-report=term-missing

build:
	$(PYTHON) -m build

check: lint test build

clean:
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache .coverage htmlcov
	find . -type d -name '__pycache__' -prune -exec rm -rf {} +
	find . -type f -name '*.py[cod]' -delete
