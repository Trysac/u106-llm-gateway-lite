# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `llm_gateway_lite.openai_compatible.OpenAICompatibleProvider` for OpenAI-compatible HTTP endpoints, tested against a local HTTP server. No adapters for other API shapes; no streaming.
- Implement minimal WSGI LLM gateway with hashed virtual keys, rate limiting, and provider routing.
- Initial project structure from the factory utility template.
