# Changelog

All notable changes to the A2A Rust libraries will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Nothing yet

### Changed
- Nothing yet

### Fixed
- Nothing yet

---

## [1.2.0] - 2026-11-29

`a2a-rs-core` without the standard library. Everything is additive: with
the default features every crate compiles and behaves as before.

### Added

#### a2a-rs-core
- **`no_std` + `alloc`.** A new default feature, `std`. With
  `default-features = false` the crate builds for targets without the
  standard library (checked in CI on `aarch64-unknown-none`), with the same
  types and wire format.
- `a2a_rs_core::Map<K, V>`: the type of the protocol's string-keyed maps
  (`AgentCard::security_schemes`, the OAuth flows' `scopes`,
  `SecurityRequirement::schemes`). It is `std::collections::HashMap` with
  `std` (so the fields have exactly the type they had) and
  `alloc::collections::BTreeMap` without it.

### Changed

#### a2a-rs-core
- Without `std`, `new_message`, `completed_task_with_text` and
  `now_iso8601` are not available (they need a random source or a clock);
  the embedder mints its own ids and timestamps. With `std` nothing
  changes.
- `serde`, `serde_json`, `uuid` and `chrono` are used with
  `default-features = false`; the `std` feature turns their standard
  library (and `uuid`'s `v4`, `chrono`'s `clock`) back on.

---

## [1.1.0] - 2026-11-29

Features for embedding the server and client in a larger application.
Everything is additive: existing handlers, builders and clients compile
and behave as before.

### Added

#### a2a-rs-server
- `A2aServer::auth_validator(F)` — an async authentication check that can
  refuse a request. `Err(AuthRejection)` answers with its status (normally
  `401` with `WWW-Authenticate: Bearer`, or e.g. `429`) before the request
  is parsed, on JSON-RPC, REST and the POST fallback paths. The agent card
  and `/health` stay public. Takes precedence over `auth_extractor`.
- **Per-user task isolation.** Tasks are owned by the `AuthContext::user_id`
  that created them. GetTask, ListTasks, CancelTask, SubscribeToTask, push
  notification configs and follow-up messages (`message.taskId`) only see
  the caller's own tasks; another user's task reads as "task not found".
  Tasks created without authentication have no owner and stay visible to
  everyone, as before. New `TaskStore` methods: `set_owner`, `owner`,
  `is_visible_to`, `get_for`, `list_filtered_for`, `insert_unless_terminal`.
- `MessageHandler::handle_message_with_context(message, auth, RequestContext)`
  — the server now calls this; the default forwards to `handle_message`.
  `RequestContext` says whether the request streams and carries its
  `configuration` and `metadata`, the event channel and the task store
  (`store_task` keeps the caller as owner).
- `MessageHandler::load_task` / `cancel_task_as` — optional, for handlers
  that keep tasks themselves (for example in a database, across restarts).
  `load_task` is asked first and is authoritative; `cancel_task_as` gets
  the caller's `AuthContext`.
- `A2aServer::request_timeout(Duration)` — the per-request timeout was a
  fixed 30 s, too short for a blocking SendMessage to a slow agent.
- `A2aServer::public_url(&str)` — the external base URL, used for the
  card's default interface URLs and passed to `agent_card`. With it, one
  application can nest several agents (`Router::nest("/agents/<name>", …)`),
  each with a correct card.
- Cargo features `native-tls` (default, unchanged behaviour) and
  `rustls-tls` (no OpenSSL; for cross-builds). Use
  `default-features = false, features = ["rustls-tls"]`.

#### a2a-rs-client
- `TokenProvider` trait and `A2aClient::with_token_provider` — supplies the
  bearer token for every request not given an explicit `session_token`; on
  `401` the client calls `invalidate()` and retries once with a fresh
  token. `StaticToken` is a fixed-token provider.
- `A2aClient::with_max_response_bytes(n)` — refuses response bodies and
  single SSE events larger than `n` bytes (for agents you do not control).
- `A2aClient::fetch_agent_card_from(url)` — fetch a card from an explicit
  URL.
- Cargo features `native-tls` (default) and `rustls-tls`, as for the server.

### Fixed

#### a2a-rs-server
- Events a handler sent while handling SendStreamingMessage (before it
  returned its first task) were lost: the server subscribed to its event
  channel only after the handler returned. It now subscribes first, for
  streaming and for blocking SendMessage, and SubscribeToTask subscribes
  before taking its snapshot.
- SendStreamingMessage sent the first task twice: once as the stream's
  opening event and again when its own broadcast of that snapshot came
  back through the event channel. Found by interop testing with the
  Python SDK.
- The server's copy of a handler's first (working) answer no longer
  overwrites a terminal copy the handler already stored.
- Push notification config get/list/delete now check that the task exists
  and belongs to the caller.

---

## [1.0.26] - 2026-04-18

### Added

#### a2a-rs-core
- `AgentCard::rest_endpoint()` — returns the HTTP+JSON interface URL from the agent card
- `AgentCard::endpoint_for(binding)` — generic, case-insensitive lookup for any protocol binding

#### a2a-cli (workspace-only, `publish = false`)
- New sample CLI built on `a2a-rs-client`: `card`, `send`, `stream`, `task {get,list,cancel,subscribe}`, `push add`, and a `smoke` subcommand that runs a JSON-RPC + REST endpoint matrix against a running server
- Global flags: `--base-url`, `--binding jsonrpc|rest`, `--bearer-token`, repeatable `--header NAME:VALUE`, `--json`, `-v`/`-vv`

### Fixed

#### a2a-rs-client
- REST transport (`Transport::Rest`) now selects the HTTP+JSON endpoint from the agent card instead of falling back to the JSON-RPC URL. Previously, REST requests were sent to the JSON-RPC endpoint and parsed as JSON-RPC by the server, producing a confusing `unknown variant "jsonrpc"` decode error. A clean error is now returned when the card does not advertise an HTTP+JSON interface.

---

## [1.0.4] - 2026-03-21

### Added

#### a2a-rs-core
- `Task.kind` field — always `"task"` (with serde default)
- `TaskStatusUpdateEvent.kind` field — always `"status-update"`
- `TaskStatusUpdateEvent.is_final` field (serializes as `"final"`) — signals last event in stream
- `TaskArtifactUpdateEvent.kind` field — always `"artifact-update"`
- `StreamingMessageResult` — untagged enum (`Task | Message | TaskStatusUpdateEvent | TaskArtifactUpdateEvent`) for SSE wire format

#### a2a-rs-server
- `message/stream` method — returns SSE directly from `/v1/rpc` endpoint
- SSE events wrapped in JSON-RPC response envelopes matching the A2A reference SDK
- `handle_rpc` returns `axum::response::Response` to support both JSON and SSE responses

#### a2a-rs-client
- `send_message_streaming()` — POSTs `message/stream` JSON-RPC request, returns `Pin<Box<dyn Stream<Item = Result<StreamingMessageResult>>>>`
- SSE line parser over reqwest byte stream
- New dependencies: `futures-core`, `async-stream`, `tokio-stream`

### Changed
- Streaming method renamed from `message/sendStreaming` to `message/stream`
- Removed separate `/v1/message/stream` endpoint — streaming is handled on `/v1/rpc`
- Removed two-step URL redirect for streaming

---

## [1.0.3] - 2026-03-21

### Changed

#### a2a-rs-core
- **Breaking**: `Role` serialization — `"ROLE_USER"` → `"user"`, `"ROLE_AGENT"` → `"agent"`
- **Breaking**: `TaskState` serialization — `"TASK_STATE_WORKING"` → `"working"`, `"TASK_STATE_INPUT_REQUIRED"` → `"input-required"`, etc.
- Added `Message.kind` field — always `"message"` (with serde default)

These values match the A2A JSON wire format spec and the Python reference SDK.

---

## [1.0.2] - 2026-03-21

### Changed

#### a2a-rs-core
- **Breaking**: `Part` converted from flat struct to internally-tagged enum with `kind` discriminator
  - `Part::Text` (`"kind": "text"`) — text content
  - `Part::File` (`"kind": "file"`) — file bytes or URI via `FileContent` struct
  - `Part::Data` (`"kind": "data"`) — structured JSON data
- Added `FileContent` struct with `bytes`, `uri`, `name`, `mime_type` fields
- Added `Part::as_text()` accessor method
- Renamed constructors: `Part::url()` → `Part::file_uri()`, `Part::raw()` → `Part::file_bytes()`
- `Part::data()` no longer takes a `media_type` parameter
- Added `SendMessageResult` — untagged enum for wire format (Task or Message directly in JSON-RPC result field)

#### a2a-rs-server
- Server serializes Task/Message directly into JSON-RPC result field (no `{"task": {...}}` wrapper)

#### a2a-rs-client
- `send_message()` returns `SendMessageResult` (was `SendMessageResponse`)

---

## [1.0.0] - 2025-01-15

### Changed

This is a major release aligning all types with the **A2A RC 1.0 proto spec**.

#### a2a-rs-core
- **Breaking**: `PROTOCOL_VERSION` updated from `"0.3.0"` to `"1.0"`
- **Breaking**: `AgentCard` — `description` is now required `String` (was `Option<String>`)
- **Breaking**: `AgentCard` — removed `endpoint`, `url`, `preferred_transport`, `additional_interfaces` fields. Endpoints are now in `supported_interfaces: Vec<AgentInterface>`
- **Breaking**: `AgentCard` — `security_schemes` is now `HashMap<String, SecurityScheme>` (was `Vec<SecurityScheme>`)
- **Breaking**: `AgentCard` — `security` renamed to `security_requirements`
- **Breaking**: `AgentInterface` — `transport` renamed to `protocol_binding`, added `protocol_version` and `tenant` fields
- **Breaking**: `AgentProvider` — `name` renamed to `organization`, `url` is now required `String`, removed `email`
- **Breaking**: `SecurityScheme` — changed from internally tagged to externally tagged enum with wrapper structs
- **Breaking**: `OAuthFlows` — changed from struct with optional fields to externally tagged enum
- **Breaking**: `SecurityRequirement` — replaced `scheme_name`/`scopes` with `schemes: HashMap<String, StringList>`
- **Breaking**: `Part` — changed from tagged enum to flat struct with optional fields
- **Breaking**: `StreamEvent` renamed to `StreamResponse`
- **Breaking**: `TaskStatusUpdateEvent` — added required `context_id`, `metadata`; removed `timestamp`
- **Breaking**: `TaskArtifactUpdateEvent` — added required `context_id`, `append`, `last_chunk`, `metadata`
- **Breaking**: Request param types renamed
- **Breaking**: Task IDs are now direct UUIDs (no `tasks/` prefix)

#### a2a-rs-server
- Updated all handlers for RC 1.0 type changes
- `MessageHandler::handle_message` now returns `HandlerResult<SendMessageResponse>`

#### a2a-rs-client
- Updated for renamed request types and direct ID fields

---

## [0.1.0] - 2024-01-15

### Added
- Initial release with A2A 0.3.0 specification support
- `a2a-rs-core`: Complete type definitions, JSON-RPC types, helper functions
- `a2a-rs-server`: `MessageHandler` trait, `A2aServer` builder, `TaskStore`, `EchoHandler`
- `a2a-rs-client`: `A2aClient` with agent card caching, polling, OAuth PKCE support

---

## Links

- [A2A Protocol Specification](https://github.com/google/A2A)
- [Documentation](docs/)
- [Contributing](CONTRIBUTING.md)

[Unreleased]: ../../compare/v1.0.4...HEAD
[1.0.4]: ../../compare/v1.0.3...v1.0.4
[1.0.3]: ../../compare/v1.0.2...v1.0.3
[1.0.2]: ../../compare/v1.0.0...v1.0.2
[1.0.0]: ../../compare/v0.1.0...v1.0.0
[0.1.0]: ../../releases/tag/v0.1.0
