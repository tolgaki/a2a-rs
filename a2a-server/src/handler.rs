//! Message handler trait for pluggable backends
//!
//! This module defines the core abstraction for implementing A2A agent backends.
//! Implement the `MessageHandler` trait to create your own agent backend.

use a2a_rs_core::{
    AgentCard, Message, SendMessageConfiguration, SendMessageResponse, StreamResponse, Task,
};
use async_trait::async_trait;
use std::sync::Arc;
use tokio::sync::broadcast;

use crate::task_store::TaskStore;

/// Result type for handler operations
pub type HandlerResult<T> = Result<T, HandlerError>;

/// Error type for handler operations
#[derive(Debug, thiserror::Error)]
pub enum HandlerError {
    #[error("Processing failed: {message}")]
    ProcessingFailed {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    #[error("Backend unavailable: {message}")]
    BackendUnavailable {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    #[error("Authentication required: {0}")]
    AuthRequired(String),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Internal error: {0}")]
    Internal(#[from] anyhow::Error),
}

impl HandlerError {
    pub fn processing_failed(msg: impl Into<String>) -> Self {
        Self::ProcessingFailed {
            message: msg.into(),
            source: None,
        }
    }

    pub fn processing_failed_with<E>(msg: impl Into<String>, source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::ProcessingFailed {
            message: msg.into(),
            source: Some(Box::new(source)),
        }
    }

    pub fn backend_unavailable(msg: impl Into<String>) -> Self {
        Self::BackendUnavailable {
            message: msg.into(),
            source: None,
        }
    }

    pub fn backend_unavailable_with<E>(msg: impl Into<String>, source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::BackendUnavailable {
            message: msg.into(),
            source: Some(Box::new(source)),
        }
    }
}

/// Authentication context passed to handlers
#[derive(Clone, Debug)]
pub struct AuthContext {
    pub user_id: String,
    pub access_token: String,
    pub metadata: Option<serde_json::Value>,
}

/// Why an [`crate::A2aServer::auth_validator`] refused a request.
///
/// The server answers with `status` (normally `401 Unauthorized`) and a JSON
/// body `{"error": {"code": <status>, "message": <message>}}`. A
/// `www_authenticate` value is sent as the `WWW-Authenticate` header.
#[derive(Clone, Debug)]
pub struct AuthRejection {
    /// HTTP status to answer with.
    pub status: axum::http::StatusCode,
    /// Human-readable reason (do not include secrets).
    pub message: String,
    /// Optional `WWW-Authenticate` header value, e.g. `Bearer`.
    pub www_authenticate: Option<String>,
}

impl AuthRejection {
    /// `401 Unauthorized` with `WWW-Authenticate: Bearer`.
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: axum::http::StatusCode::UNAUTHORIZED,
            message: message.into(),
            www_authenticate: Some("Bearer".to_string()),
        }
    }

    /// Any other status (for example `429 Too Many Requests`).
    pub fn with_status(status: axum::http::StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            www_authenticate: None,
        }
    }
}

/// What the server knows about a SendMessage / SendStreamingMessage request
/// beyond the message itself. Passed to
/// [`MessageHandler::handle_message_with_context`].
///
/// The server subscribes to its event channel *before* calling the
/// handler, so events a handler sends through [`RequestContext::events`]
/// right away (even before it returns) reach a streaming client in order.
#[derive(Clone)]
#[non_exhaustive]
pub struct RequestContext {
    /// `true` for SendStreamingMessage (the client is waiting for events).
    pub streaming: bool,
    /// The request's `configuration`, if any.
    pub configuration: Option<SendMessageConfiguration>,
    /// The request's `metadata`, if any.
    pub metadata: Option<serde_json::Value>,
    events: broadcast::Sender<StreamResponse>,
    task_store: TaskStore,
    owner: Option<String>,
}

impl RequestContext {
    pub(crate) fn new(
        streaming: bool,
        configuration: Option<SendMessageConfiguration>,
        metadata: Option<serde_json::Value>,
        events: broadcast::Sender<StreamResponse>,
        task_store: TaskStore,
        owner: Option<String>,
    ) -> Self {
        Self {
            streaming,
            configuration,
            metadata,
            events,
            task_store,
            owner,
        }
    }

    /// The server's event channel: send task, status and artifact events
    /// here (streaming clients, subscribers and webhooks receive them).
    pub fn events(&self) -> broadcast::Sender<StreamResponse> {
        self.events.clone()
    }

    /// The server's task store.
    pub fn task_store(&self) -> TaskStore {
        self.task_store.clone()
    }

    /// Store `task` as owned by the authenticated caller of this request
    /// (if any), replacing an earlier copy. Use this for updates a handler
    /// makes after it has returned, so ownership is never lost.
    pub async fn store_task(&self, task: Task) {
        if let Some(owner) = &self.owner {
            self.task_store.set_owner(&task.id, owner).await;
        }
        self.task_store.insert(task).await;
    }
}

/// Trait for implementing A2A message handlers
///
/// Returns `SendMessageResponse` which can be either a Task or a direct Message.
#[async_trait]
pub trait MessageHandler: Send + Sync {
    /// Process an incoming A2A message and return a Task or Message
    async fn handle_message(
        &self,
        message: Message,
        auth: Option<AuthContext>,
    ) -> HandlerResult<SendMessageResponse>;

    /// Like [`MessageHandler::handle_message`], with the rest of the
    /// request. The server calls this method; the default forwards to
    /// `handle_message`, so existing handlers keep working.
    async fn handle_message_with_context(
        &self,
        message: Message,
        auth: Option<AuthContext>,
        context: RequestContext,
    ) -> HandlerResult<SendMessageResponse> {
        let _ = context;
        self.handle_message(message, auth).await
    }

    /// Return the agent card for this handler
    fn agent_card(&self, base_url: &str) -> AgentCard;

    /// Optional: Handle task cancellation
    async fn cancel_task(&self, _task_id: &str) -> HandlerResult<()> {
        Ok(())
    }

    /// Optional: tasks the handler keeps itself (for example in a
    /// database, so they survive restarts). The server asks the handler
    /// first for GetTask, CancelTask, SubscribeToTask, push configs and
    /// follow-up messages; `Some` is authoritative, `None` falls back to
    /// the server's task store. The handler must only return tasks that
    /// `auth` may see.
    async fn load_task(&self, _task_id: &str, _auth: Option<&AuthContext>) -> Option<Task> {
        None
    }

    /// Optional: cancel a task returned by [`MessageHandler::load_task`]
    /// (or stored by the server) on behalf of `auth`. Defaults to
    /// [`MessageHandler::cancel_task`].
    async fn cancel_task_as(
        &self,
        task_id: &str,
        _auth: Option<&AuthContext>,
    ) -> HandlerResult<()> {
        self.cancel_task(task_id).await
    }

    /// Optional: Check if handler supports streaming
    fn supports_streaming(&self) -> bool {
        false
    }

    /// Optional: Return an extended agent card for authenticated requests
    async fn extended_agent_card(&self, _base_url: &str, _auth: &AuthContext) -> Option<AgentCard> {
        None
    }

    /// Optional: Delay before the server auto-completes a non-terminal task.
    ///
    /// When a handler returns a task in a non-terminal state (e.g. Working),
    /// the server can optionally schedule a background transition to the
    /// terminal state after this delay. Return `None` (the default) to
    /// disable auto-completion — the handler is fully responsible for
    /// completing tasks via the event channel.
    fn auto_complete_delay(&self) -> Option<std::time::Duration> {
        None
    }
}

/// A simple echo handler for testing and demos
pub struct EchoHandler {
    pub prefix: String,
    pub agent_name: String,
}

impl Default for EchoHandler {
    fn default() -> Self {
        Self {
            prefix: "echo:".to_string(),
            agent_name: "Echo Agent".to_string(),
        }
    }
}

#[async_trait]
impl MessageHandler for EchoHandler {
    async fn handle_message(
        &self,
        message: Message,
        _auth: Option<AuthContext>,
    ) -> HandlerResult<SendMessageResponse> {
        use a2a_rs_core::{now_iso8601, Part, Role, TaskState, TaskStatus};
        use uuid::Uuid;

        let text = message
            .parts
            .iter()
            .filter_map(|p| p.as_text())
            .collect::<Vec<_>>()
            .join("\n");

        let task_id = Uuid::new_v4().to_string();
        let context_id = message
            .context_id
            .clone()
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let response = Message {
            kind: "message".to_string(),
            message_id: Uuid::new_v4().to_string(),
            context_id: message.context_id.clone(),
            task_id: None,
            role: Role::Agent,
            parts: vec![Part::text(format!("{} {}", self.prefix, text))],
            metadata: None,
            extensions: vec![],
            reference_task_ids: None,
        };

        Ok(SendMessageResponse::Task(Task {
            kind: "task".to_string(),
            id: task_id,
            context_id,
            status: TaskStatus {
                state: TaskState::Working,
                message: None,
                timestamp: Some(now_iso8601()),
            },
            history: Some(vec![message, response]),
            artifacts: None,
            metadata: None,
        }))
    }

    fn agent_card(&self, _base_url: &str) -> AgentCard {
        use a2a_rs_core::{
            AgentCapabilities, AgentInterface, AgentProvider, AgentSkill, PROTOCOL_VERSION,
        };

        AgentCard {
            name: self.agent_name.clone(),
            description: "Echo agent — reflects input, auto-completes after a short delay"
                .to_string(),
            supported_interfaces: vec![AgentInterface {
                // Leave URL empty — the server fills it in based on
                // bind address + configured rpc_path. Custom handlers
                // that know their public URL should set it explicitly.
                url: String::new(),
                protocol_binding: "JSONRPC".to_string(),
                protocol_version: PROTOCOL_VERSION.to_string(),
                tenant: None,
            }],
            provider: Some(AgentProvider {
                organization: "A2A Demo".to_string(),
                url: "https://github.com/a2a-protocol".to_string(),
            }),
            version: PROTOCOL_VERSION.to_string(),
            documentation_url: None,
            capabilities: AgentCapabilities {
                streaming: Some(false),
                push_notifications: Some(false),
                extended_agent_card: Some(false),
                ..Default::default()
            },
            security_schemes: Default::default(),
            security_requirements: vec![],
            default_input_modes: vec!["text/plain".to_string()],
            default_output_modes: vec!["text/plain".to_string()],
            skills: vec![AgentSkill {
                id: "echo".to_string(),
                name: "Echo".to_string(),
                description: "Echoes back the user's message".to_string(),
                tags: vec!["demo".to_string(), "echo".to_string()],
                examples: vec![],
                input_modes: vec![],
                output_modes: vec![],
                security_requirements: vec![],
            }],
            signatures: vec![],
            icon_url: None,
        }
    }

    fn auto_complete_delay(&self) -> Option<std::time::Duration> {
        Some(std::time::Duration::from_secs(2))
    }
}

/// Type alias for a boxed handler
pub type BoxedHandler = Arc<dyn MessageHandler>;
