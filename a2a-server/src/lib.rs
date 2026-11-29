//! A2A Server Library
//!
//! This library provides a generic, pluggable A2A RC 1.0 compliant JSON-RPC server
//! framework. Implement the `MessageHandler` trait to create your own agent backend.
//!
//! # Generic Server Example
//!
//! ```rust,ignore
//! use a2a_rs_server::{A2aServer, MessageHandler, HandlerResult, AuthContext, EchoHandler};
//! use a2a_rs_core::{AgentCard, Message, Task};
//! use async_trait::async_trait;
//!
//! // Use the built-in echo handler for demos
//! A2aServer::echo()
//!     .bind("0.0.0.0:8080")
//!     .run()
//!     .await?;
//!
//! // Customize the JSON-RPC endpoint path (defaults to /v1/rpc)
//! A2aServer::echo()
//!     .bind("0.0.0.0:5000")
//!     .rpc_path("/spec")
//!     .run()
//!     .await?;
//!
//! // Or implement your own handler
//! struct MyAgent { /* ... */ }
//!
//! #[async_trait]
//! impl MessageHandler for MyAgent {
//!     async fn handle_message(
//!         &self,
//!         message: Message,
//!         auth: Option<AuthContext>,
//!     ) -> HandlerResult<SendMessageResponse> {
//!         // Process message with your backend
//!         todo!()
//!     }
//!
//!     fn agent_card(&self, base_url: &str) -> AgentCard {
//!         // Return your agent's card
//!         todo!()
//!     }
//! }
//!
//! A2aServer::new(MyAgent { /* ... */ })
//!     .bind("0.0.0.0:8080")
//!     .auth_extractor(|headers| {
//!         // Extract auth from headers
//!         None
//!     })
//!     .run()
//!     .await?;
//! ```

mod handler;
mod rest;
mod server;
mod task_store;
mod webhook_delivery;
mod webhook_store;

// Re-export handler types
pub use handler::{
    AuthContext, AuthRejection, BoxedHandler, EchoHandler, HandlerError, HandlerResult,
    MessageHandler, RequestContext,
};

// Re-export server types
pub use server::{
    run_echo_server, run_server, A2aServer, AppState, AuthExtractor, AuthValidator, ServerConfig,
};

// Re-export task store
pub use task_store::TaskStore;

// Re-export webhook types
pub use webhook_delivery::{RetryConfig, WebhookDelivery, WebhookError};
pub use webhook_store::{StoredWebhookConfig, WebhookStore};
