//! Tests for embedding the server in a larger application: async
//! authentication that refuses requests, per-user task isolation, nesting
//! several agents under path prefixes, handler-owned tasks, events sent by
//! a handler before it returns, and the client's token provider and
//! response size cap.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use a2a_rs_client::{A2aClient, ClientConfig, TokenProvider};
use a2a_rs_core::{
    now_iso8601, AgentCapabilities, AgentCard, AgentInterface, Artifact, Message, Part, Role,
    SendMessageResponse, SendMessageResult, StreamResponse, StreamingMessageResult, Task,
    TaskArtifactUpdateEvent, TaskState, TaskStatus, TaskStatusUpdateEvent, PROTOCOL_VERSION,
};
use a2a_rs_server::{
    A2aServer, AuthContext, AuthRejection, EchoHandler, HandlerResult, MessageHandler,
    RequestContext,
};
use async_trait::async_trait;
use axum::http::{HeaderMap, StatusCode};
use tokio_stream::StreamExt;

fn user_message(text: &str) -> Message {
    Message {
        kind: "message".to_string(),
        message_id: uuid::Uuid::new_v4().to_string(),
        role: Role::User,
        parts: vec![Part::text(text)],
        context_id: None,
        task_id: None,
        extensions: vec![],
        reference_task_ids: None,
        metadata: None,
    }
}

/// Accepts `Bearer alice` and `Bearer bob`; refuses everything else.
async fn validate(headers: HeaderMap) -> Result<AuthContext, AuthRejection> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| AuthRejection::unauthorized("missing bearer token"))?;
    match token {
        "alice" | "bob" => Ok(AuthContext {
            user_id: token.to_string(),
            access_token: token.to_string(),
            metadata: None,
        }),
        "slow-down" => Err(AuthRejection::with_status(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limited",
        )),
        _ => Err(AuthRejection::unauthorized("bad token")),
    }
}

/// Serve the server built by `build` on a free port, with its public URL
/// set to that port; returns the base URL.
async fn serve(build: impl FnOnce() -> A2aServer) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = build().public_url(&base).build_router();
    tokio::spawn(async move { axum::serve(listener, router).await });
    base
}

fn client_for(base: &str, token: &str) -> A2aClient {
    A2aClient::new(ClientConfig {
        server_url: base.to_string(),
        ..Default::default()
    })
    .unwrap()
    .with_token_provider(Arc::new(a2a_rs_client::StaticToken(token.to_string())))
}

fn task_of(r: SendMessageResult) -> Task {
    match r {
        SendMessageResult::Task(t) => t,
        SendMessageResult::Message(m) => panic!("expected a task, got {m:?}"),
    }
}

#[tokio::test]
async fn auth_validator_refuses_and_keeps_card_public() {
    let base = serve(|| A2aServer::echo().auth_validator(validate)).await;
    let http = reqwest::Client::new();

    // The card stays public.
    let card = http
        .get(format!("{base}/.well-known/agent-card.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(card.status(), StatusCode::OK);

    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "ListTasks", "params": {}
    });
    let none = http
        .post(format!("{base}/v1/rpc"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(none.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(none.headers().get("www-authenticate").unwrap(), "Bearer");
    let bad = http
        .post(format!("{base}/v1/rpc"))
        .bearer_auth("mallory")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    // REST and fallback paths are guarded too.
    let rest = http.get(format!("{base}/v1/tasks")).send().await.unwrap();
    assert_eq!(rest.status(), StatusCode::UNAUTHORIZED);
    let any = http
        .post(format!("{base}/somewhere"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(any.status(), StatusCode::UNAUTHORIZED);
    let limited = http
        .post(format!("{base}/v1/rpc"))
        .bearer_auth("slow-down")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let ok = http
        .post(format!("{base}/v1/rpc"))
        .bearer_auth("alice")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn tasks_are_isolated_per_user() {
    let base = serve(|| A2aServer::new(EchoHandler::default()).auth_validator(validate)).await;
    let alice = client_for(&base, "alice");
    let bob = client_for(&base, "bob");

    let task = task_of(
        alice
            .send_message(user_message("secret plans"), None, None)
            .await
            .unwrap(),
    );
    assert!(alice.get_task(&task.id, None, None).await.is_ok());

    let err = bob.get_task(&task.id, None, None).await.unwrap_err();
    assert!(err.to_string().contains("not found"), "{err}");
    let err = bob.cancel_task(&task.id, None).await.unwrap_err();
    assert!(err.to_string().contains("not found"), "{err}");
    assert!(bob.subscribe_to_task(&task.id, None).await.is_err());
    let listed = bob.list_tasks(Default::default(), None).await.unwrap();
    assert!(listed.tasks.iter().all(|t| t.id != task.id));

    // A follow-up message from bob that names alice's task is refused.
    let mut follow = user_message("me too");
    follow.task_id = Some(task.id.clone());
    assert!(bob.send_message(follow, None, None).await.is_err());

    let listed = alice.list_tasks(Default::default(), None).await.unwrap();
    assert!(listed.tasks.iter().any(|t| t.id == task.id));
    let cancelled = alice.cancel_task(&task.id, None).await.unwrap();
    assert_eq!(cancelled.status.state, TaskState::Canceled);
}

/// One handler per agent, each knowing its public URL.
struct NamedAgent {
    name: &'static str,
}

#[async_trait]
impl MessageHandler for NamedAgent {
    async fn handle_message(
        &self,
        message: Message,
        _auth: Option<AuthContext>,
    ) -> HandlerResult<SendMessageResponse> {
        let text = message.parts[0].as_text().unwrap_or_default().to_string();
        Ok(SendMessageResponse::Task(
            a2a_rs_core::completed_task_with_text(message, &format!("{}: {text}", self.name)),
        ))
    }

    fn agent_card(&self, base_url: &str) -> AgentCard {
        AgentCard {
            name: self.name.to_string(),
            description: format!("the {} agent", self.name),
            supported_interfaces: vec![AgentInterface {
                url: base_url.to_string(),
                protocol_binding: "JSONRPC".to_string(),
                protocol_version: PROTOCOL_VERSION.to_string(),
                tenant: None,
            }],
            version: "1.0.0".to_string(),
            default_input_modes: vec!["text/plain".into()],
            default_output_modes: vec!["text/plain".into()],
            ..Default::default()
        }
    }
}

#[tokio::test]
async fn several_agents_nest_under_prefixes() {
    // Reserve a port first so the public URLs are known before serving.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut app = axum::Router::new();
    for name in ["alpha", "beta"] {
        let server = A2aServer::new(NamedAgent { name })
            .rpc_path("/")
            .rest_prefix(None)
            .public_url(&format!("{base}/agents/{name}"));
        app = app.nest(&format!("/agents/{name}"), server.build_router());
    }
    tokio::spawn(async move { axum::serve(listener, app).await });

    for name in ["alpha", "beta"] {
        let client = A2aClient::with_server(&format!("{base}/agents/{name}")).unwrap();
        let card = client.fetch_agent_card().await.unwrap();
        assert_eq!(card.name, name);
        assert_eq!(
            card.endpoint(),
            Some(format!("{base}/agents/{name}").as_str())
        );
        assert!(card.rest_endpoint().is_none(), "REST disabled");
        let task = task_of(
            client
                .send_message(user_message("hi"), None, None)
                .await
                .unwrap(),
        );
        let reply = task.status.message.unwrap();
        assert_eq!(
            reply.parts[0].as_text(),
            Some(format!("{name}: hi").as_str())
        );
    }
}

/// Streams a reply: sends events from `handle_message_with_context`
/// *before* returning the working task, then finishes the task in the
/// background. Also keeps "durable" tasks of its own (`load_task`).
#[derive(Default)]
struct StreamingAgent {
    durable: Mutex<Vec<Task>>,
    cancelled_by: Mutex<Vec<String>>,
    calls: AtomicUsize,
}

fn status_event(task: &Task, state: TaskState) -> StreamResponse {
    StreamResponse::StatusUpdate(TaskStatusUpdateEvent {
        kind: "status-update".into(),
        task_id: task.id.clone(),
        context_id: task.context_id.clone(),
        status: TaskStatus {
            state,
            message: None,
            timestamp: Some(now_iso8601()),
        },
        metadata: None,
    })
}

#[async_trait]
impl MessageHandler for StreamingAgent {
    async fn handle_message(
        &self,
        _message: Message,
        _auth: Option<AuthContext>,
    ) -> HandlerResult<SendMessageResponse> {
        unreachable!("the server calls handle_message_with_context")
    }

    async fn handle_message_with_context(
        &self,
        message: Message,
        _auth: Option<AuthContext>,
        ctx: RequestContext,
    ) -> HandlerResult<SendMessageResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut task = Task {
            kind: "task".into(),
            id: uuid::Uuid::new_v4().to_string(),
            context_id: uuid::Uuid::new_v4().to_string(),
            status: TaskStatus {
                state: TaskState::Working,
                message: None,
                timestamp: Some(now_iso8601()),
            },
            artifacts: None,
            history: Some(vec![message.clone()]),
            metadata: None,
        };
        if message.parts[0].as_text() == Some("durable") {
            self.durable.lock().unwrap().push(task.clone());
            return Ok(SendMessageResponse::Task(task));
        }
        if message.parts[0].as_text() == Some("later") {
            // Finish after the server has stored and broadcast the first
            // answer.
            let (events, mut done) = (ctx.events(), task.clone());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                done.status.state = TaskState::Completed;
                ctx.store_task(done.clone()).await;
                let _ = events.send(status_event(&done, TaskState::Completed));
            });
            return Ok(SendMessageResponse::Task(task));
        }
        let events = ctx.events();
        // Sent before we return: must still reach the stream, in order.
        for (i, chunk) in ["Hel", "lo"].iter().enumerate() {
            let _ = events.send(StreamResponse::ArtifactUpdate(TaskArtifactUpdateEvent {
                kind: "artifact-update".into(),
                task_id: task.id.clone(),
                context_id: task.context_id.clone(),
                artifact: Artifact {
                    artifact_id: "reply".into(),
                    name: None,
                    description: None,
                    parts: vec![Part::text(*chunk)],
                    metadata: None,
                    extensions: vec![],
                },
                append: Some(i > 0),
                last_chunk: Some(i == 1),
                metadata: None,
            }));
        }
        let returned = task.clone();
        task.status.state = TaskState::Completed;
        ctx.store_task(task.clone()).await;
        let _ = events.send(status_event(&task, TaskState::Completed));
        Ok(SendMessageResponse::Task(returned))
    }

    fn agent_card(&self, _base_url: &str) -> AgentCard {
        AgentCard {
            name: "streamer".into(),
            description: "streams".into(),
            supported_interfaces: vec![AgentInterface {
                url: String::new(),
                protocol_binding: "JSONRPC".into(),
                protocol_version: PROTOCOL_VERSION.into(),
                tenant: None,
            }],
            version: "1.0.0".into(),
            capabilities: AgentCapabilities {
                streaming: Some(true),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    async fn load_task(&self, task_id: &str, auth: Option<&AuthContext>) -> Option<Task> {
        // Durable tasks belong to alice.
        if auth.map(|a| a.user_id.as_str()) != Some("alice") {
            return None;
        }
        self.durable
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.id == task_id)
            .cloned()
    }

    async fn cancel_task_as(&self, task_id: &str, auth: Option<&AuthContext>) -> HandlerResult<()> {
        self.cancelled_by
            .lock()
            .unwrap()
            .push(auth.map(|a| a.user_id.clone()).unwrap_or_default());
        for t in self.durable.lock().unwrap().iter_mut() {
            if t.id == task_id {
                t.status.state = TaskState::Canceled;
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn events_sent_before_the_handler_returns_reach_the_stream() {
    let base = serve(|| A2aServer::new(StreamingAgent::default()).auth_validator(validate)).await;
    let alice = client_for(&base, "alice");

    let mut stream = alice
        .send_message_streaming(user_message("hi"), None, None)
        .await
        .unwrap();
    let mut kinds = Vec::new();
    let mut text = String::new();
    let mut task_id = String::new();
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("stream stalled")
    {
        match ev.unwrap() {
            StreamingMessageResult::Task(t) => {
                task_id = t.id;
                kinds.push("task");
            }
            StreamingMessageResult::ArtifactUpdate(a) => {
                text.push_str(a.artifact.parts[0].as_text().unwrap());
                kinds.push("artifact");
            }
            StreamingMessageResult::StatusUpdate(s) => {
                assert_eq!(s.status.state, TaskState::Completed);
                kinds.push("status");
            }
            StreamingMessageResult::Message(_) => kinds.push("message"),
        }
    }
    assert_eq!(kinds, ["task", "artifact", "artifact", "status"]);
    assert_eq!(text, "Hello");
    // The finished copy the handler stored is not overwritten by the
    // server's copy of the first (working) answer.
    let t = alice.get_task(&task_id, None, None).await.unwrap();
    assert_eq!(t.status.state, TaskState::Completed);
    // ... and it is alice's.
    assert!(client_for(&base, "bob")
        .get_task(&task_id, None, None)
        .await
        .is_err());
}

#[tokio::test]
async fn the_first_task_is_streamed_once() {
    let base = serve(|| A2aServer::new(StreamingAgent::default())).await;
    let client = A2aClient::with_server(&base).unwrap();
    let mut stream = client
        .send_message_streaming(user_message("later"), None, None)
        .await
        .unwrap();
    let mut kinds = Vec::new();
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("stream stalled")
    {
        kinds.push(match ev.unwrap() {
            StreamingMessageResult::Task(_) => "task",
            StreamingMessageResult::StatusUpdate(_) => "status",
            _ => "other",
        });
    }
    assert_eq!(kinds, ["task", "status"]);
}

#[tokio::test]
async fn handler_owned_tasks_are_loaded_and_cancelled_through_the_handler() {
    let agent = Arc::new(StreamingAgent::default());
    struct Shared(Arc<StreamingAgent>);
    #[async_trait]
    impl MessageHandler for Shared {
        async fn handle_message(
            &self,
            m: Message,
            a: Option<AuthContext>,
        ) -> HandlerResult<SendMessageResponse> {
            self.0.handle_message(m, a).await
        }
        async fn handle_message_with_context(
            &self,
            m: Message,
            a: Option<AuthContext>,
            c: RequestContext,
        ) -> HandlerResult<SendMessageResponse> {
            self.0.handle_message_with_context(m, a, c).await
        }
        fn agent_card(&self, b: &str) -> AgentCard {
            self.0.agent_card(b)
        }
        async fn load_task(&self, id: &str, a: Option<&AuthContext>) -> Option<Task> {
            self.0.load_task(id, a).await
        }
        async fn cancel_task_as(&self, id: &str, a: Option<&AuthContext>) -> HandlerResult<()> {
            self.0.cancel_task_as(id, a).await
        }
    }
    let shared = Shared(agent.clone());
    let base = serve(move || A2aServer::new(shared).auth_validator(validate)).await;
    let alice = client_for(&base, "alice");
    let task = task_of(
        alice
            .send_message(user_message("durable"), None, None)
            .await
            .unwrap(),
    );
    // Drop the server's cached copy: the handler's copy is authoritative.
    let got = alice.get_task(&task.id, None, None).await.unwrap();
    assert_eq!(got.status.state, TaskState::Working);
    let cancelled = alice.cancel_task(&task.id, None).await.unwrap();
    assert_eq!(cancelled.status.state, TaskState::Canceled);
    assert_eq!(*agent.cancelled_by.lock().unwrap(), ["alice"]);
    let err = alice.cancel_task(&task.id, None).await.unwrap_err();
    assert!(err.to_string().contains("not cancelable"), "{err}");
}

/// Hands out `stale` once, then `alice`; counts invalidations.
struct Rotating {
    calls: AtomicUsize,
    invalidated: AtomicUsize,
}

impl TokenProvider for Rotating {
    fn bearer(&self) -> Result<String, String> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(if n == 0 { "stale" } else { "alice" }.to_string())
    }
    fn invalidate(&self) {
        self.invalidated.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn token_provider_refreshes_after_401() {
    let base = serve(|| A2aServer::echo().auth_validator(validate)).await;
    let provider = Arc::new(Rotating {
        calls: AtomicUsize::new(0),
        invalidated: AtomicUsize::new(0),
    });
    let client = A2aClient::with_server(&base)
        .unwrap()
        .with_token_provider(provider.clone());
    let task = task_of(
        client
            .send_message(user_message("x"), None, None)
            .await
            .unwrap(),
    );
    assert!(!task.id.is_empty());
    assert_eq!(provider.invalidated.load(Ordering::SeqCst), 1);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    // An explicit session token wins over the provider.
    assert!(client
        .send_message(user_message("x"), Some("nobody"), None)
        .await
        .is_err());
}

#[tokio::test]
async fn client_refuses_oversized_responses() {
    let base = serve(A2aServer::echo).await;
    let small = A2aClient::with_server(&base)
        .unwrap()
        .with_max_response_bytes(64);
    let err = small.fetch_agent_card().await.unwrap_err();
    assert!(err.to_string().contains("exceeds 64 bytes"), "{err}");
    let roomy = A2aClient::with_server(&base)
        .unwrap()
        .with_max_response_bytes(1 << 20);
    assert!(roomy.fetch_agent_card().await.is_ok());
    assert!(roomy
        .send_message(user_message("x"), None, None)
        .await
        .is_ok());
}

#[tokio::test]
async fn request_timeout_is_configurable() {
    struct Slow;
    #[async_trait]
    impl MessageHandler for Slow {
        async fn handle_message(
            &self,
            m: Message,
            _a: Option<AuthContext>,
        ) -> HandlerResult<SendMessageResponse> {
            tokio::time::sleep(Duration::from_millis(400)).await;
            Ok(SendMessageResponse::Task(
                a2a_rs_core::completed_task_with_text(m, "late"),
            ))
        }
        fn agent_card(&self, b: &str) -> AgentCard {
            NamedAgent { name: "slow" }.agent_card(b)
        }
    }
    let base = serve(|| A2aServer::new(Slow).request_timeout(Duration::from_millis(100))).await;
    let err = A2aClient::with_server(&base)
        .unwrap()
        .send_message(user_message("x"), None, None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
}
