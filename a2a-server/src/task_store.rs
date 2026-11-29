//! In-memory task store
//!
//! Provides thread-safe storage for A2A tasks.

use a2a_rs_core::{ListTasksRequest, Task, TaskListResponse};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Thread-safe in-memory task store
///
/// Tasks can have an **owner** (the authenticated `user_id` that created
/// them). A task with an owner is visible only to that user through the
/// `*_for` methods, which the server uses for every request; tasks without
/// an owner (no authentication configured) are visible to everyone, as
/// before.
#[derive(Clone)]
pub struct TaskStore {
    tasks: Arc<RwLock<HashMap<String, Task>>>,
    owners: Arc<RwLock<HashMap<String, String>>>,
}

impl Default for TaskStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskStore {
    /// Create a new empty task store
    pub fn new() -> Self {
        Self {
            tasks: Arc::new(RwLock::new(HashMap::new())),
            owners: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Record `owner` as the owner of task `id` (first owner wins: an
    /// existing owner is never replaced).
    pub async fn set_owner(&self, id: &str, owner: &str) {
        self.owners
            .write()
            .await
            .entry(id.to_string())
            .or_insert_with(|| owner.to_string());
    }

    /// The owner of task `id`, if one was recorded.
    pub async fn owner(&self, id: &str) -> Option<String> {
        self.owners.read().await.get(id).cloned()
    }

    /// May `user` see task `id`? Tasks without an owner are visible to
    /// everyone; owned tasks only to their owner.
    pub async fn is_visible_to(&self, id: &str, user: Option<&str>) -> bool {
        match self.owners.read().await.get(id) {
            None => true,
            Some(owner) => user == Some(owner.as_str()),
        }
    }

    /// Insert `task` unless the stored copy is already in a terminal state
    /// (a handler may have finished the task before the server stores the
    /// handler's first answer). Returns `true` if the task was written.
    pub async fn insert_unless_terminal(&self, task: Task) -> bool {
        let mut guard = self.tasks.write().await;
        if guard
            .get(&task.id)
            .is_some_and(|t| t.status.state.is_terminal())
        {
            return false;
        }
        guard.insert(task.id.clone(), task);
        true
    }

    /// [`TaskStore::get_flexible`], returning only a task `user` may see.
    pub async fn get_for(&self, id: &str, user: Option<&str>) -> Option<Task> {
        let task = self.get_flexible(id).await?;
        if self.is_visible_to(&task.id, user).await {
            Some(task)
        } else {
            None
        }
    }

    /// [`TaskStore::list_filtered`], restricted to tasks `user` may see.
    pub async fn list_filtered_for(
        &self,
        params: &ListTasksRequest,
        user: Option<&str>,
    ) -> TaskListResponse {
        let owners = self.owners.read().await.clone();
        self.list_filtered_where(params, |t| match owners.get(&t.id) {
            None => true,
            Some(owner) => user == Some(owner.as_str()),
        })
        .await
    }

    /// Insert or update a task
    pub async fn insert(&self, task: Task) {
        let id = task.id.clone();
        self.tasks.write().await.insert(id, task);
    }

    /// Get a task by ID
    pub async fn get(&self, id: &str) -> Option<Task> {
        self.tasks.read().await.get(id).cloned()
    }

    /// Get a task, trying multiple key formats
    ///
    /// Tries: exact match, with "tasks/" prefix, without "tasks/" prefix
    pub async fn get_flexible(&self, id: &str) -> Option<Task> {
        let guard = self.tasks.read().await;

        // Try exact match
        if let Some(task) = guard.get(id) {
            return Some(task.clone());
        }

        // Try with "tasks/" prefix
        let prefixed = format!("tasks/{}", id);
        if let Some(task) = guard.get(&prefixed) {
            return Some(task.clone());
        }

        // Try without "tasks/" prefix
        if let Some(stripped) = id.strip_prefix("tasks/") {
            if let Some(task) = guard.get(stripped) {
                return Some(task.clone());
            }
        }

        None
    }

    /// Update a task's state
    pub async fn update<F>(&self, id: &str, f: F) -> Option<Task>
    where
        F: FnOnce(&mut Task),
    {
        let mut guard = self.tasks.write().await;
        if let Some(task) = guard.get_mut(id) {
            f(task);
            Some(task.clone())
        } else {
            None
        }
    }

    /// Update a task with a fallible closure, trying multiple key formats
    ///
    /// Returns:
    /// - `None` if task not found
    /// - `Some(Err(e))` if closure returned error
    /// - `Some(Ok(task))` if update succeeded
    pub async fn update_flexible<F, E>(&self, id: &str, f: F) -> Option<Result<Task, E>>
    where
        F: FnOnce(&mut Task) -> Result<(), E>,
    {
        let mut guard = self.tasks.write().await;

        // Try to find the task with flexible key matching
        let key = if guard.contains_key(id) {
            Some(id.to_string())
        } else {
            let prefixed = format!("tasks/{}", id);
            if guard.contains_key(&prefixed) {
                Some(prefixed)
            } else if let Some(stripped) = id.strip_prefix("tasks/") {
                if guard.contains_key(stripped) {
                    Some(stripped.to_string())
                } else {
                    None
                }
            } else {
                None
            }
        };

        let key = key?;
        let task = guard.get_mut(&key)?;

        match f(task) {
            Ok(()) => Some(Ok(task.clone())),
            Err(e) => Some(Err(e)),
        }
    }

    /// Remove a task
    pub async fn remove(&self, id: &str) -> Option<Task> {
        self.owners.write().await.remove(id);
        self.tasks.write().await.remove(id)
    }

    /// List all tasks
    pub async fn list(&self) -> Vec<Task> {
        self.tasks.read().await.values().cloned().collect()
    }

    /// Validate `ListTasksRequest` parameters, returning an error message on failure.
    pub fn validate_list_params(params: &ListTasksRequest) -> Result<(), &'static str> {
        if let Some(ps) = params.page_size {
            if ps <= 0 || ps > 100 {
                return Err("pageSize must be between 1 and 100");
            }
        }
        if let Some(ref token) = params.page_token {
            if !token.is_empty() && token.parse::<usize>().is_err() {
                return Err("invalid pageToken");
            }
        }
        if let Some(hl) = params.history_length {
            if hl < 0 {
                return Err("historyLength must be non-negative");
            }
        }
        Ok(())
    }

    /// List tasks with filtering and pagination.
    ///
    /// Callers should call [`validate_list_params`] first and return `-32602`
    /// on failure. This method assumes valid parameters.
    pub async fn list_filtered(&self, params: &ListTasksRequest) -> TaskListResponse {
        self.list_filtered_where(params, |_| true).await
    }

    async fn list_filtered_where(
        &self,
        params: &ListTasksRequest,
        visible: impl Fn(&Task) -> bool,
    ) -> TaskListResponse {
        let guard = self.tasks.read().await;

        // Apply filters
        let mut filtered: Vec<_> = guard
            .values()
            .filter(|task| visible(task))
            .filter(|task| {
                // Filter by context_id
                if let Some(ref ctx) = params.context_id {
                    if task.context_id != *ctx {
                        return false;
                    }
                }
                // Filter by status
                if let Some(status) = params.status {
                    if task.status.state != status {
                        return false;
                    }
                }
                // Filter by status_timestamp_after (milliseconds since epoch)
                if let Some(after_ms) = params.status_timestamp_after {
                    if let Some(ref ts) = task.status.timestamp {
                        // Parse ISO8601 timestamp and compare
                        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts) {
                            if dt.timestamp_millis() <= after_ms {
                                return false;
                            }
                        }
                    } else {
                        // No timestamp means we can't determine if it's after, exclude it
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        let total_size = filtered.len() as i32;
        let requested_page_size = params.page_size.unwrap_or(50).clamp(1, 100) as usize;

        // Sort by status timestamp descending (newest first) per A2A spec.
        filtered.sort_by(|a, b| {
            let ts_a = a.status.timestamp.as_deref().unwrap_or("");
            let ts_b = b.status.timestamp.as_deref().unwrap_or("");
            ts_b.cmp(ts_a) // descending
        });

        // Apply pagination using page_token as offset
        let offset: usize = params
            .page_token
            .as_ref()
            .and_then(|t| if t.is_empty() { None } else { t.parse().ok() })
            .unwrap_or(0);

        let paginated: Vec<_> = filtered
            .into_iter()
            .skip(offset)
            .take(requested_page_size)
            .map(|mut task| {
                // Optionally trim/omit history
                match params.history_length {
                    Some(n) if n <= 0 => {
                        task.history = None;
                    }
                    Some(n) => {
                        if let Some(ref mut history) = task.history {
                            let keep = n as usize;
                            if history.len() > keep {
                                *history = history.split_off(history.len() - keep);
                            }
                        }
                    }
                    None => {}
                }
                // Artifacts are excluded by default per A2A spec.
                // Only include when explicitly requested.
                if params.include_artifacts != Some(true) {
                    task.artifacts = None;
                }
                task
            })
            .collect();

        let next_offset = offset + paginated.len();
        let next_page_token = if next_offset < total_size as usize {
            next_offset.to_string()
        } else {
            String::new()
        };

        // pageSize in the response is the number of items actually returned
        // on this page (per A2A TCK expectations).
        let page_size = paginated.len() as i32;

        TaskListResponse {
            tasks: paginated,
            next_page_token,
            page_size,
            total_size,
        }
    }

    /// Get the number of stored tasks
    pub async fn len(&self) -> usize {
        self.tasks.read().await.len()
    }

    /// Check if the store is empty
    pub async fn is_empty(&self) -> bool {
        self.tasks.read().await.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use a2a_rs_core::{TaskState, TaskStatus};

    fn make_task(id: &str) -> Task {
        Task {
            kind: "task".to_string(),
            id: id.to_string(),
            context_id: "ctx".to_string(),
            status: TaskStatus {
                state: TaskState::Working,
                message: None,
                timestamp: None,
            },
            history: None,
            artifacts: None,
            metadata: None,
        }
    }

    #[tokio::test]
    async fn test_owner_visibility() {
        let store = TaskStore::new();
        store.insert(make_task("a")).await;
        store.insert(make_task("b")).await;
        store.set_owner("a", "alice").await;
        store.set_owner("a", "mallory").await; // first owner wins
        assert_eq!(store.owner("a").await.as_deref(), Some("alice"));
        assert!(store.get_for("a", Some("alice")).await.is_some());
        assert!(store.get_for("a", Some("bob")).await.is_none());
        assert!(store.get_for("a", None).await.is_none());
        assert!(store.get_for("b", None).await.is_some());
        let params = ListTasksRequest::default();
        let ids = |r: TaskListResponse| {
            let mut v: Vec<_> = r.tasks.into_iter().map(|t| t.id).collect();
            v.sort();
            v
        };
        assert_eq!(
            ids(store.list_filtered_for(&params, Some("alice")).await),
            ["a", "b"]
        );
        assert_eq!(
            ids(store.list_filtered_for(&params, Some("bob")).await),
            ["b"]
        );
    }

    #[tokio::test]
    async fn test_insert_unless_terminal() {
        let store = TaskStore::new();
        let mut done = make_task("t");
        done.status.state = TaskState::Completed;
        store.insert(done).await;
        assert!(!store.insert_unless_terminal(make_task("t")).await);
        assert_eq!(
            store.get("t").await.unwrap().status.state,
            TaskState::Completed
        );
        assert!(store.insert_unless_terminal(make_task("u")).await);
    }

    #[tokio::test]
    async fn test_insert_and_get() {
        let store = TaskStore::new();
        let task = make_task("task-1");

        store.insert(task.clone()).await;

        let retrieved = store.get("task-1").await;
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().id, "task-1");
    }

    #[tokio::test]
    async fn test_get_flexible() {
        let store = TaskStore::new();
        let task = make_task("tasks/abc-123");

        store.insert(task).await;

        // Exact match
        assert!(store.get_flexible("tasks/abc-123").await.is_some());

        // Without prefix
        assert!(store.get_flexible("abc-123").await.is_some());
    }

    #[tokio::test]
    async fn test_update() {
        let store = TaskStore::new();
        let task = make_task("task-1");
        store.insert(task).await;

        let updated = store
            .update("task-1", |t| {
                t.status.state = TaskState::Completed;
            })
            .await;

        assert!(updated.is_some());
        assert_eq!(updated.unwrap().status.state, TaskState::Completed);
    }

    #[tokio::test]
    async fn test_concurrent_inserts() {
        let store = Arc::new(TaskStore::new());

        // Spawn 100 concurrent inserts
        let handles: Vec<_> = (0..100)
            .map(|i| {
                let store = store.clone();
                tokio::spawn(async move {
                    store.insert(make_task(&format!("task-{}", i))).await;
                })
            })
            .collect();

        for h in handles {
            h.await.unwrap();
        }

        assert_eq!(store.len().await, 100);
    }

    #[tokio::test]
    async fn test_concurrent_reads_and_writes() {
        let store = Arc::new(TaskStore::new());

        // Pre-populate with some tasks
        for i in 0..10 {
            store.insert(make_task(&format!("task-{}", i))).await;
        }

        // Spawn concurrent readers and writers
        let mut handles = Vec::new();

        // Writers
        for i in 10..60 {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                store.insert(make_task(&format!("task-{}", i))).await;
            }));
        }

        // Readers
        for i in 0..10 {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                let _ = store.get(&format!("task-{}", i)).await;
            }));
        }

        // Updaters
        for i in 0..10 {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                store
                    .update(&format!("task-{}", i), |t| {
                        t.status.state = TaskState::Completed;
                    })
                    .await;
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // Should have 60 tasks (10 original + 50 new)
        assert_eq!(store.len().await, 60);

        // All original tasks should be completed
        for i in 0..10 {
            let task = store.get(&format!("task-{}", i)).await.unwrap();
            assert_eq!(task.status.state, TaskState::Completed);
        }
    }

    #[tokio::test]
    async fn test_concurrent_update_flexible() {
        let store = Arc::new(TaskStore::new());
        store.insert(make_task("tasks/shared-task")).await;

        // Spawn concurrent updates on the same task
        let handles: Vec<_> = (0..50)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move {
                    store
                        .update_flexible("shared-task", |t| -> Result<(), ()> {
                            t.context_id = "updated".to_string();
                            Ok(())
                        })
                        .await
                })
            })
            .collect();

        for h in handles {
            let result = h.await.unwrap();
            assert!(result.is_some());
            assert!(result.unwrap().is_ok());
        }

        // Task should exist and be updated
        let task = store.get("tasks/shared-task").await.unwrap();
        assert_eq!(task.context_id, "updated");
    }
}
