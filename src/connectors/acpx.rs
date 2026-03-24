use std::fs;
use std::io::BufRead;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::Value;
use walkdir::WalkDir;

use crate::connectors::{
    Connector, DetectionResult, NormalizedConversation, NormalizedMessage, ScanContext,
    file_modified_since, parse_timestamp,
};

pub struct AcpxConnector;

impl Default for AcpxConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl AcpxConnector {
    pub fn new() -> Self {
        Self
    }

    fn user_sessions_root() -> Option<PathBuf> {
        dirs::home_dir().map(|home| home.join(".acpx/sessions"))
    }

    fn shared_sessions_root() -> PathBuf {
        PathBuf::from("/opt/acpx-shared/sessions")
    }

    fn default_roots() -> Vec<PathBuf> {
        let mut roots = Vec::new();

        if let Some(user_root) = Self::user_sessions_root()
            && user_root.exists()
            && user_root.is_dir()
        {
            roots.push(user_root);
        }

        let shared_root = Self::shared_sessions_root();
        if shared_root.exists() && shared_root.is_dir() {
            roots.push(shared_root);
        }

        roots.sort();
        roots.dedup();
        roots
    }

    fn looks_like_acpx_storage(path: &Path) -> bool {
        let path_str = path.to_string_lossy().to_lowercase();
        path_str.contains("acpx") && path_str.contains("sessions")
    }

    fn session_root_from_candidate(path: &Path) -> Option<PathBuf> {
        let dir = if path.is_file() {
            path.parent().unwrap_or(path)
        } else {
            path
        };

        if dir.file_name().and_then(|n| n.to_str()) == Some("sessions") && dir.is_dir() {
            return Some(dir.to_path_buf());
        }

        let sessions = dir.join("sessions");
        if sessions.is_dir() {
            Some(sessions)
        } else {
            None
        }
    }

    fn roots_from_scan_path(path: &Path) -> Vec<PathBuf> {
        let mut roots = Vec::new();

        if let Some(explicit) = Self::session_root_from_candidate(path)
            && Self::looks_like_acpx_storage(&explicit)
        {
            roots.push(explicit);
        }

        let embedded = path.join(".acpx").join("sessions");
        if embedded.is_dir() {
            roots.push(embedded);
        }

        let shared = path.join("opt").join("acpx-shared").join("sessions");
        if shared.is_dir() {
            roots.push(shared);
        }

        if path.file_name().and_then(|n| n.to_str()) == Some(".acpx") {
            let sessions = path.join("sessions");
            if sessions.is_dir() {
                roots.push(sessions);
            }
        }

        roots.sort();
        roots.dedup();
        roots
    }

    fn metadata_files(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();

        if !root.exists() || !root.is_dir() {
            return out;
        }

        for entry in WalkDir::new(root).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            if entry.path().extension().and_then(|s| s.to_str()) == Some("json") {
                out.push(entry.path().to_path_buf());
            }
        }

        out.sort();
        out
    }

    fn stream_path_for(metadata_path: &Path) -> Option<PathBuf> {
        let stem = metadata_path.file_stem()?.to_str()?;
        Some(metadata_path.with_file_name(format!("{stem}.stream.ndjson")))
    }

    fn update_bounds(started_at: &mut Option<i64>, ended_at: &mut Option<i64>, ts: Option<i64>) {
        if let Some(ts) = ts {
            *started_at = Some(started_at.map_or(ts, |curr| curr.min(ts)));
            *ended_at = Some(ended_at.map_or(ts, |curr| curr.max(ts)));
        }
    }

    fn flatten_acpx_content(content: &Value) -> String {
        match content {
            Value::String(s) => s.clone(),
            Value::Array(arr) => {
                let mut out = Vec::new();
                for item in arr {
                    if let Some(part) = Self::extract_acpx_content_part(item)
                        && !part.trim().is_empty()
                    {
                        out.push(part);
                    }
                }
                out.join("\n")
            }
            Value::Object(_) => Self::extract_acpx_content_part(content).unwrap_or_default(),
            _ => String::new(),
        }
    }

    fn extract_acpx_content_part(item: &Value) -> Option<String> {
        if let Some(text) = item.as_str() {
            return Some(text.to_string());
        }

        let item_type = item.get("type").and_then(|v| v.as_str());
        let text = item.get("text").and_then(|v| v.as_str());

        if matches!(
            item_type,
            None | Some("text") | Some("input_text") | Some("output_text") | Some("output_markdown")
        ) {
            return text.map(String::from);
        }

        if item_type == Some("tool_use") {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            return Some(format!("[Tool: {name}]"));
        }

        if item_type == Some("tool_result")
            && let Some(val) = item.get("content")
        {
            let flattened = Self::flatten_acpx_content(val);
            if !flattened.trim().is_empty() {
                return Some(flattened);
            }
        }

        None
    }

    fn parse_session(metadata_path: &Path) -> Result<Option<NormalizedConversation>> {
        let metadata_content = fs::read_to_string(metadata_path)
            .with_context(|| format!("read metadata {}", metadata_path.display()))?;
        let metadata: Value = match serde_json::from_str(&metadata_content) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };

        if metadata.get("schema").and_then(|v| v.as_str()) != Some("acpx.session.v1") {
            return Ok(None);
        }

        let Some(stream_path) = Self::stream_path_for(metadata_path) else {
            return Ok(None);
        };

        if !stream_path.exists() || !stream_path.is_file() {
            return Ok(None);
        }

        let stream_file = fs::File::open(&stream_path)
            .with_context(|| format!("open stream {}", stream_path.display()))?;
        let reader = std::io::BufReader::new(stream_file);

        let mut messages = Vec::new();
        let mut pending_assistant: Option<(Option<i64>, String)> = None;
        let mut started_at = metadata.get("created_at").and_then(parse_timestamp);
        let mut ended_at = metadata
            .get("closed_at")
            .and_then(parse_timestamp)
            .or_else(|| metadata.get("last_used_at").and_then(parse_timestamp));

        for line_res in reader.lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => continue,
            };

            if line.trim().is_empty() {
                continue;
            }

            let val: Value = match serde_json::from_str(&line) {
                Ok(v) => v,
                Err(_) => continue,
            };

            let created = val
                .get("timestamp")
                .and_then(parse_timestamp)
                .or_else(|| {
                    val.get("params")
                        .and_then(|p| p.get("timestamp"))
                        .and_then(parse_timestamp)
                })
                .or_else(|| {
                    val.get("params")
                        .and_then(|p| p.get("event"))
                        .and_then(|e| e.get("timestamp"))
                        .and_then(parse_timestamp)
                })
                .or_else(|| {
                    val.get("params")
                        .and_then(|p| p.get("event"))
                        .and_then(|e| e.get("message"))
                        .and_then(|m| m.get("timestamp"))
                        .and_then(parse_timestamp)
                });

            match val.get("method").and_then(|m| m.as_str()) {
                Some("session/prompt") => {
                    Self::flush_pending_assistant(&mut messages, &mut pending_assistant);

                    let prompt = val
                        .get("params")
                        .and_then(|p| p.get("prompt"))
                        .map(Self::flatten_acpx_content)
                        .unwrap_or_default();

                    if prompt.trim().is_empty() {
                        continue;
                    }

                    Self::update_bounds(&mut started_at, &mut ended_at, created);
                    let idx = i64::try_from(messages.len()).unwrap_or(i64::MAX);
                    messages.push(NormalizedMessage {
                        idx,
                        role: "user".to_string(),
                        author: None,
                        created_at: created,
                        content: prompt,
                        extra: val,
                        snippets: Vec::new(),
                    });
                }
                Some("session/event") => {
                    Self::flush_pending_assistant(&mut messages, &mut pending_assistant);

                    let Some(event) = val.get("params").and_then(|p| p.get("event")) else {
                        continue;
                    };

                    if event.get("type").and_then(|v| v.as_str()) != Some("message") {
                        continue;
                    }

                    let Some(message) = event.get("message") else {
                        continue;
                    };

                    let role = message
                        .get("role")
                        .and_then(|v| v.as_str())
                        .unwrap_or("assistant");
                    if role != "assistant" {
                        continue;
                    }

                    let content = message
                        .get("content")
                        .map(Self::flatten_acpx_content)
                        .unwrap_or_default();
                    if content.trim().is_empty() {
                        continue;
                    }

                    Self::update_bounds(&mut started_at, &mut ended_at, created);
                    let idx = i64::try_from(messages.len()).unwrap_or(i64::MAX);
                    messages.push(NormalizedMessage {
                        idx,
                        role: role.to_string(),
                        author: None,
                        created_at: created,
                        content,
                        extra: val,
                        snippets: Vec::new(),
                    });
                }
                Some("session/update") => {
                    let Some(update) = val.get("params").and_then(|p| p.get("update")) else {
                        continue;
                    };

                    match update.get("sessionUpdate").and_then(|s| s.as_str()) {
                        Some("agent_message_chunk") => {
                            let chunk = update
                                .get("content")
                                .map(Self::flatten_acpx_content)
                                .unwrap_or_default();
                            if chunk.trim().is_empty() {
                                continue;
                            }

                            Self::update_bounds(&mut started_at, &mut ended_at, created);
                            let pending =
                                pending_assistant.get_or_insert_with(|| (created, String::new()));
                            pending.0 = pending.0.or(created);
                            pending.1.push_str(&chunk);
                        }
                        Some("tool_call") => {
                            let title = update
                                .get("title")
                                .and_then(|v| v.as_str())
                                .unwrap_or("tool_call");
                            let pending =
                                pending_assistant.get_or_insert_with(|| (created, String::new()));
                            pending.0 = pending.0.or(created);
                            if !pending.1.is_empty() {
                                pending.1.push('\n');
                            }
                            pending.1.push_str(&format!("[tool: {title}]"));
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        Self::flush_pending_assistant(&mut messages, &mut pending_assistant);

        if messages.is_empty() {
            return Ok(None);
        }

        let title = metadata
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(String::from)
            .or_else(|| {
                messages.iter().find(|m| m.role == "user").map(|m| {
                    m.content
                        .lines()
                        .next()
                        .unwrap_or(&m.content)
                        .chars()
                        .take(100)
                        .collect::<String>()
                })
            });

        let workspace = metadata
            .get("cwd")
            .and_then(|v| v.as_str())
            .map(PathBuf::from);

        let external_id = metadata
            .get("acpx_record_id")
            .and_then(|v| v.as_str())
            .or_else(|| metadata.get("acp_session_id").and_then(|v| v.as_str()))
            .map(String::from)
            .or_else(|| {
                metadata_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(String::from)
            });

        let conv_metadata = serde_json::json!({
            "source": "acpx",
            "schema": metadata.get("schema"),
            "acpx_record_id": metadata.get("acpx_record_id"),
            "acp_session_id": metadata.get("acp_session_id"),
            "agent_command": metadata.get("agent_command"),
            "cwd": metadata.get("cwd"),
            "closed": metadata.get("closed"),
            "stream_path": stream_path,
        });

        Ok(Some(NormalizedConversation {
            agent_slug: "acpx".to_string(),
            external_id,
            title,
            workspace,
            source_path: metadata_path.to_path_buf(),
            started_at,
            ended_at,
            metadata: conv_metadata,
            messages,
        }))
    }

    fn flush_pending_assistant(
        messages: &mut Vec<NormalizedMessage>,
        pending_assistant: &mut Option<(Option<i64>, String)>,
    ) {
        let Some((created_at, content)) = pending_assistant.take() else {
            return;
        };

        if content.trim().is_empty() {
            return;
        }

        let idx = i64::try_from(messages.len()).unwrap_or(i64::MAX);
        messages.push(NormalizedMessage {
            idx,
            role: "assistant".to_string(),
            author: None,
            created_at,
            content,
            extra: serde_json::json!({
                "method": "session/update",
                "sessionUpdate": "agent_message_chunk"
            }),
            snippets: Vec::new(),
        });
    }
}

impl Connector for AcpxConnector {
    fn detect(&self) -> DetectionResult {
        let roots = Self::default_roots();
        if roots.is_empty() {
            return DetectionResult::not_found();
        }

        DetectionResult {
            detected: true,
            evidence: roots
                .iter()
                .map(|root| format!("found {}", root.display()))
                .collect(),
            root_paths: roots,
        }
    }

    fn scan(&self, ctx: &ScanContext) -> Result<Vec<NormalizedConversation>> {
        let mut roots = Vec::new();

        if ctx.use_default_detection() {
            if let Some(explicit) = Self::session_root_from_candidate(&ctx.data_dir)
                && Self::looks_like_acpx_storage(&explicit)
                && explicit.exists()
            {
                roots.push(explicit);
            } else {
                roots.extend(Self::default_roots());
            }
        } else {
            for root in &ctx.scan_roots {
                roots.extend(Self::roots_from_scan_path(&root.path));
            }
        }

        roots.sort();
        roots.dedup();

        if roots.is_empty() {
            return Ok(Vec::new());
        }

        let mut convs = Vec::new();

        for root in roots {
            for metadata_path in Self::metadata_files(&root) {
                let Some(stream_path) = Self::stream_path_for(&metadata_path) else {
                    continue;
                };

                if !file_modified_since(&metadata_path, ctx.since_ts)
                    && !file_modified_since(&stream_path, ctx.since_ts)
                {
                    continue;
                }

                match Self::parse_session(&metadata_path) {
                    Ok(Some(conv)) => convs.push(conv),
                    Ok(None) => {}
                    Err(e) => {
                        tracing::debug!(path = %metadata_path.display(), error = %e, "acpx parse error");
                    }
                }
            }
        }

        Ok(convs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn scan_parses_acpx_prompt_and_assistant_event_messages() {
        let tmp = TempDir::new().unwrap();
        let sessions = tmp.path().join(".acpx/sessions");
        fs::create_dir_all(&sessions).unwrap();

        let session_id = "019d0992-test";
        let metadata_path = sessions.join(format!("{session_id}.json"));
        let stream_path = sessions.join(format!("{session_id}.stream.ndjson"));

        fs::write(
            &metadata_path,
            r#"{
  "schema":"acpx.session.v1",
  "acpx_record_id":"019d0992-test",
  "acp_session_id":"019d0992-test",
  "agent_command":"npx @zed-industries/codex-acp@^0.9.5",
  "cwd":"/tmp/workspace",
  "created_at":"2026-03-20T04:48:19.240Z",
  "last_used_at":"2026-03-20T04:48:38.508Z",
  "closed":true,
  "closed_at":"2026-03-20T04:48:38.508Z",
  "title":null
}"#,
        )
        .unwrap();

        fs::write(
            &stream_path,
            r#"{"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"method":"session/prompt","params":{"prompt":"Explain this Rust code"}}
{"method":"session/event","params":{"event":{"type":"message","message":{"role":"assistant","content":[{"type":"output_text","text":"Sure, here is a breakdown."}]}}}}"#,
        )
        .unwrap();

        let connector = AcpxConnector::new();
        let ctx = ScanContext::local_default(sessions.clone(), None);
        let convs = connector.scan(&ctx).unwrap();

        assert_eq!(convs.len(), 1);
        let conv = &convs[0];
        assert_eq!(conv.agent_slug, "acpx");
        assert_eq!(conv.external_id, Some(session_id.to_string()));
        assert_eq!(conv.workspace, Some(PathBuf::from("/tmp/workspace")));
        assert_eq!(conv.messages.len(), 2);
        assert_eq!(conv.messages[0].role, "user");
        assert_eq!(conv.messages[0].content, "Explain this Rust code");
        assert_eq!(conv.messages[1].role, "assistant");
        assert!(conv.messages[1].content.contains("Sure, here is a breakdown."));
    }

    #[test]
    fn scan_skips_non_acpx_metadata_json() {
        let tmp = TempDir::new().unwrap();
        let sessions = tmp.path().join(".acpx/sessions");
        fs::create_dir_all(&sessions).unwrap();

        fs::write(
            sessions.join("session.json"),
            r#"{"schema":"something.else","id":"not-acpx"}"#,
        )
        .unwrap();

        let connector = AcpxConnector::new();
        let ctx = ScanContext::local_default(sessions, None);
        let convs = connector.scan(&ctx).unwrap();

        assert!(convs.is_empty());
    }

    #[test]
    fn scan_parses_session_update_message_chunks() {
        let tmp = TempDir::new().unwrap();
        let sessions = tmp.path().join(".acpx/sessions");
        fs::create_dir_all(&sessions).unwrap();

        let session_id = "019d099c-test";
        let metadata_path = sessions.join(format!("{session_id}.json"));
        let stream_path = sessions.join(format!("{session_id}.stream.ndjson"));

        fs::write(
            &metadata_path,
            r#"{
  "schema":"acpx.session.v1",
  "acpx_record_id":"019d099c-test",
  "acp_session_id":"019d099c-test",
  "cwd":"/tmp/workspace",
  "created_at":"2026-03-20T04:48:19.240Z",
  "last_used_at":"2026-03-20T04:48:38.508Z",
  "closed":true,
  "closed_at":"2026-03-20T04:48:38.508Z",
  "title":null
}"#,
        )
        .unwrap();

        fs::write(
            &stream_path,
            r#"{"method":"session/prompt","params":{"prompt":[{"type":"text","text":"Question one"}]}}
{"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Answer"}}}}
{"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":" one"}}}}
{"method":"session/prompt","params":{"prompt":[{"type":"text","text":"Question two"}]}}
{"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Answer two"}}}}"#,
        )
        .unwrap();

        let connector = AcpxConnector::new();
        let ctx = ScanContext::local_default(sessions, None);
        let convs = connector.scan(&ctx).unwrap();

        assert_eq!(convs.len(), 1);
        assert_eq!(convs[0].messages.len(), 4);
        assert_eq!(convs[0].messages[0].role, "user");
        assert_eq!(convs[0].messages[1].role, "assistant");
        assert_eq!(convs[0].messages[1].content, "Answer one");
        assert_eq!(convs[0].messages[2].role, "user");
        assert_eq!(convs[0].messages[3].role, "assistant");
        assert_eq!(convs[0].messages[3].content, "Answer two");
    }
}
