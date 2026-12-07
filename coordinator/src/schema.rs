//! Provider-independent projections of the closed decision arguments.
//! The Rust parser and AI/Core binding checks remain authoritative.
use crate::{PrincipalView, Protocol};
use serde_json::{json, Value};

#[derive(Clone)]
pub struct ToolSchema {
    pub name: &'static str,
    pub description: &'static str,
    pub parameters: Value,
}
pub enum ProtocolContract {
    NativeTools(Vec<ToolSchema>),
    Json(Value),
}
fn object(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object","additionalProperties":false,"properties":properties,"required":required})
}
fn token() -> Value {
    json!({"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9._:-]+$"})
}
fn digest() -> Value {
    json!({"type":"string","pattern":"^[0-9a-f]{64}$"})
}
fn nullable(value: Value) -> Value {
    json!({"anyOf":[value,{"type":"null"}]})
}
fn integer(min: u64, max: u64) -> Value {
    json!({"type":"integer","minimum":min,"maximum":max})
}
fn choice(values: &[&str]) -> Value {
    json!({"type":"string","enum":values})
}
fn array(items: Value, max: u32) -> Value {
    json!({"type":"array","items":items,"maxItems":max})
}
fn text(max: u32) -> Value {
    json!({"type":"string","minLength":1,"maxLength":max})
}
fn op(name: &str, fields: &[(&str, Value)]) -> Value {
    let mut props = serde_json::Map::new();
    props.insert("operation".into(), json!({"const":name}));
    let mut required = vec!["operation"];
    for (key, value) in fields {
        props.insert((*key).into(), value.clone());
        required.push(key);
    }
    object(Value::Object(props), &required)
}
fn task(network: bool, local: bool) -> Value {
    let mut targets = Vec::new();
    if network {
        targets.push(object(
            json!({"location":{"const":"network"},"profile":digest()}),
            &["location", "profile"],
        ));
    }
    if local {
        targets.push(object(
            json!({"location":{"const":"local"},"alias":token(),"profile":digest()}),
            &["location", "alias", "profile"],
        ));
    }
    let operations = vec![
        op("llm", &[("max_output_tokens", integer(1, 2048))]),
        op(
            "image_generation",
            &[
                ("width", integer(64, 2048)),
                ("height", integer(64, 2048)),
                ("count", integer(1, 4)),
            ],
        ),
        op(
            "video_generation",
            &[
                ("width", integer(64, 1920)),
                ("height", integer(64, 1920)),
                ("fps", integer(1, 60)),
                ("duration_ms", integer(1000, 30000)),
            ],
        ),
        op(
            "render",
            &[
                ("width", integer(64, 2048)),
                ("height", integer(64, 2048)),
                ("frames", integer(1, 300)),
                ("fps", integer(1, 60)),
            ],
        ),
        op(
            "audio_generation",
            &[
                ("duration_ms", integer(100, 120000)),
                ("sample_rate_hz", json!({"enum":[16000,24000,44100,48000]})),
                ("channels", integer(1, 2)),
            ],
        ),
        op(
            "audio_transcription",
            &[("max_output_tokens", integer(1, 2048))],
        ),
        op(
            "compute",
            &[
                ("timeout_ms", integer(100, 120000)),
                ("memory_mib", integer(64, 8192)),
                ("cpu_threads", integer(1, 8)),
            ],
        ),
    ];
    let media_types: Vec<_> = crate::ai::PayloadFormat::ALL
        .iter()
        .map(|f| f.media_type())
        .collect();
    object(
        json!({
            "task_id":token(),"target":{"oneOf":targets},"objective":text(2000),"expected_result":nullable(text(2000)),
            "parameters":{"oneOf":operations},
            "inputs":array(object(json!({"id":digest(),"role":choice(&["asset","context"])}),&["id","role"]),8),
            "outputs":{"type":"array","minItems":1,"maxItems":4,"items":object(json!({"kind":choice(&["text","artifact","reference"]),"media_type":choice(&media_types),"max_bytes":integer(1,crate::ai::MAX_REF_BYTES)}),&["kind","media_type","max_bytes"])},
            "required_capabilities":array(choice(&["chat","tools","structured"]),3),"runtime_ms":integer(1,300000),"retry_of":nullable(token())
        }),
        &[
            "task_id",
            "target",
            "objective",
            "parameters",
            "inputs",
            "outputs",
            "required_capabilities",
            "runtime_ms",
        ],
    )
}
fn search() -> Value {
    let modalities = [
        "text", "image", "video", "audio", "file", "mesh3d", "vector", "binary",
    ];
    let operations = [
        "llm",
        "tool-calling",
        "structured-output",
        "image-generation",
        "image-edit",
        "video-generation",
        "video-edit",
        "render",
        "audio-generation",
        "audio-transcription",
        "embeddings",
        "compute",
    ];
    json!({"oneOf":[
        object(json!({"profile":nullable(digest()),"selector":nullable(digest()),
            "min_context_tokens":nullable(integer(1,9_007_199_254_740_991)),
            "operations":array(choice(&operations),12),"input_modalities":array(choice(&modalities),8),
            "output_modalities":array(choice(&modalities),8),"capabilities":array(choice(&["chat","tools","structured"]),3),
            "available":nullable(json!({"type":"boolean"}))}),&[]),
        object(json!({"next_page_of":integer(1,128)}),&["next_page_of"])
    ]})
}
fn tool(name: &'static str, description: &'static str, parameters: Value) -> ToolSchema {
    ToolSchema {
        name,
        description,
        parameters,
    }
}
impl PrincipalView<'_> {
    /// Same action schemas for both protocols. Only immutable mission
    /// permissions determine which tools are available, never provider quirks.
    pub fn contract(&self) -> ProtocolContract {
        let mut tools = Vec::new();
        let local = !self.local_profiles.is_empty();
        if self.allow_delegation {
            if self.allow_network {
                tools.push(tool("discover_offers","Discover authorized exact profiles by AND filters or continue a previously delivered page. No ranking or reservation.",search()));
            }
            if self.allow_network || local {
                let schema = task(self.allow_network, local);
                tools.push(tool("spawn_agent","Choose one exact profile and explicit task. Wait for a correlated result; no implicit retry.",schema.clone()));
                if self.allow_async {
                    tools.push(tool("start_task","Choose one exact task and return an asynchronous status without claiming completion.",schema));
                }
                let id = object(json!({"task_id":token()}), &["task_id"]);
                tools.push(tool(
                    "task_status",
                    "Read status of a task in this mission.",
                    id.clone(),
                ));
                tools.push(tool("task_result","Read verified result of a task in this mission; pending or unknown is not success.",id.clone()));
                tools.push(tool(
                    "cancel_task",
                    "Request cancellation; acceptance is not proof of stop.",
                    id,
                ));
                if self.allow_mailbox {
                    tools.push(tool("instruct_task","Send an explicit additional instruction to a supported running task. Acceptance is not execution.",object(json!({"task_id":token(),"instruction":text(2000)}),&["task_id","instruction"])));
                }
            }
        }
        match self.selection.protocol {
            Protocol::NativeTools => ProtocolContract::NativeTools(tools),
            Protocol::Json => {
                let calls: Vec<_> = tools
                    .into_iter()
                    .map(|t| {
                        object(
                            json!({"id":token(),"name":{"const":t.name},"arguments":t.parameters}),
                            &["id", "name", "arguments"],
                        )
                    })
                    .collect();
                let mut variants = vec![object(
                    json!({"calls":{"type":"array","maxItems":0},"answer":text(65536)}),
                    &["calls", "answer"],
                )];
                if !calls.is_empty() {
                    variants.push(object(json!({"calls":{"type":"array","minItems":1,"maxItems":3,"items":{"oneOf":calls}},"answer":{"type":"null"}}),&["calls","answer"]));
                }
                ProtocolContract::Json(json!({"oneOf":variants}))
            }
        }
    }
}
