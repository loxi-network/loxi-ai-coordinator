use crate::{ai, core as c, Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;

pub const MAX_DECISION_BYTES: usize = 128 * 1024;
pub const MAX_PARALLEL: usize = 3;
pub const MAX_ANSWER_BYTES: usize = 64 * 1024;

pub fn hex(bytes: &[u8]) -> String {
    const H: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 15) as usize] as char);
    }
    out
}
fn unhex(value: &str, max: usize) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 || value.len() / 2 > max {
        return Err(Error::Limit);
    }
    fn nibble(b: u8) -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(Error::Invalid),
        }
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|p| Ok(nibble(p[0])? << 4 | nibble(p[1])?))
        .collect()
}
pub fn parse_digest(value: &str) -> Result<c::Digest> {
    let bytes: [u8; 32] = unhex(value, 32)?.try_into().map_err(|_| Error::Invalid)?;
    if bytes == [0; 32] {
        return Err(Error::Invalid);
    }
    Ok(c::Digest(bytes))
}
pub(crate) fn token(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(crate) fn bounded_text(value: &str, max: usize, nonempty: bool) -> Result<()> {
    if value.len() > max || value.contains('\0') || (nonempty && value.trim().is_empty()) {
        return Err(Error::Invalid);
    }
    Ok(())
}

// Private coordinator snapshot representation; canonical contract frames,
// never a replacement JSON serialization of Core or AI wire records.
macro_rules! frame {
    ($name:ident, $module:ident) => {
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name<T: $module::Canonical>(pub T);
        impl<T: $module::Canonical> Serialize for $name<T> {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                let b = $module::encode(&self.0)
                    .map_err(|_| serde::ser::Error::custom("invalid canonical frame"))?;
                s.serialize_str(&hex(&b))
            }
        }
        impl<'de, T: $module::Canonical> Deserialize<'de> for $name<T> {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                let b = unhex(&s, $module::MAX_FRAME_BYTES)
                    .map_err(|_| serde::de::Error::custom("invalid frame hex"))?;
                $module::decode(&b)
                    .map(Self)
                    .map_err(|_| serde::de::Error::custom("invalid canonical frame"))
            }
        }
    };
}
frame!(CoreFrame, c);
frame!(AiFrame, ai);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    NativeTools,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Finish {
    Stop,
    ToolCalls,
    Length,
    Other,
}

/// Raw adapter response, already extracted from the exact authenticated
/// provider call by the host. No choice of provider comes from this payload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
pub enum PrincipalReply {
    NativeTools {
        finish: Finish,
        content: Option<String>,
        calls: Vec<NativeCall>,
    },
    Json {
        finish: Finish,
        content: String,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub id: String,
    pub action: Action,
}
#[derive(Clone, PartialEq, Eq)]
pub enum Decision {
    Actions(Vec<Call>),
    Answer(String),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "name",
    content = "args",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Action {
    DiscoverOffers(SearchArgs),
    SpawnAgent(TaskArgs),
    StartTask(TaskArgs),
    TaskStatus(TaskIdArgs),
    TaskResult(TaskIdArgs),
    CancelTask(TaskIdArgs),
    InstructTask(MailArgs),
}
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SearchArgs {
    pub profile: Option<String>,
    pub selector: Option<String>,
    pub min_context_tokens: Option<u64>,
    pub operations: Vec<String>,
    pub input_modalities: Vec<String>,
    pub output_modalities: Vec<String>,
    pub capabilities: Vec<String>,
    pub available: Option<bool>,
    /// Effect number of a previously delivered page, never an external cursor.
    pub next_page_of: Option<u32>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "location", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Network { profile: String },
    Local { alias: String, profile: String },
}
impl Target {
    pub fn profile(&self) -> &str {
        match self {
            Self::Network { profile } | Self::Local { profile, .. } => profile,
        }
    }
    pub fn local(&self) -> bool {
        matches!(self, Self::Local { .. })
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskArgs {
    pub task_id: String,
    pub target: Target,
    pub objective: String,
    pub expected_result: Option<String>,
    pub parameters: OperationArgs,
    pub inputs: Vec<InputArgs>,
    pub outputs: Vec<OutputArgs>,
    pub required_capabilities: Vec<String>,
    pub runtime_ms: u64,
    pub retry_of: Option<String>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum OperationArgs {
    Llm {
        max_output_tokens: u16,
    },
    ImageGeneration {
        width: u16,
        height: u16,
        count: u8,
    },
    VideoGeneration {
        width: u16,
        height: u16,
        fps: u8,
        duration_ms: u32,
    },
    Render {
        width: u16,
        height: u16,
        frames: u16,
        fps: u8,
    },
    AudioGeneration {
        duration_ms: u32,
        sample_rate_hz: u32,
        channels: u8,
    },
    AudioTranscription {
        max_output_tokens: u16,
    },
    Compute {
        timeout_ms: u32,
        memory_mib: u16,
        cpu_threads: u8,
    },
}
impl OperationArgs {
    pub fn canonical(&self) -> ai::Parameters {
        match *self {
            Self::Llm { max_output_tokens } => ai::Parameters::Llm { max_output_tokens },
            Self::ImageGeneration {
                width,
                height,
                count,
            } => ai::Parameters::ImageGeneration {
                width,
                height,
                count,
            },
            Self::VideoGeneration {
                width,
                height,
                fps,
                duration_ms,
            } => ai::Parameters::VideoGeneration {
                width,
                height,
                fps,
                duration_ms,
            },
            Self::Render {
                width,
                height,
                frames,
                fps,
            } => ai::Parameters::Render {
                width,
                height,
                frames,
                fps,
            },
            Self::AudioGeneration {
                duration_ms,
                sample_rate_hz,
                channels,
            } => ai::Parameters::AudioGeneration {
                duration_ms,
                sample_rate_hz,
                channels,
            },
            Self::AudioTranscription { max_output_tokens } => {
                ai::Parameters::AudioTranscription { max_output_tokens }
            }
            Self::Compute {
                timeout_ms,
                memory_mib,
                cpu_threads,
            } => ai::Parameters::Compute {
                timeout_ms,
                memory_mib,
                cpu_threads,
            },
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputRole {
    Asset,
    Context,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputArgs {
    pub id: String,
    pub role: InputRole,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputKind {
    Text,
    Artifact,
    Reference,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputArgs {
    pub kind: OutputKind,
    pub media_type: String,
    pub max_bytes: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskIdArgs {
    pub task_id: String,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailArgs {
    pub task_id: String,
    pub instruction: String,
}

pub(crate) fn caps(names: &[String]) -> Result<Vec<ai::Capability>> {
    ordered(names, 3, |v| match v {
        "chat" => Ok(ai::Capability::Chat),
        "tools" => Ok(ai::Capability::Tools),
        "structured" => Ok(ai::Capability::Structured),
        _ => Err(Error::Invalid),
    })
}
fn modalities(names: &[String]) -> Result<Vec<ai::Modality>> {
    ordered(names, 8, |v| match v {
        "text" => Ok(ai::Modality::Text),
        "image" => Ok(ai::Modality::Image),
        "video" => Ok(ai::Modality::Video),
        "audio" => Ok(ai::Modality::Audio),
        "file" => Ok(ai::Modality::File),
        "mesh3d" => Ok(ai::Modality::Mesh3d),
        "vector" => Ok(ai::Modality::Vector),
        "binary" => Ok(ai::Modality::Binary),
        _ => Err(Error::Invalid),
    })
}
fn operations(names: &[String]) -> Result<Vec<ai::Operation>> {
    ordered(names, 12, |v| match v {
        "llm" => Ok(ai::Operation::Llm),
        "tool-calling" => Ok(ai::Operation::ToolCalling),
        "structured-output" => Ok(ai::Operation::StructuredOutput),
        "image-generation" => Ok(ai::Operation::ImageGeneration),
        "image-edit" => Ok(ai::Operation::ImageEdit),
        "video-generation" => Ok(ai::Operation::VideoGeneration),
        "video-edit" => Ok(ai::Operation::VideoEdit),
        "render" => Ok(ai::Operation::Render),
        "audio-generation" => Ok(ai::Operation::AudioGeneration),
        "audio-transcription" => Ok(ai::Operation::AudioTranscription),
        "embeddings" => Ok(ai::Operation::Embeddings),
        "compute" => Ok(ai::Operation::Compute),
        _ => Err(Error::Invalid),
    })
}
fn ordered<T: Ord>(names: &[String], max: usize, f: impl Fn(&str) -> Result<T>) -> Result<Vec<T>> {
    if names.len() > max {
        return Err(Error::Limit);
    }
    let mut v: Vec<T> = names.iter().map(|n| f(n)).collect::<Result<_>>()?;
    v.sort();
    if v.windows(2).any(|p| p[0] == p[1]) {
        return Err(Error::Conflict);
    }
    Ok(v)
}
pub fn profile_ref(id: &str) -> Result<c::ProfileRef> {
    Ok(c::ProfileRef {
        schema: c::QualifiedId {
            domain: c::Name::new("ai")?,
            name: c::Name::new("model-profile")?,
            version: 1,
        },
        identity: parse_digest(id)?,
    })
}
impl SearchArgs {
    pub fn filter(&self) -> Result<ai::ProfileFilter> {
        if self.next_page_of.is_some() {
            return Err(Error::Invalid);
        }
        let f = ai::ProfileFilter {
            profile: self.profile.as_deref().map(profile_ref).transpose()?,
            selector: self.selector.as_deref().map(parse_digest).transpose()?,
            context_tokens: self.min_context_tokens.map(|n| ai::CountRange {
                min: Some(n),
                max: None,
            }),
            required_operations: ai::List(operations(&self.operations)?),
            required_inputs: ai::List(modalities(&self.input_modalities)?),
            required_outputs: ai::List(modalities(&self.output_modalities)?),
            required_capabilities: ai::List(caps(&self.capabilities)?),
            availability: self.available.map(|v| {
                if v {
                    ai::AvailabilityFilter::Available
                } else {
                    ai::AvailabilityFilter::Unavailable
                }
            }),
            ..Default::default()
        };
        f.validate()?;
        Ok(f)
    }
    pub(crate) fn cursor_only(&self) -> bool {
        let mut other = self.clone();
        other.next_page_of = None;
        other == Self::default()
    }
}

// Parse the JSON envelope directly, preserving raw argument values until
// typed deserialization. No Value round trip that could collapse duplicate keys.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonDecision {
    calls: Vec<Box<RawValue>>,
    #[serde(deserialize_with = "explicit_answer")]
    answer: Option<String>,
}
// deserialize_with makes a missing field an error even though null is valid.
fn explicit_answer<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonCall {
    id: String,
    name: String,
    arguments: Box<RawValue>,
}
fn require_object(raw: &str) -> Result<()> {
    if !raw.trim_start().starts_with('{') {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn read_object<'a, T: Deserialize<'a>>(raw: &'a str) -> Result<T> {
    require_object(raw)?;
    serde_json::from_str(raw).map_err(|_| Error::Invalid)
}
// Check nested object positions without materializing a Value/map or changing
// the snapshot deserializer. The second, typed parse checks all keys/types,
// including duplicates, unknown fields and trailing bytes.
#[derive(Deserialize)]
struct TaskObjectShape {
    target: Box<RawValue>,
    parameters: Box<RawValue>,
    inputs: Vec<Box<RawValue>>,
    outputs: Vec<Box<RawValue>>,
}
fn read_task(raw: &str) -> Result<TaskArgs> {
    let shape: TaskObjectShape = read_object(raw)?;
    require_object(shape.target.get())?;
    require_object(shape.parameters.get())?;
    for item in shape.inputs.iter().chain(&shape.outputs) {
        require_object(item.get())?;
    }
    read_object(raw)
}
fn parse_action(name: &str, args: &str) -> Result<Action> {
    if args.len() > MAX_DECISION_BYTES {
        return Err(Error::Limit);
    }
    Ok(match name {
        "discover_offers" => Action::DiscoverOffers(read_object(args)?),
        "spawn_agent" => Action::SpawnAgent(read_task(args)?),
        "start_task" => Action::StartTask(read_task(args)?),
        "task_status" => Action::TaskStatus(read_object(args)?),
        "task_result" => Action::TaskResult(read_object(args)?),
        "cancel_task" => Action::CancelTask(read_object(args)?),
        "instruct_task" => Action::InstructTask(read_object(args)?),
        _ => return Err(Error::Unsupported),
    })
}
fn calls(v: impl IntoIterator<Item = Result<Call>>) -> Result<Decision> {
    let mut result = Vec::new();
    for call in v {
        if result.len() >= MAX_PARALLEL {
            return Err(Error::Limit);
        }
        let call = call?;
        token(&call.id)?;
        if result.iter().any(|c: &Call| c.id == call.id) {
            return Err(Error::Conflict);
        }
        result.push(call);
    }
    if result.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(Decision::Actions(result))
}
fn answer(text: String) -> Result<Decision> {
    bounded_text(&text, MAX_ANSWER_BYTES, true)?;
    Ok(Decision::Answer(text))
}
pub fn normalize(protocol: Protocol, reply: &PrincipalReply) -> Result<Decision> {
    check_reply_size(reply)?;
    match (protocol, reply) {
        (
            Protocol::NativeTools,
            PrincipalReply::NativeTools {
                finish,
                content,
                calls: raw,
            },
        ) => {
            let n = raw
                .iter()
                .try_fold(content.as_ref().map_or(0, String::len), |n, c| {
                    n.checked_add(c.id.len())?
                        .checked_add(c.name.len())?
                        .checked_add(c.arguments.len())
                })
                .ok_or(Error::Limit)?;
            if n > MAX_DECISION_BYTES || raw.len() > MAX_PARALLEL {
                return Err(Error::Limit);
            }
            match finish {
                Finish::ToolCalls
                    if !raw.is_empty() && content.as_ref().is_none_or(|s| s.trim().is_empty()) =>
                {
                    calls(raw.iter().map(|c| {
                        Ok(Call {
                            id: c.id.clone(),
                            action: parse_action(&c.name, &c.arguments)?,
                        })
                    }))
                }
                Finish::Stop if raw.is_empty() => answer(content.clone().ok_or(Error::Invalid)?),
                _ => Err(Error::Invalid),
            }
        }
        (
            Protocol::Json,
            PrincipalReply::Json {
                finish: Finish::Stop,
                content,
            },
        ) => {
            if content.len() > MAX_DECISION_BYTES {
                return Err(Error::Limit);
            }
            let d: JsonDecision = read_object(content)?;
            if d.calls.is_empty() {
                answer(d.answer.ok_or(Error::Invalid)?)
            } else if d.answer.is_none() {
                calls(d.calls.into_iter().map(|c| {
                    let c: JsonCall = read_object(c.get())?;
                    Ok(Call {
                        id: c.id,
                        action: parse_action(&c.name, c.arguments.get())?,
                    })
                }))
            } else {
                Err(Error::Invalid)
            }
        }
        _ => Err(Error::Invalid),
    }
}

pub(crate) fn check_reply_size(reply: &PrincipalReply) -> Result<()> {
    match reply {
        PrincipalReply::NativeTools { content, calls, .. } => {
            if calls.len() > MAX_PARALLEL {
                return Err(Error::Limit);
            }
            let n = calls
                .iter()
                .try_fold(content.as_ref().map_or(0, String::len), |n, c| {
                    n.checked_add(c.id.len())?
                        .checked_add(c.name.len())?
                        .checked_add(c.arguments.len())
                })
                .ok_or(Error::Limit)?;
            if n > MAX_DECISION_BYTES {
                return Err(Error::Limit);
            }
        }
        PrincipalReply::Json { content, .. } if content.len() > MAX_DECISION_BYTES => {
            return Err(Error::Limit)
        }
        _ => {}
    }
    Ok(())
}
