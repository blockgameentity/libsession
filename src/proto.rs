/// Protobuf `Content` envelope used in Session DMs.
#[derive(prost::Message)]
pub struct Content {
    #[prost(message, optional, tag = "1")]
    pub data_message: Option<DataMessage>,
}

/// Protobuf `DataMessage` — the primary message payload.
#[derive(prost::Message)]
pub struct DataMessage {
    #[prost(string, optional, tag = "1")]
    pub body: Option<String>,
}

/// Decode a protobuf `Content` envelope and return the `DataMessage` body, if present.
pub fn extract_body(content_bytes: &[u8]) -> Option<String> {
    use prost::Message;
    Content::decode(content_bytes).ok()?.data_message?.body
}
