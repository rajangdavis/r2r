//! Declarative SSE realtime channels, Web Push, and signed webhooks (Wave T7C).

use crate::ir::AxumIr;
use crate::ir_auth::RouteAuthGuard;
use serde::{Deserialize, Serialize};

/// Default broadcast channel ring-buffer capacity.
pub const DEFAULT_CHANNEL_BUFFER: usize = 64;
/// Default SSE keep-alive interval in seconds.
pub const DEFAULT_CHANNEL_KEEP_ALIVE_SECS: u64 = 15;
/// Default VAPID push TTL in seconds (1 hour).
pub const DEFAULT_WEB_PUSH_TTL_SECS: u32 = 3600;
/// Default outbound push request timeout in seconds.
pub const DEFAULT_WEB_PUSH_TIMEOUT_SECS: u64 = 10;
/// Default webhook HMAC replay tolerance in seconds (5 minutes).
pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: u64 = 300;
/// Default outbound webhook request timeout in seconds.
pub const DEFAULT_WEBHOOK_TIMEOUT_SECS: u64 = 10;
/// Default webhook HMAC signature header name.
pub const DEFAULT_SIGNATURE_HEADER: &str = "X-Sokuryu-Signature";
/// Default webhook timestamp header name.
pub const DEFAULT_TIMESTAMP_HEADER: &str = "X-Sokuryu-Timestamp";
/// Default outbound webhook event-name header.
pub const DEFAULT_EVENT_HEADER: &str = "X-Sokuryu-Event";
/// Default VAPID public key environment variable.
pub const DEFAULT_VAPID_PUBLIC_KEY_ENV: &str = "VAPID_PUBLIC_KEY";
/// Default VAPID private key environment variable.
pub const DEFAULT_VAPID_PRIVATE_KEY_ENV: &str = "VAPID_PRIVATE_KEY";

/// Top-level T7C configuration (channel, web_push, webhook declarations).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct T7cConfig {
    /// Declared SSE realtime channels.
    #[serde(default)]
    pub channels: Vec<ChannelSpec>,
    /// Optional Web Push (VAPID) configuration.
    #[serde(default)]
    pub web_push: Option<WebPushSpec>,
    /// Signed inbound webhooks (HMAC-verified POST endpoints).
    #[serde(default)]
    pub inbound_webhooks: Vec<InboundWebhookSpec>,
    /// Signed outbound webhooks (HMAC-signed delivery targets).
    #[serde(default)]
    pub outbound_webhooks: Vec<OutboundWebhookSpec>,
}

/// Declared SSE realtime channel: channel :name, path: "/events/:room", ...
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSpec {
    /// Snake_case channel identifier.
    pub name: String,
    /// Axum-style path with optional :param segments.
    pub path: String,
    /// Path parameter (or static topic) used to select the broadcast topic.
    #[serde(default)]
    pub topic_param: Option<String>,
    /// SSE keep-alive interval in seconds.
    pub keep_alive_secs: u64,
    /// Broadcast channel capacity (number of buffered messages).
    pub buffer: usize,
    /// Route-style authorization guard applied to the SSE endpoint.
    #[serde(default)]
    pub auth_guard: RouteAuthGuard,
    /// Owning feature pack, when declared inside a pack block.
    #[serde(default)]
    pub pack: Option<String>,
}

impl Default for ChannelSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            path: String::new(),
            topic_param: None,
            keep_alive_secs: DEFAULT_CHANNEL_KEEP_ALIVE_SECS,
            buffer: DEFAULT_CHANNEL_BUFFER,
            auth_guard: RouteAuthGuard::default(),
            pack: None,
        }
    }
}

impl ChannelSpec {
    /// Topic selector: the explicit topic_param, otherwise the channel name.
    pub fn topic(&self) -> &str {
        self.topic_param.as_deref().unwrap_or(self.name.as_str())
    }
}

/// Web Push (VAPID ES256 + RFC 8291/8188 ECE) configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebPushSpec {
    /// VAPID subject: a mailto: or https:// URI.
    pub subject: String,
    /// Environment variable holding the VAPID public key.
    pub public_key_env: String,
    /// Environment variable holding the VAPID private key.
    pub private_key_env: String,
    /// Push message TTL in seconds.
    pub ttl_secs: u32,
    /// Outbound push request timeout in seconds.
    pub timeout_secs: u64,
    /// Allow plain-HTTP loopback push endpoints (local E2E testing only).
    #[serde(default)]
    pub allow_http_local: bool,
}

impl Default for WebPushSpec {
    fn default() -> Self {
        Self {
            subject: String::new(),
            public_key_env: DEFAULT_VAPID_PUBLIC_KEY_ENV.to_string(),
            private_key_env: DEFAULT_VAPID_PRIVATE_KEY_ENV.to_string(),
            ttl_secs: DEFAULT_WEB_PUSH_TTL_SECS,
            timeout_secs: DEFAULT_WEB_PUSH_TIMEOUT_SECS,
            allow_http_local: false,
        }
    }
}

/// Signed inbound webhook: webhook :name, path: "/hooks/x", secret_env: "...".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundWebhookSpec {
    /// Snake_case webhook identifier.
    pub name: String,
    /// Inbound POST path (starts with a slash).
    pub path: String,
    /// Environment variable holding the HMAC shared secret.
    pub secret_env: String,
    /// Header carrying the HMAC signature.
    pub signature_header: String,
    /// Header carrying the signed timestamp.
    pub timestamp_header: String,
    /// Allowed timestamp skew in seconds.
    pub tolerance_secs: u64,
    /// Raw handler body source (including do ... end), when provided.
    #[serde(default)]
    pub body: Option<String>,
    /// Owning feature pack, when declared inside a pack block.
    #[serde(default)]
    pub pack: Option<String>,
}

impl Default for InboundWebhookSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            path: String::new(),
            secret_env: String::new(),
            signature_header: DEFAULT_SIGNATURE_HEADER.to_string(),
            timestamp_header: DEFAULT_TIMESTAMP_HEADER.to_string(),
            tolerance_secs: DEFAULT_WEBHOOK_TOLERANCE_SECS,
            body: None,
            pack: None,
        }
    }
}

/// Signed outbound webhook: webhook :name, url_env: "...", secret_env: "...".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundWebhookSpec {
    /// Snake_case webhook identifier.
    pub name: String,
    /// Environment variable holding the destination URL.
    pub url_env: String,
    /// Environment variable holding the HMAC shared secret.
    pub secret_env: String,
    /// Header carrying the HMAC signature.
    pub signature_header: String,
    /// Header carrying the signed timestamp.
    pub timestamp_header: String,
    /// Header carrying the event name.
    pub event_header: String,
    /// Outbound request timeout in seconds.
    pub timeout_secs: u64,
    /// Allow plain-HTTP loopback destinations (local E2E testing only).
    #[serde(default)]
    pub allow_http_local: bool,
    /// Owning feature pack, when declared inside a pack block.
    #[serde(default)]
    pub pack: Option<String>,
}

impl Default for OutboundWebhookSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            url_env: String::new(),
            secret_env: String::new(),
            signature_header: DEFAULT_SIGNATURE_HEADER.to_string(),
            timestamp_header: DEFAULT_TIMESTAMP_HEADER.to_string(),
            event_header: DEFAULT_EVENT_HEADER.to_string(),
            timeout_secs: DEFAULT_WEBHOOK_TIMEOUT_SECS,
            allow_http_local: false,
            pack: None,
        }
    }
}

impl AxumIr {
    /// Return true when at least one SSE channel is declared.
    pub fn has_channels(&self) -> bool {
        !self.t7c.channels.is_empty()
    }

    /// Return true when Web Push (VAPID) is declared.
    pub fn has_web_push(&self) -> bool {
        self.t7c.web_push.is_some()
    }

    /// Return true when at least one signed inbound webhook is declared.
    pub fn has_inbound_webhooks(&self) -> bool {
        !self.t7c.inbound_webhooks.is_empty()
    }

    /// Return true when at least one signed outbound webhook is declared.
    pub fn has_outbound_webhooks(&self) -> bool {
        !self.t7c.outbound_webhooks.is_empty()
    }

    /// Return true when inbound/outbound webhooks exist or a body delivers one.
    pub fn has_webhooks(&self) -> bool {
        self.has_inbound_webhooks() || self.has_outbound_webhooks() || self.body_calls_deliver_webhook()
    }

    /// Return true when any T7C feature needs an outbound HTTPS client.
    pub fn needs_http_client(&self) -> bool {
        self.has_web_push() || self.has_outbound_webhooks() || self.body_calls_deliver_webhook()
    }

    /// Return true when any T7C declaration is present.
    pub fn has_t7c(&self) -> bool {
        self.has_channels() || self.has_web_push() || self.has_webhooks()
    }

    /// Return true when a route/controller/webhook/service body calls the webhook deliverer.
    pub fn body_calls_deliver_webhook(&self) -> bool {
        fn hit(body: &str) -> bool {
            body.contains("deliver_webhook(") || body.contains("webhooks::deliver")
        }
        self.routes.iter().any(|r| hit(&r.body_source))
            || self.not_found.as_ref().is_some_and(|r| hit(&r.body_source))
            || self.controllers.iter().any(|c| c.defs.iter().any(|d| hit(&d.body_source)))
            || self.t7c.inbound_webhooks.iter().any(|w| w.body.as_deref().is_some_and(hit))
            || self.packs_cfg.services.iter().any(|s| hit(&s.body_source))
    }
}
