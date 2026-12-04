//! WebSocket 连接层与部署治理。
//!
//! - [`transport`]：多候选竞速拨号 + ECH 优先/回退（连接层）；
//! - [`pipeline`]：CONNECT 提前应答 + 缓冲重放 + 透明重拨（协议层）；
//! - [`pool`]：预建池（消除每隧道握手延迟）；
//! - [`servermode`]：Worker/DO 部署探测（决定池与竞速档位）；
//! - [`quota`]：DO 免费额度熔断。

pub mod pipeline;
pub mod pool;
pub mod quota;
pub mod servermode;
pub mod transport;
