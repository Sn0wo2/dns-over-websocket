#![allow(clippy::exhaustive_enums, clippy::exhaustive_structs, clippy::pub_use)]

pub mod handshake;
mod message;
mod session;
mod utils;

pub use message::{Error, Query, Response, Status, validate_dns};
pub use session::{Client, Incoming, Server};

pub const PATH: &str = "/ws-dns-query";
pub const SUBPROTOCOL: &str = "v1.dns-ws";
pub const MAX_DNS_BYTES: usize = 65_535;
