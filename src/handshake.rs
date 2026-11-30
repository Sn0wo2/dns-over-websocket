use std::fmt;

use subtle::Choice;

use crate::utils::{constant_time_eq_unique, header_values};
use crate::{PATH, SUBPROTOCOL};

#[derive(Clone, Default)]
pub struct Auth {
    pub path: Option<String>,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
}

pub struct Request<'a> {
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a [(&'a str, &'a str)],
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Auth").finish_non_exhaustive()
    }
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerHandshakeError {
    NotFound,
    Forbidden,
    UnsupportedProtocol,
}

impl ServerHandshakeError {
    pub const fn status_code(self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::Forbidden => 403,
            Self::UnsupportedProtocol => 400,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientHandshakeError {
    MissingProtocol,
    InvalidProtocol,
}

pub fn validate_server_request(
    auth: &Auth,
    request: &Request<'_>,
) -> Result<(), ServerHandshakeError> {
    if request.path != auth.path.as_deref().unwrap_or(PATH) {
        return Err(ServerHandshakeError::NotFound);
    }

    let query = request.query.unwrap_or_default().as_bytes();
    let mut matched = Choice::from(1);
    for (name, expected) in &auth.query {
        matched &= constant_time_eq_unique(
            form_urlencoded::parse(query)
                .filter(|(key, _)| key == name)
                .map(|(_, value)| value),
            expected,
        );
    }
    for (name, expected) in &auth.headers {
        matched &= constant_time_eq_unique(header_values(request.headers, name), expected);
    }
    if !bool::from(matched) {
        return Err(ServerHandshakeError::Forbidden);
    }

    if !header_values(request.headers, "sec-websocket-protocol")
        .flat_map(|value| value.split(','))
        .any(|protocol| protocol.trim_matches([' ', '\t']) == SUBPROTOCOL)
    {
        return Err(ServerHandshakeError::UnsupportedProtocol);
    }

    Ok(())
}

pub fn validate_client_response(headers: &[(&str, &str)]) -> Result<(), ClientHandshakeError> {
    let mut protocols = header_values(headers, "sec-websocket-protocol");
    match (protocols.next(), protocols.next()) {
        (None, _) => Err(ClientHandshakeError::MissingProtocol),
        (Some(SUBPROTOCOL), None) => Ok(()),
        _ => Err(ClientHandshakeError::InvalidProtocol),
    }
}
