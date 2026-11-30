use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use domain::base::Message;
use domain::base::wire::ParseError;
use domain::rdata::AllRecordData;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::MAX_DNS_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid protocol message")]
    InvalidMessage,
    #[error("invalid DNS message")]
    InvalidDns,
    #[error("request ID is already pending")]
    DuplicateId,
    #[error("request ID is not pending")]
    UnknownId,
    #[error("pending request limit reached")]
    Capacity,
    #[error("invalid DNS message size limit")]
    InvalidLimit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    InvalidQuery,
    UpstreamFailure,
    Timeout,
    Overloaded,
    InternalError,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub id: u32,
    pub dns: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    Success { id: u32, dns: Vec<u8> },
    Failure { id: u32, status: Status },
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireQuery {
    pub(crate) id: u32,
    pub(crate) dns: String,
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
enum WireResponse {
    Success { id: u32, dns: String },
    InvalidQuery { id: u32 },
    UpstreamFailure { id: u32 },
    Timeout { id: u32 },
    Overloaded { id: u32 },
    InternalError { id: u32 },
}

pub fn validate_dns(bytes: &[u8], response: bool) -> Result<(), Error> {
    let message = Message::from_slice(bytes).map_err(|_| Error::InvalidDns)?;
    let parsed_len = || -> Result<usize, ParseError> {
        let mut questions = message.question();
        for question in &mut questions {
            question?;
        }
        let mut section = questions.answer()?;
        loop {
            for record in &mut section {
                record?.into_any_record::<AllRecordData<_, _>>()?;
            }
            match section.next_section()? {
                Some(next) => section = next,
                None => return Ok(section.pos()),
            }
        }
    };
    if bytes.len() <= MAX_DNS_BYTES
        && message.header().qr() == response
        && parsed_len() == Ok(bytes.len())
    {
        Ok(())
    } else {
        Err(Error::InvalidDns)
    }
}

pub(crate) fn decode_dns(text: &str, limit: usize, response: bool) -> Result<Vec<u8>, Error> {
    if text.len() > (limit * 4).div_ceil(3) {
        return Err(Error::InvalidDns);
    }
    let dns = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Error::InvalidDns)?;
    validate_dns(&dns, response)?;
    Ok(dns)
}

pub(crate) fn from_json<T: DeserializeOwned>(text: &str) -> Result<T, Error> {
    if !text.trim_ascii_start().starts_with('{') {
        return Err(Error::InvalidMessage);
    }
    serde_json::from_str(text).map_err(|_| Error::InvalidMessage)
}

impl Query {
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let WireQuery { id, dns } = from_json(text)?;
        Ok(Self {
            id,
            dns: decode_dns(&dns, MAX_DNS_BYTES, false)?,
        })
    }

    pub fn to_text(&self) -> Result<String, Error> {
        validate_dns(&self.dns, false)?;
        serde_json::to_string(&WireQuery {
            id: self.id,
            dns: URL_SAFE_NO_PAD.encode(&self.dns),
        })
        .map_err(|_| Error::InvalidMessage)
    }

    pub async fn resolve<F, Fut>(self, exchange: F) -> Response
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, Status>>,
    {
        let Self { id, dns } = self;
        match exchange(dns).await {
            Ok(dns) if validate_dns(&dns, true).is_ok() => Response::Success { id, dns },
            Ok(_) => Response::Failure {
                id,
                status: Status::UpstreamFailure,
            },
            Err(status) => Response::Failure { id, status },
        }
    }
}

impl Response {
    pub const fn id(&self) -> u32 {
        match *self {
            Self::Success { id, .. } | Self::Failure { id, .. } => id,
        }
    }

    pub fn from_text(text: &str) -> Result<Self, Error> {
        let (id, status) = match from_json(text)? {
            WireResponse::Success { id, dns } => {
                return Ok(Self::Success {
                    id,
                    dns: decode_dns(&dns, MAX_DNS_BYTES, true)?,
                });
            }
            WireResponse::InvalidQuery { id } => (id, Status::InvalidQuery),
            WireResponse::UpstreamFailure { id } => (id, Status::UpstreamFailure),
            WireResponse::Timeout { id } => (id, Status::Timeout),
            WireResponse::Overloaded { id } => (id, Status::Overloaded),
            WireResponse::InternalError { id } => (id, Status::InternalError),
        };
        Ok(Self::Failure { id, status })
    }

    pub fn to_text(&self) -> Result<String, Error> {
        serde_json::to_string(&match *self {
            Self::Success { id, ref dns } => {
                validate_dns(dns, true)?;
                WireResponse::Success {
                    id,
                    dns: URL_SAFE_NO_PAD.encode(dns),
                }
            }
            Self::Failure { id, status } => match status {
                Status::InvalidQuery => WireResponse::InvalidQuery { id },
                Status::UpstreamFailure => WireResponse::UpstreamFailure { id },
                Status::Timeout => WireResponse::Timeout { id },
                Status::Overloaded => WireResponse::Overloaded { id },
                Status::InternalError => WireResponse::InternalError { id },
            },
        })
        .map_err(|_| Error::InvalidMessage)
    }
}
