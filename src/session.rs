use std::collections::HashSet;

use crate::message::{WireQuery, decode_dns, from_json};
use crate::{Error, MAX_DNS_BYTES, Query, Response, Status};

#[derive(Debug)]
pub enum Incoming {
    Query(Query),
    Reply(Response),
}

#[derive(Debug)]
pub struct Server {
    pending: HashSet<u32>,
    max_pending: usize,
    max_dns_bytes: usize,
}

impl Server {
    pub fn new(max_pending: usize, max_dns_bytes: usize) -> Result<Self, Error> {
        if !(12..=MAX_DNS_BYTES).contains(&max_dns_bytes) {
            return Err(Error::InvalidLimit);
        }
        Ok(Self {
            pending: HashSet::new(),
            max_pending,
            max_dns_bytes,
        })
    }

    pub fn receive(&mut self, text: &str) -> Result<Incoming, Error> {
        let WireQuery { id, dns } = from_json(text)?;
        if self.pending.contains(&id) {
            return Err(Error::DuplicateId);
        }
        let status = match decode_dns(&dns, self.max_dns_bytes, false) {
            Err(_) => Status::InvalidQuery,
            Ok(_) if self.pending.len() >= self.max_pending => Status::Overloaded,
            Ok(dns) => {
                self.pending.insert(id);
                return Ok(Incoming::Query(Query { id, dns }));
            }
        };
        Ok(Incoming::Reply(Response::Failure { id, status }))
    }

    pub fn finish(&mut self, response: &Response) -> Result<String, Error> {
        if !self.pending.contains(&response.id()) {
            return Err(Error::UnknownId);
        }
        let text = response.to_text()?;
        self.pending.remove(&response.id());
        Ok(text)
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }
}

#[derive(Debug)]
pub struct Client {
    pending: HashSet<u32>,
    max_pending: usize,
}

impl Client {
    pub fn new(max_pending: usize) -> Self {
        Self {
            pending: HashSet::new(),
            max_pending,
        }
    }

    pub fn send(&mut self, query: &Query) -> Result<String, Error> {
        if self.pending.contains(&query.id) {
            return Err(Error::DuplicateId);
        }
        if self.pending.len() >= self.max_pending {
            return Err(Error::Capacity);
        }
        let text = query.to_text()?;
        self.pending.insert(query.id);
        Ok(text)
    }

    pub fn receive(&mut self, text: &str) -> Result<Response, Error> {
        let response = Response::from_text(text)?;
        if !self.pending.remove(&response.id()) {
            return Err(Error::UnknownId);
        }
        Ok(response)
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }
}
