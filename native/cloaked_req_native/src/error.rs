use std::{collections::HashMap, fmt};

use rustler::serde::SerdeTerm;
use rustler::{Encoder, Env, Term};
use serde_json::{Value, json};

use crate::response::RawHeaderValue;

pub struct NativeError {
    pub type_name: &'static str,
    pub message: &'static str,
    pub details: Value,
    proxy_headers: Option<HashMap<String, Vec<RawHeaderValue>>>,
}

impl NativeError {
    pub fn new(type_name: &'static str, message: &'static str, details: Value) -> Self {
        Self {
            type_name,
            message,
            details,
            proxy_headers: None,
        }
    }
    pub fn with_proxy_headers(mut self, headers: &wreq::header::HeaderMap) -> Self {
        self.proxy_headers = Some(
            headers
                .keys()
                .map(|name| {
                    let values = headers
                        .get_all(name)
                        .iter()
                        .cloned()
                        .map(RawHeaderValue)
                        .collect();
                    (name.as_str().to_owned(), values)
                })
                .collect(),
        );
        self
    }
}

impl fmt::Debug for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeError")
            .field("type_name", &self.type_name)
            .field("message", &self.message)
            .field("details", &self.details)
            .finish_non_exhaustive()
    }
}

/// Encodes as a string-keyed map, which `CloakedReq.Native` turns into a
/// `%CloakedReq.Error{}`.
impl Encoder for NativeError {
    fn encode<'a>(&self, env: Env<'a>) -> Term<'a> {
        let error = SerdeTerm(json!({
            "type": self.type_name,
            "message": self.message,
            "details": self.details,
        }))
        .encode(env);

        match &self.proxy_headers {
            Some(headers) => {
                let details = error
                    .map_get("details")
                    .expect("error contains details")
                    .map_put("headers", headers.encode(env))
                    .expect("details is a map");
                error
                    .map_put("details", details)
                    .expect("error is a map")
            }
            None => error,
        }
    }
}
