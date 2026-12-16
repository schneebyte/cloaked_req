use rustler::types::binary::Binary;
use rustler::{Decoder, NifMap, NifResult, Term};

/// A request header value as raw bytes, so a Latin-1 value goes out unchanged.
/// `HeaderValue` rejects the bytes that are invalid on the wire.
#[derive(Debug)]
pub struct RawHeaderBytes(pub Vec<u8>);

impl<'a> Decoder<'a> for RawHeaderBytes {
    fn decode(term: Term<'a>) -> NifResult<Self> {
        Ok(Self(Binary::from_term(term)?.as_slice().to_vec()))
    }
}

/// A DER-encoded certificate. `CloakedReq.Request` decodes the PEM file and
/// sends each certificate on its own, so an invalid one fails the build of the
/// trust store instead of being skipped.
#[derive(Debug)]
pub struct DerCertificate(pub Vec<u8>);

impl<'a> Decoder<'a> for DerCertificate {
    fn decode(term: Term<'a>) -> NifResult<Self> {
        Ok(Self(Binary::from_term(term)?.as_slice().to_vec()))
    }
}

#[derive(Debug, NifMap)]
#[rustler(decode)]
pub struct NativeProxyConfig {
    pub url: String,
    pub headers: Vec<(String, RawHeaderBytes)>,
}

#[derive(Debug, NifMap)]
#[rustler(decode)]
pub struct NativeRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, RawHeaderBytes)>,
    /// Wire order of header names. Req keeps headers in a map, so the order
    /// the caller wants has to travel separately.
    pub header_order: Option<Vec<String>>,
    pub receive_timeout_ms: u64,
    pub connect_timeout_ms: u64,
    pub proxy: Option<NativeProxyConfig>,
    pub emulation: Option<String>,
    pub default_headers: bool,
    pub insecure_skip_verify: bool,
    /// Trust anchors that replace the default roots. `Some` builds a client
    /// for this request alone, outside the shared client cache.
    pub ca_certs: Option<Vec<DerCertificate>>,
    pub max_body_size_bytes: Option<u64>,
    pub local_address: Option<String>,
}

#[derive(Debug, NifMap)]
#[rustler(decode)]
pub struct NativePoolConfig {
    pub emulation: Option<String>,
    pub insecure_skip_verify: bool,
    /// Trust anchors that replace the default roots for this pool's client.
    pub ca_certs: Option<Vec<DerCertificate>>,
    pub connect_timeout_ms: u64,
    pub pool_idle_timeout_ms: Option<u64>,
}
