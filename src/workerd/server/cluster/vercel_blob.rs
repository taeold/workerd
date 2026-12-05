// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Vercel Blob's implementation of [`Store`], so a `workerd` cluster can store
//! its state in a Vercel Blob store (`vercel-blob://<store-id>[/<prefix>]`)
//! without an AWS or Google Cloud account.
//!
//! Credentials come from `BLOB_READ_WRITE_TOKEN` (standard Vercel Blob token,
//! `vercel_blob_rw_<storeId>_<secret>`). Writes go to Vercel's Blob API
//! (`https://vercel.com/api/blob` or `VERCEL_BLOB_API_URL`) with
//! `x-allow-overwrite: 0` (`Guard::Absent`) or `x-if-match: <etag>`
//! (`Guard::Match`); reads go directly to the store's data origin
//! (`https://<storeId>.private.blob.vercel-storage.com/<key>?cache=0` or
//! `VERCEL_BLOB_DATA_URL`) so every read bypasses edge caching for strong
//! read-after-write consistency.

use std::cell::Cell;
use std::path::Path;
use std::time::Duration;
use std::time::SystemTime;

use bytes::Bytes;
use serde::Deserialize;

use crate::Error;
use crate::Result;
use crate::bucket::Entry;
use crate::bucket::Guard;
use crate::bucket::Store;
use crate::bucket::Version;
use crate::client::encode;
use crate::client::iso_ms;
use crate::client::skew_ms;
use crate::client::unquote;
use crate::http::Call;
use crate::http::Failure;
use crate::http::Http;
use crate::http::HttpError;
use crate::http::HttpResponse;
use crate::http::Payload;

const DEFAULT_API_URL: &str = "https://vercel.com/api/blob";
const API_VERSION: &str = "13";
const DEFAULT_ACCESS: &str = "private";
const BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: u32 = 8;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_ERROR_TEXT: usize = 200;

/// A Vercel Blob store's client.
pub struct VercelBlob {
    http: Http,
    api_url: String,
    data_url: String,
    store_id: String,
    access: String,
    token: String,
    skew_ms: Cell<Option<i64>>,
    backoff: Duration,
}

impl VercelBlob {
    /// `url` is `vercel-blob://<store-id>[/<prefix>]`; answers the client and
    /// the prefix. `<store-id>` may be `store_<id>`, `<id>`, or `auto` (which
    /// derives the store ID from `BLOB_READ_WRITE_TOKEN`).
    pub fn new(url: &str, options: &[(String, String)]) -> Result<(Self, String)> {
        let env = |name: &str| std::env::var(name).ok();
        Self::with_env(url, options, &env)
    }

    pub(crate) fn with_env(
        url: &str,
        options: &[(String, String)],
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<(Self, String)> {
        let (store_arg, prefix) = parse_url(url)?;
        if let Some((name, _)) = options.first() {
            return Err(Error::Config(format!(
                "a vercel-blob:// bucket takes no bucketOptions, but {name} is set: \
                 its credentials come from BLOB_READ_WRITE_TOKEN"
            )));
        }
        let env = |name: &str| env(name).filter(|v| !v.is_empty());
        let token = env("BLOB_READ_WRITE_TOKEN").ok_or_else(|| {
            Error::Config(
                "vercel-blob:// requires BLOB_READ_WRITE_TOKEN in the environment".into(),
            )
        })?;
        let token_store = parse_token_store_id(&token);
        let raw_id = if store_arg == "auto" {
            token_store.ok_or_else(|| {
                Error::Config(
                    "vercel-blob://auto could not extract store ID from BLOB_READ_WRITE_TOKEN"
                        .into(),
                )
            })?
        } else {
            store_arg.strip_prefix("store_").unwrap_or(&store_arg).to_owned()
        };
        if raw_id.is_empty() {
            return Err(Error::Config(format!(
                "{url}: expected a store ID in vercel-blob://<store-id>[/<prefix>]"
            )));
        }
        let store_id = format!("store_{raw_id}");
        let short_id = raw_id.to_ascii_lowercase();
        let access = env("VERCEL_BLOB_ACCESS").unwrap_or_else(|| DEFAULT_ACCESS.to_owned());
        if access != "private" && access != "public" {
            return Err(Error::Config(format!(
                "VERCEL_BLOB_ACCESS must be \"private\" or \"public\", got {access:?}"
            )));
        }
        let api_url = env("VERCEL_BLOB_API_URL")
            .unwrap_or_else(|| DEFAULT_API_URL.to_owned())
            .trim_end_matches('/')
            .to_owned();
        let data_url = env("VERCEL_BLOB_DATA_URL")
            .unwrap_or_else(|| format!("https://{short_id}.{access}.blob.vercel-storage.com"))
            .trim_end_matches('/')
            .to_owned();
        let http = Http::new().map_err(|e| Error::Config(e.to_string()))?;
        Ok((
            Self {
                http,
                api_url,
                data_url,
                store_id,
                access,
                token,
                skew_ms: Cell::new(None),
                backoff: BACKOFF,
            },
            prefix,
        ))
    }

    #[cfg(test)]
    #[must_use]
    pub const fn backoff(mut self, pause: Duration) -> Self {
        self.backoff = pause;
        self
    }

    #[cfg(test)]
    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    #[cfg(test)]
    pub fn data_url(&self) -> &str {
        &self.data_url
    }

    #[cfg(test)]
    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    fn data_object_url(&self, key: &str) -> String {
        format!("{}/{}", self.data_url, encode(key, false))
    }

    fn api_headers(&self) -> Vec<(String, String)> {
        vec![
            ("authorization".into(), format!("Bearer {}", self.token)),
            ("x-api-version".into(), API_VERSION.into()),
            ("x-vercel-blob-store-id".into(), self.store_id.clone()),
        ]
    }

    async fn exchange(
        &self,
        call: &Call<'_>,
        url: &str,
        headers: Vec<(String, String)>,
        guard: Option<&Guard>,
        what: &str,
    ) -> Result<Sent> {
        let mut pause = self.backoff;
        let mut maybe_applied = false;
        loop {
            let once = || self.send_once(call, url, headers.clone());
            let settled = |response: &HttpResponse| settles(guard, response);
            let attempt = crate::http::attempt(call, || what.to_owned(), settled, once).await;
            maybe_applied |= attempt.sent_twice;
            let response = match attempt.answer {
                Ok(response) => response,
                Err(error)
                    if error.failure != Failure::Other && pause <= self.backoff * MAX_BACKOFF =>
                {
                    tracing::warn!("cluster: {what} got no answer: {error}; sending it again");
                    maybe_applied |= error.failure == Failure::Lost;
                    tokio::time::sleep(pause).await;
                    pause *= 2;
                    continue;
                }
                Err(error) => return Err(Error::Http(format!("{what}: {}", error.message))),
            };
            if !matches!(response.status, 429 | 503) || pause > self.backoff * MAX_BACKOFF {
                return Ok(Sent {
                    response,
                    maybe_applied,
                });
            }
            maybe_applied = true;
            tokio::time::sleep(pause).await;
            pause *= 2;
        }
    }

    async fn send_once(
        &self,
        call: &Call<'_>,
        url: &str,
        headers: Vec<(String, String)>,
    ) -> std::result::Result<HttpResponse, HttpError> {
        let (method, body) = (call.method, call.body.clone());
        let headers = headers.into_iter().flat_map(<[String; 2]>::from).collect();
        let size = match &body {
            Payload::Bytes(bytes) => bytes.len() as u64,
            Payload::File(path) => std::fs::metadata(path).map_or(0, |m| m.len()),
        };
        let head = REQUEST_TIMEOUT + Duration::from_secs(size >> 20);
        let sent = SystemTime::now();
        let bounds = (head, REQUEST_TIMEOUT);
        let response = self
            .http
            .send(method.into(), url.to_owned(), headers, body, call.to, bounds)
            .await?;
        if let Some(skew) = skew_ms(sent, SystemTime::now(), &response.date) {
            self.skew_ms.set(Some(skew));
        }
        Ok(response)
    }

    async fn list_pages(&self, prefix: &str, folded: bool) -> Result<(Vec<Entry>, Vec<String>)> {
        let mut entries = Vec::new();
        let mut prefixes = Vec::new();
        let mut cursor: Option<String> = None;
        let what = format!("LIST {prefix}");
        loop {
            let mut url = format!(
                "{}/?prefix={}&limit=1000",
                self.api_url,
                encode(prefix, true)
            );
            if folded {
                url.push_str("&mode=folded");
            }
            if let Some(c) = cursor.take() {
                url.push_str("&cursor=");
                url.push_str(&encode(&c, true));
            }
            let empty = Payload::Bytes(Bytes::new());
            let call = Call {
                method: "GET",
                guarded: false,
                body: &empty,
                to: None,
                stream: false,
            };
            let sent = self
                .exchange(&call, &url, self.api_headers(), None, &what)
                .await?;
            if sent.response.status != 200 {
                return Err(blob_error(&what, &sent.response));
            }
            let page: ListResponse = serde_json::from_slice(&sent.response.body)
                .map_err(|e| Error::Http(format!("{what}: invalid JSON: {e}")))?;
            for blob in page.blobs {
                let etag = unquote(&blob.etag);
                let version = Version(quote_etag(&blob.etag));
                let modified_ms = blob.uploaded_at.as_deref().and_then(iso_ms).unwrap_or(0);
                entries.push(Entry {
                    key: blob.pathname,
                    size: blob.size,
                    etag,
                    version,
                    modified_ms,
                });
            }
            if let Some(folders) = page.folders {
                prefixes.extend(folders);
            }
            if !page.has_more {
                prefixes.sort();
                prefixes.dedup();
                return Ok((entries, prefixes));
            }
            match page.cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => {
                    return Err(Error::Http(format!(
                        "{what}: hasMore=true without a cursor"
                    )));
                }
            }
        }
    }
}

#[async_trait::async_trait(?Send)]
impl Store for VercelBlob {
    async fn get(&self, key: &str, to: Option<&Path>) -> Result<Option<(Vec<u8>, Version)>> {
        let mut url = self.data_object_url(key);
        if self.access == "private" {
            url.push_str("?cache=0");
        }
        let headers = vec![("authorization".into(), format!("Bearer {}", self.token))];
        let empty = Payload::Bytes(Bytes::new());
        let call = Call {
            method: "GET",
            guarded: false,
            body: &empty,
            to,
            stream: false,
        };
        let what = format!("GET {key}");
        let sent = self.exchange(&call, &url, headers, None, &what).await?;
        match sent.response.status {
            200 => {
                if sent.response.etag.is_empty() {
                    return Err(Error::Http(format!("{what}: 200 without an etag")));
                }
                let version = Version(quote_etag(&sent.response.etag));
                Ok(Some((sent.response.body, version)))
            }
            404 => Ok(None),
            _ => Err(blob_error(&what, &sent.response)),
        }
    }

    async fn put(
        &self,
        key: &str,
        body: Payload,
        guard: Option<Guard>,
        _metadata: &[(&str, String)],
    ) -> Result<Option<Version>> {
        let url = format!("{}/?pathname={}", self.api_url, encode(key, true));
        let mut headers = self.api_headers();
        headers.push(("x-vercel-blob-access".into(), self.access.clone()));
        headers.push(("x-add-random-suffix".into(), "0".into()));
        headers.push(("x-cache-control-max-age".into(), "0".into()));
        match &guard {
            None => {
                headers.push(("x-allow-overwrite".into(), "1".into()));
            }
            Some(Guard::Absent) => {
                headers.push(("x-allow-overwrite".into(), "0".into()));
            }
            Some(Guard::Match(Version(version))) => {
                if version.is_empty() {
                    return Err(Error::Http(format!(
                        "PUT {key}: empty ETag in Guard::Match"
                    )));
                }
                headers.push(("x-allow-overwrite".into(), "1".into()));
                headers.push(("x-if-match".into(), quote_etag(version)));
            }
        }
        let call = Call {
            method: "PUT",
            guarded: guard.is_some(),
            body: &body,
            to: None,
            stream: false,
        };
        let what = format!("PUT {key}");
        let sent = self
            .exchange(&call, &url, headers, guard.as_ref(), &what)
            .await?;
        match sent.response.status {
            200 => {
                let put: PutResponse = serde_json::from_slice(&sent.response.body)
                    .map_err(|e| Error::Http(format!("{what}: invalid JSON: {e}")))?;
                if put.etag.is_empty() {
                    return Err(Error::Http(format!("{what}: 200 without an etag")));
                }
                Ok(Some(Version(quote_etag(&put.etag))))
            }
            status if is_precondition_failed(guard.as_ref(), &sent.response) => {
                if sent.maybe_applied {
                    Err(Error::OutcomeUnknown(format!(
                        "{what}: {status} to a retry"
                    )))
                } else {
                    Ok(None)
                }
            }
            _ => Err(blob_error(&what, &sent.response)),
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<Entry>> {
        Ok(self.list_pages(prefix, false).await?.0)
    }

    async fn prefixes(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self.list_pages(prefix, true).await?.1)
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let url = format!("{}/delete", self.api_url);
        let payload = serde_json::json!({ "urls": [self.data_object_url(key)] }).to_string();
        let body = Payload::Bytes(Bytes::from(payload));
        let mut headers = self.api_headers();
        headers.push(("content-type".into(), "application/json".into()));
        let call = Call {
            method: "POST",
            guarded: false,
            body: &body,
            to: None,
            stream: false,
        };
        let what = format!("DELETE {key}");
        let sent = self.exchange(&call, &url, headers, None, &what).await?;
        match sent.response.status {
            200 | 204 | 404 => Ok(()),
            _ => Err(blob_error(&what, &sent.response)),
        }
    }

    fn clock_skew_ms(&self) -> Option<i64> {
        self.skew_ms.get()
    }
}

struct Sent {
    response: HttpResponse,
    maybe_applied: bool,
}

#[derive(Deserialize)]
struct PutResponse {
    etag: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListResponse {
    #[serde(default)]
    blobs: Vec<ListBlob>,
    folders: Option<Vec<String>>,
    cursor: Option<String>,
    #[serde(default)]
    has_more: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListBlob {
    pathname: String,
    #[serde(default)]
    size: u64,
    uploaded_at: Option<String>,
    #[serde(default)]
    etag: String,
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    error: Option<ErrorDetail>,
}

#[derive(Deserialize)]
struct ErrorDetail {
    code: Option<String>,
    message: Option<String>,
}

/// `vercel-blob://<store-id>[/<prefix>]` as `(store_id, prefix)`.
fn parse_url(url: &str) -> Result<(String, String)> {
    let rest = url.strip_prefix("vercel-blob://").ok_or_else(|| {
        Error::Config(format!(
            "{url}: expected vercel-blob://<store-id>[/<prefix>]"
        ))
    })?;
    let (store, prefix) = rest.split_once('/').unwrap_or((rest, ""));
    if store.is_empty() {
        return Err(Error::Config(format!(
            "{url}: expected a store ID in vercel-blob://<store-id>[/<prefix>]"
        )));
    }
    Ok((store.to_owned(), prefix.to_owned()))
}

/// Extracts `<storeId>` from `vercel_blob_rw_<storeId>_<secret>`.
fn parse_token_store_id(token: &str) -> Option<String> {
    let rest = token.strip_prefix("vercel_blob_rw_")?;
    let (store_id, secret) = rest.split_once('_')?;
    if store_id.is_empty() || secret.is_empty() {
        return None;
    }
    Some(store_id.to_owned())
}

/// Normalizes an ETag so it carries surrounding double quotes as Vercel Blob
/// returns and accepts in `x-if-match`.
fn quote_etag(etag: &str) -> String {
    let trimmed = etag.trim_matches('"');
    format!("\"{trimmed}\"")
}

/// Whether a guarded PUT's non-200 response means the guard failed (and
/// nothing was written).
///
/// Vercel Blob returns:
/// - `412` (`precondition_failed`) when `x-if-match` disagrees with the current
///   ETag,
/// - `400` (`bad_request`, `"This blob already exists..."`) when
///   `x-allow-overwrite: 0` (`Guard::Absent`) hits an existing object,
/// - `400` (`bad_request`, `"The specified key does not exist."`) when
///   `x-if-match` (`Guard::Match`) hits an absent/deleted object.
fn is_precondition_failed(guard: Option<&Guard>, response: &HttpResponse) -> bool {
    let Some(guard) = guard else {
        return false;
    };
    if matches!(response.status, 409 | 412) {
        return true;
    }
    if response.status != 400 {
        return false;
    }
    let Ok(envelope) = serde_json::from_slice::<ErrorEnvelope>(&response.body) else {
        return false;
    };
    let Some(detail) = envelope.error else {
        return false;
    };
    if detail.code.as_deref() == Some("precondition_failed") {
        return true;
    }
    if detail.code.as_deref() != Some("bad_request") {
        return false;
    }
    let message = detail.message.as_deref().unwrap_or("");
    match guard {
        Guard::Absent => message.contains("already exists"),
        Guard::Match(_) => message.contains("does not exist"),
    }
}

fn settles(guard: Option<&Guard>, response: &HttpResponse) -> bool {
    match response.status {
        429 | 503 => false,
        _ if is_precondition_failed(guard, response) => false,
        _ => true,
    }
}

fn blob_error(what: &str, response: &HttpResponse) -> Error {
    let detail = serde_json::from_slice::<ErrorEnvelope>(&response.body)
        .ok()
        .and_then(|e| e.error)
        .map(|d| {
            let code = d.code.unwrap_or_default();
            let msg = d.message.unwrap_or_default();
            if msg.is_empty() {
                code
            } else {
                format!("{code}: {msg}")
            }
        })
        .unwrap_or_else(|| String::from_utf8_lossy(&response.body).into_owned());
    let detail: String = detail.chars().take(MAX_ERROR_TEXT).collect();
    Error::Http(format!("{what}: {} {detail}", response.status))
}

#[cfg(test)]
#[path = "vercel_blob-test.rs"]
mod tests;
