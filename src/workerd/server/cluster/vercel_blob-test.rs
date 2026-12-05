// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::Mutex;

use super::*;
use crate::Bucket;
use crate::cluster::check_conditional_writes;
use crate::fake_http::Answer;
use crate::fake_http::Server;
use crate::fake_http::reply;

fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
    let vars: Vec<(String, String)> = vars
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    move |name| vars.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

fn reply_with(status: u16, headers: &[(&'static str, &str)], body: &str) -> Answer {
    Answer::Reply {
        status,
        headers: headers
            .iter()
            .map(|(k, v)| (*k, (*v).to_owned()))
            .collect(),
        body: body.to_owned(),
    }
}

#[test]
fn urls_and_token_parsing() {
    assert_eq!(
        parse_url("vercel-blob://store_AbC123/my/prefix").ok(),
        Some(("store_AbC123".into(), "my/prefix".into()))
    );
    assert_eq!(
        parse_url("vercel-blob://auto").ok(),
        Some(("auto".into(), String::new()))
    );
    assert!(parse_url("vercel-blob:///prefix").is_err());
    assert!(parse_url("vercel-blob://").is_err());
    assert!(parse_url("s3://bucket/p").is_err());

    assert_eq!(
        parse_token_store_id("vercel_blob_rw_AbC123_secretPart"),
        Some("AbC123".into())
    );
    assert_eq!(parse_token_store_id("not_a_blob_token"), None);
}

#[test]
fn config_derives_endpoints_and_rejects_options() {
    let vars = [("BLOB_READ_WRITE_TOKEN", "vercel_blob_rw_AbC123_secret")];
    let (blob, prefix) =
        VercelBlob::with_env("vercel-blob://auto/cluster", &[], &env(&vars)).unwrap();
    assert_eq!(prefix, "cluster");
    assert_eq!(blob.store_id(), "store_AbC123");
    assert_eq!(blob.api_url(), "https://vercel.com/api/blob");
    assert_eq!(
        blob.data_url(),
        "https://abc123.private.blob.vercel-storage.com"
    );

    let err = VercelBlob::with_env(
        "vercel-blob://auto/cluster",
        &[("aws_region".into(), "us-east-1".into())],
        &env(&vars),
    );
    assert!(matches!(err, Err(Error::Config(_))));

    let missing_token = VercelBlob::with_env("vercel-blob://store_AbC123/p", &[], &env(&[]));
    assert!(matches!(missing_token, Err(Error::Config(_))));
}

#[test]
fn fake_vercel_blob_end_to_end_and_conditional_writes() {
    #[derive(Clone)]
    struct Stored {
        body: String,
        etag: String,
    }
    let state: Arc<Mutex<(BTreeMap<String, Stored>, u64)>> =
        Arc::new(Mutex::new((BTreeMap::new(), 0)));
    let state_srv = state.clone();

    runtime().block_on(async {
        let server = Server::serving(move |req, _| {
            assert_eq!(
                req.header("authorization"),
                Some("Bearer vercel_blob_rw_Test123_secret")
            );

            let mut guard = state_srv.lock().unwrap();
            let (ref mut map, ref mut seq) = *guard;

            // Data GET: /data/<key>?cache=0
            if req.method == "GET" && req.path.starts_with("/data/") {
                assert_eq!(req.query, "cache=0");
                let key = percent_decode(req.path.strip_prefix("/data/").unwrap());
                return match map.get(&key) {
                    Some(obj) => reply_with(
                        200,
                        &[
                            ("etag", &obj.etag),
                            ("date", "Sat, 05 Dec 2026 02:40:00 GMT"),
                        ],
                        &obj.body,
                    ),
                    None => reply(404, "not found"),
                };
            }

            // API PUT: /api/?pathname=<key>
            if req.method == "PUT" && req.path == "/api/" {
                assert_eq!(req.header("x-api-version"), Some("13"));
                assert_eq!(req.header("x-vercel-blob-access"), Some("private"));
                assert_eq!(req.header("x-add-random-suffix"), Some("0"));
                let key = query_param(&req.query, "pathname").unwrap();
                let allow_overwrite = req.header("x-allow-overwrite") == Some("1");
                let if_match = req.header("x-if-match");

                if !allow_overwrite && map.contains_key(&key) {
                    return reply_with(
                        400,
                        &[("content-type", "application/json")],
                        r#"{"error":{"code":"bad_request","message":"This blob already exists, use allowOverwrite"}}"#,
                    );
                }
                if let Some(expected) = if_match {
                    match map.get(&key) {
                        None => {
                            return reply_with(
                                400,
                                &[("content-type", "application/json")],
                                r#"{"error":{"code":"bad_request","message":"The specified key does not exist."}}"#,
                            );
                        }
                        Some(cur) if cur.etag != expected => {
                            return reply_with(
                                412,
                                &[("content-type", "application/json")],
                                r#"{"error":{"code":"precondition_failed","message":"Precondition failed: ETag mismatch."}}"#,
                            );
                        }
                        Some(_) => {}
                    }
                }
                *seq += 1;
                let etag = format!("\"etag-{}\"", *seq);
                let body_str = String::from_utf8_lossy(&req.body).into_owned();
                map.insert(
                    key.clone(),
                    Stored {
                        body: body_str,
                        etag: etag.clone(),
                    },
                );
                let body = serde_json::json!({
                    "url": format!("http://data/{key}"),
                    "pathname": key,
                    "etag": etag,
                })
                .to_string();
                return reply_with(
                    200,
                    &[
                        ("content-type", "application/json"),
                        ("date", "Sat, 05 Dec 2026 02:40:00 GMT"),
                    ],
                    &body,
                );
            }

            // API DELETE: POST /api/delete
            if req.method == "POST" && req.path == "/api/delete" {
                let parsed: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                for url in parsed["urls"].as_array().unwrap() {
                    if let Some((_, rest)) = url.as_str().unwrap().split_once("/data/") {
                        map.remove(&percent_decode(rest));
                    }
                }
                return reply(200, "{}");
            }

            // API LIST: GET /api/?prefix=...
            if req.method == "GET" && req.path == "/api/" {
                let prefix = query_param(&req.query, "prefix").unwrap_or_default();
                let folded = query_param(&req.query, "mode").as_deref() == Some("folded");
                let mut blobs = Vec::new();
                let mut folders = BTreeSet::new();
                for (k, v) in map.iter() {
                    let Some(rest) = k.strip_prefix(&prefix) else {
                        continue;
                    };
                    if folded && let Some((dir, _)) = rest.split_once('/') {
                        folders.insert(format!("{prefix}{dir}/"));
                        continue;
                    }
                    blobs.push(serde_json::json!({
                        "pathname": k,
                        "size": v.body.len(),
                        "uploadedAt": "2026-12-05T02:40:00.000Z",
                        "etag": v.etag,
                    }));
                }
                let body = if folded {
                    serde_json::json!({
                        "blobs": blobs,
                        "folders": folders.into_iter().collect::<Vec<_>>(),
                        "hasMore": false,
                    })
                } else {
                    serde_json::json!({
                        "blobs": blobs,
                        "hasMore": false,
                    })
                }
                .to_string();
                return reply_with(200, &[("content-type", "application/json")], &body);
            }

            reply(404, "unknown route")
        })
        .await;

        let api_url = format!("http://{}/api", server.host);
        let data_url = format!("http://{}/data", server.host);
        let vars = [
            ("BLOB_READ_WRITE_TOKEN", "vercel_blob_rw_Test123_secret"),
            ("VERCEL_BLOB_API_URL", api_url.as_str()),
            ("VERCEL_BLOB_DATA_URL", data_url.as_str()),
        ];
        let (blob, prefix) =
            VercelBlob::with_env("vercel-blob://auto/cluster", &[], &env(&vars)).unwrap();
        let blob = blob.backoff(Duration::from_millis(5));
        let bucket = Bucket::new(blob, &format!("{prefix}/v1"));

        // Passes workerd's own startup conditional-write verification!
        check_conditional_writes(&bucket, "probe.txt", Duration::from_millis(5))
            .await
            .unwrap();

        // 0-byte alarm marker write + read + list + folded prefixes + idempotent delete
        bucket.put("alarms/n1/t1/a1", Vec::new(), &[]).await.unwrap();
        bucket
            .put("nodes/n1.json", b"{\"ok\":true}".to_vec(), &[])
            .await
            .unwrap();
        let (zero, _) = bucket.get("alarms/n1/t1/a1").await.unwrap().unwrap();
        assert!(zero.is_empty());

        let entries = bucket.list("alarms/").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "alarms/n1/t1/a1");

        let prefixes = bucket.prefixes("").await.unwrap();
        assert_eq!(prefixes, vec!["alarms/", "nodes/"]);

        // Guard::Match on absent key returns Ok(None) (not Error)
        let missing = bucket
            .put_if(
                "nodes/gone.json",
                b"x".to_vec(),
                Guard::Match(Version("\"etag-1\"".into())),
            )
            .await
            .unwrap();
        assert!(missing.is_none());

        // Idempotent delete
        bucket.delete("nodes/n1.json").await.unwrap();
        bucket.delete("nodes/n1.json").await.unwrap();
        assert!(bucket.get("nodes/n1.json").await.unwrap().is_none());
        assert!(bucket.clock_skew_ms().is_some());
    });
}

#[test]
fn retry_after_503_turns_guard_refusal_into_outcome_unknown() {
    runtime().block_on(async {
        let server = Server::serving(|_req, attempt| {
            if attempt == 0 {
                reply(503, "busy")
            } else {
                reply_with(
                    400,
                    &[("content-type", "application/json")],
                    r#"{"error":{"code":"bad_request","message":"This blob already exists"}}"#,
                )
            }
        })
        .await;
        let api_url = format!("http://{}/api", server.host);
        let data_url = format!("http://{}/data", server.host);
        let vars = [
            ("BLOB_READ_WRITE_TOKEN", "vercel_blob_rw_Test123_secret"),
            ("VERCEL_BLOB_API_URL", api_url.as_str()),
            ("VERCEL_BLOB_DATA_URL", data_url.as_str()),
        ];
        let (blob, _) = VercelBlob::with_env("vercel-blob://auto/p", &[], &env(&vars)).unwrap();
        let blob = blob.backoff(Duration::from_millis(5));
        let res = blob
            .put(
                "p/k",
                Payload::Bytes(Bytes::from_static(b"v")),
                Some(Guard::Absent),
                &[],
            )
            .await;
        assert!(matches!(res, Err(Error::OutcomeUnknown(_))), "{res:?}");
    });
}
