// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! RFC 6455 WebSocket byte-stream transport for `workerd` cluster peer RPC.
//!
//! Lets `workerd` cluster peers dial each other over `ws://` or `wss://`
//! (`GET /cluster/v1` with `Upgrade: websocket` and the existing `cf-cluster-auth`
//! MAC header) instead of raw TCP `CONNECT`, so clusters work through L7 HTTPS/WS
//! reverse proxies (Vercel Sandbox, Cloud Run Services, Cloudflare Tunnel, ALBs)
//! with TLS encryption and zero sidecars.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::AsyncRead;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt;
use tokio::io::ReadBuf;

/// Default path for cluster WebSocket upgrades.
pub const WS_PATH: &str = "/cluster/v1";

/// Maximum HTTP handshake head size (matches `cluster::tunnel`).
pub const MAX_HANDSHAKE_HEAD: usize = 4096;

/// Maximum incoming WebSocket frame payload size (16 MiB) to bound memory.
const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Maximum outgoing binary frame chunk size (64 KiB).
const MAX_WRITE_FRAME: usize = 64 * 1024;

const OPCODE_CONT: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

/// Returns true if `address` is a `ws://` or `wss://` cluster URL.
pub fn is_ws_address(address: &str) -> bool {
    address.starts_with("ws://") || address.starts_with("wss://")
}

/// Parsed `ws://` or `wss://` peer endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsEndpoint {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub host_header: String,
}

/// Parses and validates a `ws://` or `wss://` cluster address.
pub fn parse_ws_endpoint(address: &str) -> Result<WsEndpoint, String> {
    let parsed =
        url::Url::parse(address).map_err(|e| format!("invalid cluster URL {address}: {e}"))?;
    let tls = match parsed.scheme() {
        "wss" => true,
        "ws" => false,
        other => return Err(format!("unsupported cluster URL scheme {other:?}")),
    };
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("cluster URL {address} has no host"))?
        .to_owned();
    let default_port = if tls { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);
    let mut path = parsed.path().to_owned();
    if path.is_empty() || path == "/" {
        path = WS_PATH.to_owned();
    }
    if let Some(q) = parsed.query() {
        path.push('?');
        path.push_str(q);
    }
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(WsEndpoint {
        tls,
        host,
        port,
        path,
        host_header,
    })
}

/// Normalizes a `ws://` or `wss://` advertise URL: ensures `/cluster/v1` when path is empty or `/`,
/// and replaces an explicit `:0` port with `bound_port`.
pub fn normalize_ws_advertise(address: &str, bound_port: Option<u16>) -> Result<String, String> {
    let mut parsed =
        url::Url::parse(address).map_err(|e| format!("invalid cluster URL {address}: {e}"))?;
    if parsed.scheme() != "ws" && parsed.scheme() != "wss" {
        return Err(format!(
            "unsupported cluster URL scheme {:?}",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(format!("cluster URL {address} has no host"));
    }
    if let Some(port) = bound_port
        && parsed.port() == Some(0)
    {
        parsed
            .set_port(Some(port))
            .map_err(|()| format!("failed to set port on {address}"))?;
    }
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path(WS_PATH);
    }
    Ok(parsed.to_string())
}

/// The WebSocket upgrade path expected for `advertise` (its URL path if WS, else `/cluster/v1`).
pub fn expected_ws_path(advertise: &str) -> String {
    if is_ws_address(advertise)
        && let Ok(ep) = parse_ws_endpoint(advertise)
    {
        return ep
            .path
            .split_once('?')
            .map_or(ep.path.clone(), |(p, _)| p.to_owned());
    }
    WS_PATH.to_owned()
}

/// Reads an HTTP/1.1 header block up to `\r\n\r\n`, byte by byte so no subsequent WebSocket
/// frame bytes are consumed.
pub async fn read_http_head<IO: AsyncRead + Unpin>(io: &mut IO) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(256);
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HANDSHAKE_HEAD {
            return Err(io::Error::other("HTTP handshake head too long"));
        }
        head.push(io.read_u8().await?);
    }
    Ok(head)
}

/// Parsed HTTP/1.1 WebSocket upgrade request.
#[derive(Debug)]
pub struct UpgradeRequest {
    pub path: String,
    pub key: String,
    pub auth: Option<String>,
}

/// Parses an inbound `GET <path> HTTP/1.1` WebSocket upgrade head.
pub fn parse_upgrade_request(
    head: &[u8],
    auth_header_name: &str,
) -> Result<UpgradeRequest, (u16, &'static str)> {
    let text = std::str::from_utf8(head).map_err(|_| (400, "Bad Request"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or((400, "Bad Request"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or((400, "Bad Request"))?;
    let path = parts.next().ok_or((400, "Bad Request"))?;
    let version = parts.next().ok_or((400, "Bad Request"))?;
    if method != "GET" || !version.starts_with("HTTP/1.") {
        return Err((400, "Bad Request"));
    }

    let mut is_ws_upgrade = false;
    let mut ws_key: Option<String> = None;
    let mut ws_version: Option<String> = None;
    let mut auth: Option<String> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket") {
            is_ws_upgrade = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            ws_key = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            ws_version = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case(auth_header_name) {
            auth = Some(value.to_owned());
        }
    }

    if !is_ws_upgrade || ws_version.as_deref() != Some("13") {
        return Err((426, "Upgrade Required"));
    }
    let key = ws_key
        .filter(|k| !k.is_empty())
        .ok_or((400, "Bad Request"))?;
    Ok(UpgradeRequest {
        path: path.to_owned(),
        key,
        auth,
    })
}

/// Performs the client-side RFC 6455 HTTP/1.1 WebSocket upgrade on `io`.
pub async fn client_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    endpoint: &WsEndpoint,
    auth_header_name: &str,
    auth_header_value: &str,
) -> io::Result<()> {
    let key_bytes: [u8; 16] = rand::random();
    let key = BASE64.encode(key_bytes);
    let expected_accept = kj_hyper::accept_key(key.as_bytes());

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         {auth_header_name}: {auth_header_value}\r\n\
         \r\n",
        path = endpoint.path,
        host = endpoint.host_header,
    );
    io.write_all(req.as_bytes()).await?;
    io.flush().await?;

    let head = read_http_head(io).await?;
    let text = std::str::from_utf8(&head)
        .map_err(|_| io::Error::other("non-UTF-8 WebSocket upgrade response"))?;
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("");
    if !status.starts_with("HTTP/1.1 101") {
        return Err(io::Error::other(format!(
            "WebSocket upgrade refused: {status}"
        )));
    }

    let mut accept_ok = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("sec-websocket-accept")
            && value.trim() == expected_accept
        {
            accept_ok = true;
        }
    }
    if !accept_ok {
        return Err(io::Error::other(
            "WebSocket upgrade missing valid Sec-WebSocket-Accept",
        ));
    }
    Ok(())
}

/// Writes an HTTP/1.1 `101 Switching Protocols` response for `client_key`.
pub async fn write_server_upgrade<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    client_key: &str,
) -> io::Result<()> {
    let accept = kj_hyper::accept_key(client_key.trim().as_bytes());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         \r\n"
    );
    io.write_all(resp.as_bytes()).await?;
    io.flush().await
}

/// Writes a minimal HTTP/1.1 error response before closing the connection.
pub async fn write_http_error<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    status: u16,
    reason: &str,
) -> io::Result<()> {
    let extra = if status == 426 {
        "Sec-WebSocket-Version: 13\r\n"
    } else {
        ""
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\
         {extra}\r\n"
    );
    io.write_all(resp.as_bytes()).await?;
    io.flush().await
}

/// Encodes one RFC 6455 frame (FIN=1) into `out`. Client frames are masked per RFC 6455.
fn encode_frame(opcode: u8, payload: &[u8], mask_outbound: bool, out: &mut Vec<u8>) {
    out.clear();
    out.reserve(14 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    let mask_bit = if mask_outbound { 0x80 } else { 0x00 };
    let len = payload.len();
    if len <= 125 {
        out.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if mask_outbound {
        let mask: [u8; 4] = rand::random();
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
}

#[derive(Debug)]
enum ReadState {
    Header2 {
        buf: [u8; 2],
        filled: usize,
    },
    HeaderRest {
        opcode: u8,
        masked: bool,
        len_code: u8,
        buf: [u8; 12],
        need: usize,
        filled: usize,
    },
    DataPayload {
        remaining: usize,
        mask: Option<[u8; 4]>,
        mask_offset: usize,
    },
    ControlPayload {
        opcode: u8,
        buf: Vec<u8>,
        remaining: usize,
        mask: Option<[u8; 4]>,
    },
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteKind {
    Idle,
    Data { payload_len: usize },
    Control,
    Close,
}

/// Adapts an upgraded RFC 6455 WebSocket transport into a plain `AsyncRead + AsyncWrite`
/// byte stream suitable for Cap'n Proto RPC over `kj-hyper`.
pub struct WsByteStream<IO> {
    io: IO,
    is_client: bool,
    read_state: ReadState,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_kind: WriteKind,
    pending_pongs: VecDeque<Vec<u8>>,
    close_sent: bool,
}

impl<IO> WsByteStream<IO> {
    pub fn client(io: IO) -> Self {
        Self::new(io, true)
    }

    pub fn server(io: IO) -> Self {
        Self::new(io, false)
    }

    fn new(io: IO, is_client: bool) -> Self {
        Self {
            io,
            is_client,
            read_state: ReadState::Header2 {
                buf: [0; 2],
                filled: 0,
            },
            write_buf: Vec::new(),
            write_pos: 0,
            write_kind: WriteKind::Idle,
            pending_pongs: VecDeque::new(),
            close_sent: false,
        }
    }
}

impl<IO: AsyncWrite + Unpin> WsByteStream<IO> {
    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket transport write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_flush_pongs(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.write_kind {
                WriteKind::Control => {
                    if let Poll::Pending = self.poll_drain_write(cx)? {
                        return Poll::Pending;
                    }
                    self.write_kind = WriteKind::Idle;
                }
                WriteKind::Idle => {
                    let Some(payload) = self.pending_pongs.pop_front() else {
                        return Poll::Ready(Ok(()));
                    };
                    encode_frame(OPCODE_PONG, &payload, self.is_client, &mut self.write_buf);
                    self.write_pos = 0;
                    self.write_kind = WriteKind::Control;
                }
                WriteKind::Data { .. } | WriteKind::Close => {
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = this.poll_flush_pongs(cx);

        loop {
            match &mut this.read_state {
                ReadState::Closed => return Poll::Ready(Ok(())),

                ReadState::Header2 { buf, filled } => {
                    while *filled < 2 {
                        let mut rb = ReadBuf::new(&mut buf[*filled..2]);
                        match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *filled == 0 {
                                        this.read_state = ReadState::Closed;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated WebSocket frame header",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }
                    let b0 = buf[0];
                    let b1 = buf[1];
                    let opcode = b0 & 0x0F;
                    let masked = (b1 & 0x80) != 0;
                    let len_code = b1 & 0x7F;

                    if masked == this.is_client {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "WebSocket frame has invalid masking bit",
                        )));
                    }

                    let ext_len = match len_code {
                        0..=125 => 0,
                        126 => 2,
                        127 => 8,
                        _ => unreachable!(),
                    };
                    let need = ext_len + if masked { 4 } else { 0 };
                    this.read_state = ReadState::HeaderRest {
                        opcode,
                        masked,
                        len_code,
                        buf: [0; 12],
                        need,
                        filled: 0,
                    };
                }

                ReadState::HeaderRest {
                    opcode,
                    masked,
                    len_code,
                    buf,
                    need,
                    filled,
                } => {
                    while *filled < *need {
                        let mut rb = ReadBuf::new(&mut buf[*filled..*need]);
                        match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated WebSocket extended header",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }

                    let (payload_len, mask_start): (usize, usize) = match *len_code {
                        0..=125 => (*len_code as usize, 0),
                        126 => (u16::from_be_bytes([buf[0], buf[1]]) as usize, 2),
                        127 => {
                            let v = u64::from_be_bytes([
                                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                            ]);
                            let v = usize::try_from(v).map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidData, "frame too large")
                            })?;
                            (v, 8)
                        }
                        _ => unreachable!(),
                    };
                    if payload_len > MAX_FRAME_LEN {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "WebSocket frame exceeds maximum allowed length",
                        )));
                    }
                    let mask = if *masked {
                        Some([
                            buf[mask_start],
                            buf[mask_start + 1],
                            buf[mask_start + 2],
                            buf[mask_start + 3],
                        ])
                    } else {
                        None
                    };
                    let opcode = *opcode;

                    match opcode {
                        OPCODE_BINARY | OPCODE_CONT | OPCODE_TEXT => {
                            if payload_len == 0 {
                                this.read_state = ReadState::Header2 {
                                    buf: [0; 2],
                                    filled: 0,
                                };
                            } else {
                                this.read_state = ReadState::DataPayload {
                                    remaining: payload_len,
                                    mask,
                                    mask_offset: 0,
                                };
                            }
                        }
                        OPCODE_CLOSE | OPCODE_PING | OPCODE_PONG => {
                            if payload_len > 125 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "WebSocket control frame > 125 bytes",
                                )));
                            }
                            this.read_state = ReadState::ControlPayload {
                                opcode,
                                buf: Vec::with_capacity(payload_len),
                                remaining: payload_len,
                                mask,
                            };
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unsupported WebSocket opcode 0x{other:x}"),
                            )));
                        }
                    }
                }

                ReadState::ControlPayload {
                    opcode,
                    buf,
                    remaining,
                    mask,
                } => {
                    while *remaining > 0 {
                        let mut tmp = [0u8; 125];
                        let take = (*remaining).min(tmp.len());
                        let mut rb = ReadBuf::new(&mut tmp[..take]);
                        match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let filled = rb.filled();
                                if filled.is_empty() {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated WebSocket control frame",
                                    )));
                                }
                                let start = buf.len();
                                buf.extend_from_slice(filled);
                                if let Some(m) = mask {
                                    for (i, b) in buf[start..].iter_mut().enumerate() {
                                        *b ^= m[(start + i) & 3];
                                    }
                                }
                                *remaining -= filled.len();
                            }
                        }
                    }
                    let op = *opcode;
                    let payload = std::mem::take(buf);
                    match op {
                        OPCODE_CLOSE => {
                            this.read_state = ReadState::Closed;
                            return Poll::Ready(Ok(()));
                        }
                        OPCODE_PING => {
                            if this.pending_pongs.len() < 8 {
                                this.pending_pongs.push_back(payload);
                            }
                            this.read_state = ReadState::Header2 {
                                buf: [0; 2],
                                filled: 0,
                            };
                            let _ = this.poll_flush_pongs(cx);
                        }
                        OPCODE_PONG => {
                            this.read_state = ReadState::Header2 {
                                buf: [0; 2],
                                filled: 0,
                            };
                        }
                        _ => unreachable!(),
                    }
                }

                ReadState::DataPayload {
                    remaining,
                    mask,
                    mask_offset,
                } => {
                    if out.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let take = (*remaining).min(out.remaining());
                    let dst = out.initialize_unfilled_to(take);
                    let mut rb = ReadBuf::new(dst);
                    match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated WebSocket data frame",
                                )));
                            }
                            if let Some(m) = *mask {
                                for (i, b) in dst[..n].iter_mut().enumerate() {
                                    *b ^= m[(*mask_offset + i) & 3];
                                }
                                *mask_offset = (*mask_offset + n) & 3;
                            }
                            out.advance(n);
                            *remaining -= n;
                            if *remaining == 0 {
                                this.read_state = ReadState::Header2 {
                                    buf: [0; 2],
                                    filled: 0,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for WsByteStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        loop {
            match this.write_kind {
                WriteKind::Control => {
                    if let Poll::Pending = this.poll_drain_write(cx)? {
                        return Poll::Pending;
                    }
                    this.write_kind = WriteKind::Idle;
                }
                WriteKind::Data { payload_len } => {
                    if let Poll::Pending = this.poll_drain_write(cx)? {
                        return Poll::Pending;
                    }
                    this.write_kind = WriteKind::Idle;
                    return Poll::Ready(Ok(payload_len));
                }
                WriteKind::Close => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WebSocket stream is closing",
                    )));
                }
                WriteKind::Idle => {
                    if let Poll::Pending = this.poll_flush_pongs(cx)? {
                        return Poll::Pending;
                    }
                    if buf.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let n = buf.len().min(MAX_WRITE_FRAME);
                    encode_frame(OPCODE_BINARY, &buf[..n], this.is_client, &mut this.write_buf);
                    this.write_pos = 0;
                    this.write_kind = WriteKind::Data { payload_len: n };
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Poll::Pending = this.poll_drain_write(cx)? {
            return Poll::Pending;
        }
        if matches!(this.write_kind, WriteKind::Control | WriteKind::Data { .. }) {
            this.write_kind = WriteKind::Idle;
        }
        if let Poll::Pending = this.poll_flush_pongs(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Poll::Pending = this.poll_drain_write(cx)? {
            return Poll::Pending;
        }
        if !this.close_sent {
            this.close_sent = true;
            encode_frame(OPCODE_CLOSE, &[], this.is_client, &mut this.write_buf);
            this.write_pos = 0;
            this.write_kind = WriteKind::Close;
            if let Poll::Pending = this.poll_drain_write(cx)? {
                return Poll::Pending;
            }
        }
        if let Poll::Pending = Pin::new(&mut this.io).poll_flush(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
