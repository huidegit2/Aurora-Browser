use crate::security::{resolve_target_addresses, ResolveError};
use axum::extract::ws::{Message, WebSocket};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

const PKT_CONNECT: u8 = 0x01;
const PKT_DATA: u8 = 0x02;
const PKT_CONTINUE: u8 = 0x03;
const PKT_CLOSE: u8 = 0x04;
const PKT_INFO: u8 = 0x05;

const STREAM_TCP: u8 = 0x01;
const STREAM_UDP: u8 = 0x02;

const CLOSE_UNKNOWN: u8 = 0x01;
const CLOSE_VOLUNTARY: u8 = 0x02;
const CLOSE_NETWORK_ERROR: u8 = 0x03;
const CLOSE_INVALID_INFO: u8 = 0x41;
const CLOSE_UNREACHABLE_HOST: u8 = 0x42;
const CLOSE_CONN_REFUSED: u8 = 0x44;
const CLOSE_TRANSFER_TIMEOUT: u8 = 0x47;
const CLOSE_HOST_BLOCKED: u8 = 0x48;

const INITIAL_BUFFER_SIZE: u32 = 128;

fn encode_packet(pkt_type: u8, stream_id: u32, payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(pkt_type);
    buf.put_u32_le(stream_id);
    buf.put_slice(payload);
    buf.freeze()
}

fn encode_continue(stream_id: u32, buffer_remaining: u32) -> Bytes {
    let mut buf = BytesMut::with_capacity(9);
    buf.put_u8(PKT_CONTINUE);
    buf.put_u32_le(stream_id);
    buf.put_u32_le(buffer_remaining);
    buf.freeze()
}

fn encode_close(stream_id: u32, reason: u8) -> Bytes {
    encode_packet(PKT_CLOSE, stream_id, &[reason])
}

pub async fn handle_wisp_socket(ws: WebSocket, allow_private: Arc<AtomicBool>) {
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(512);

    // Wisp v1 handshake: immediately advertise server receive window on stream 0.
    let _ = out_tx.send(encode_continue(0, INITIAL_BUFFER_SIZE)).await;

    let writer_task = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(Duration::from_secs(30));
        ping_interval.tick().await;
        loop {
            tokio::select! {
                maybe_pkt = out_rx.recv() => {
                    match maybe_pkt {
                        Some(pkt) => {
                            if ws_tx.send(Message::Binary(pkt.to_vec())).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                _ = ping_interval.tick() => {
                    if ws_tx.send(Message::Ping(Vec::new())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    });

    let mut streams: HashMap<u32, mpsc::Sender<Bytes>> = HashMap::new();

    while let Some(msg_res) = ws_rx.next().await {
        let data = match msg_res {
            Ok(Message::Binary(b)) => b,
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => continue,
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(Message::Text(_)) => continue,
        };
        if data.len() < 5 {
            continue;
        }
        let pkt_type = data[0];
        let stream_id = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
        let payload = &data[5..];

        if stream_id == 0 {
            if pkt_type == PKT_INFO {
                // Client sent optional INFO; ignore cleanly in v1 mode.
                continue;
            }
            if pkt_type == PKT_CLOSE {
                break;
            }
            continue;
        }

        match pkt_type {
            PKT_CONNECT => {
                if payload.len() < 4 || streams.contains_key(&stream_id) {
                    let _ = out_tx.send(encode_close(stream_id, CLOSE_INVALID_INFO)).await;
                    continue;
                }
                let stream_type = payload[0];
                let port = u16::from_le_bytes([payload[1], payload[2]]);
                let hostname = match std::str::from_utf8(&payload[3..]) {
                    Ok(h) => h.trim().to_string(),
                    Err(_) => {
                        let _ = out_tx.send(encode_close(stream_id, CLOSE_INVALID_INFO)).await;
                        continue;
                    }
                };
                if hostname.is_empty() || port == 0 || (stream_type != STREAM_TCP && stream_type != STREAM_UDP) {
                    let _ = out_tx.send(encode_close(stream_id, CLOSE_INVALID_INFO)).await;
                    continue;
                }

                let (stream_tx, stream_rx) = mpsc::channel::<Bytes>(INITIAL_BUFFER_SIZE as usize);
                streams.insert(stream_id, stream_tx);

                let out_clone = out_tx.clone();
                let allow_priv = allow_private.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    run_wisp_stream(
                        stream_id,
                        stream_type,
                        hostname,
                        port,
                        allow_priv,
                        stream_rx,
                        out_clone,
                    )
                    .await;
                });
            }
            PKT_DATA => {
                if let Some(tx) = streams.get(&stream_id) {
                    if tx.send(Bytes::copy_from_slice(payload)).await.is_err() {
                        streams.remove(&stream_id);
                    }
                }
            }
            PKT_CLOSE => {
                streams.remove(&stream_id);
            }
            _ => {}
        }
    }

    streams.clear();
    drop(out_tx);
    let _ = writer_task.await;
}

async fn run_wisp_stream(
    stream_id: u32,
    stream_type: u8,
    hostname: String,
    port: u16,
    allow_private: bool,
    mut in_rx: mpsc::Receiver<Bytes>,
    out_tx: mpsc::Sender<Bytes>,
) {
    let addrs = match resolve_target_addresses(&hostname, port, allow_private, Duration::from_secs(8)).await {
        Ok(a) => a,
        Err(ResolveError::PrivateNetworkDisabled) => {
            let _ = out_tx.send(encode_close(stream_id, CLOSE_HOST_BLOCKED)).await;
            return;
        }
        Err(ResolveError::DnsTimeout) => {
            let _ = out_tx.send(encode_close(stream_id, CLOSE_TRANSFER_TIMEOUT)).await;
            return;
        }
        Err(ResolveError::DnsFailed(_)) => {
            let _ = out_tx.send(encode_close(stream_id, CLOSE_UNREACHABLE_HOST)).await;
            return;
        }
    };

    if stream_type == STREAM_UDP {
        let target = addrs[0];
        let bind_addr = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(_) => {
                let _ = out_tx.send(encode_close(stream_id, CLOSE_NETWORK_ERROR)).await;
                return;
            }
        };
        if sock.connect(target).await.is_err() {
            let _ = out_tx.send(encode_close(stream_id, CLOSE_UNREACHABLE_HOST)).await;
            return;
        }
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                maybe_data = in_rx.recv() => {
                    match maybe_data {
                        Some(chunk) => {
                            if sock.send(&chunk).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                recv_res = sock.recv(&mut buf) => {
                    match recv_res {
                        Ok(n) if n > 0 => {
                            if out_tx.send(encode_packet(PKT_DATA, stream_id, &buf[..n])).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        let _ = out_tx.send(encode_close(stream_id, CLOSE_VOLUNTARY)).await;
        return;
    }

    // TCP stream
    let mut connected: Option<TcpStream> = None;
    let mut last_kind = std::io::ErrorKind::Other;
    for addr in addrs {
        match tokio::time::timeout(Duration::from_secs(12), TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                connected = Some(s);
                break;
            }
            Ok(Err(e)) => last_kind = e.kind(),
            Err(_) => last_kind = std::io::ErrorKind::TimedOut,
        }
    }
    let tcp = match connected {
        Some(s) => s,
        None => {
            let reason = match last_kind {
                std::io::ErrorKind::ConnectionRefused => CLOSE_CONN_REFUSED,
                std::io::ErrorKind::TimedOut => CLOSE_TRANSFER_TIMEOUT,
                _ => CLOSE_UNREACHABLE_HOST,
            };
            let _ = out_tx.send(encode_close(stream_id, reason)).await;
            return;
        }
    };

    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let out_for_write = out_tx.clone();
    let write_task = tokio::spawn(async move {
        let mut consumed: u32 = 0;
        let refill_threshold = INITIAL_BUFFER_SIZE / 2;
        while let Some(chunk) = in_rx.recv().await {
            if tcp_write.write_all(&chunk).await.is_err() {
                return false;
            }
            consumed += 1;
            if consumed >= refill_threshold {
                let remaining = INITIAL_BUFFER_SIZE.saturating_sub(in_rx.len() as u32);
                consumed = 0;
                if out_for_write.send(encode_continue(stream_id, remaining)).await.is_err() {
                    return false;
                }
            }
        }
        let _ = tcp_write.shutdown().await;
        true
    });

    let mut read_buf = vec![0u8; 32 * 1024];
    let mut close_reason = CLOSE_VOLUNTARY;
    loop {
        match tcp_read.read(&mut read_buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out_tx
                    .send(encode_packet(PKT_DATA, stream_id, &read_buf[..n]))
                    .await
                    .is_err()
                {
                    close_reason = CLOSE_UNKNOWN;
                    break;
                }
            }
            Err(_) => {
                close_reason = CLOSE_NETWORK_ERROR;
                break;
            }
        }
    }

    write_task.abort();
    let _ = out_tx.send(encode_close(stream_id, close_reason)).await;
}
