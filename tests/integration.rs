use lanquic::bench::create_random_bench_file;
use lanquic::crypto::Identity;
use lanquic::daemon::{LanNode, NodeConfig};
use lanquic::protocol::{MessageKind, NodeEvent};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("lanquic-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

async fn start_local_node(alias: &str, token: &str, inbox: PathBuf) -> LanNode {
    let identity = Identity::generate().unwrap();
    let cfg = NodeConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        alias: alias.into(),
        token: token.into(),
        inbox_dir: inbox,
        identity,
        enable_discovery: false,
    };
    LanNode::start(cfg).await.unwrap()
}

#[tokio::test]
async fn test_mtls_token_rejection() {
    let dir_rx = temp_dir("tok-rx");
    let server = start_local_node("server", "correct-secret", dir_rx.clone()).await;
    let bad_client = start_local_node("bad", "wrong-secret", temp_dir("tok-tx")).await;

    let ping_res = bad_client.ping(server.local_addr, 1).await;
    assert!(ping_res.is_err(), "wrong pairing token must be rejected on ping");

    let msg_res = bad_client
        .send_message(server.local_addr, MessageKind::Chat, "sneaky".into())
        .await;
    assert!(msg_res.is_err(), "wrong pairing token must be rejected on msg");

    let fpath = dir_rx.join("blocked.bin");
    fs::write(&fpath, b"should not arrive").unwrap();
    let send_res = bad_client.send_path(server.local_addr, &fpath, 2).await;
    assert!(send_res.is_err(), "wrong pairing token must be rejected on send");

    bad_client.shutdown();
    server.shutdown();
    let _ = fs::remove_dir_all(&dir_rx);
}

#[tokio::test]
async fn test_parallel_8lane_transfer_and_concurrent_chat_and_delta() {
    let dir_rx = temp_dir("par-rx");
    let dir_tx = temp_dir("par-tx");
    let server = start_local_node("Hot Raspberry", "pair-123", dir_rx.clone()).await;
    let client = start_local_node("Big Lemon", "pair-123", dir_tx.clone()).await;

    let mut ev_rx = server.events.subscribe();
    let received_msgs = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let rec_c = received_msgs.clone();
    tokio::spawn(async move {
        while let Ok(ev) = ev_rx.recv().await {
            if let NodeEvent::MessageReceived { payload, .. } = ev {
                rec_c.lock().await.push(payload);
            }
        }
    });

    // 24 MiB = 6 chunks of 4 MiB each.
    let src_file = dir_tx.join("payload_24m.bin");
    let size = 24 * 1024 * 1024u64;
    create_random_bench_file(&src_file, size).unwrap();

    // Send 15 priority chat messages concurrently with the 8-lane file transfer.
    let stop = Arc::new(AtomicBool::new(false));
    let client_c = client.clone();
    let target = server.local_addr;
    let chat_task = tokio::spawn(async move {
        let mut rtts_ms = Vec::new();
        for i in 0..15 {
            let (rtt, _) = client_c
                .send_message(target, MessageKind::Chat, format!("concurrent-{i}"))
                .await
                .unwrap();
            rtts_ms.push(rtt.as_secs_f64() * 1000.0);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        rtts_ms
    });

    let summaries = client.send_path(server.local_addr, &src_file, 8).await.unwrap();
    stop.store(true, Ordering::Relaxed);
    let rtts = chat_task.await.unwrap();
    assert_eq!(summaries.len(), 1);
    let s = &summaries[0];
    assert_eq!(s.total_bytes, size);
    assert_eq!(s.total_chunks, 6);
    assert_eq!(s.chunks_skipped, 0);

    let saved = PathBuf::from(&s.saved_path);
    assert!(saved.exists());
    let src_bytes = fs::read(&src_file).unwrap();
    let dst_bytes = fs::read(&saved).unwrap();
    assert_eq!(blake3::hash(&src_bytes), blake3::hash(&dst_bytes));

    let mut sorted = rtts.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median_ms = sorted[sorted.len() / 2];
    assert!(
        median_ms < 25.0,
        "expected responsive concurrent chat RTT, got median {median_ms:.2} ms"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(received_msgs.lock().await.len(), 15);

    // Delta re-send test: flip 100 bytes inside chunk #2 (offset 8 MiB + 123).
    {
        let mut f = OpenOptions::new().write(true).open(&src_file).unwrap();
        f.seek(SeekFrom::Start(8 * 1024 * 1024 + 123)).unwrap();
        let patch = vec![0xA5u8; 100];
        f.write_all(&patch).unwrap();
        f.sync_data().unwrap();
    }

    let delta_s = &client.send_path(server.local_addr, &src_file, 8).await.unwrap()[0];
    assert_eq!(delta_s.total_chunks, 6);
    assert_eq!(
        delta_s.chunks_skipped, 5,
        "expected 5 of 6 chunks to be skipped via BLAKE3 delta check"
    );
    let src_bytes2 = fs::read(&src_file).unwrap();
    let dst_bytes2 = fs::read(&delta_s.saved_path).unwrap();
    assert_eq!(blake3::hash(&src_bytes2), blake3::hash(&dst_bytes2));

    client.shutdown();
    server.shutdown();
    let _ = fs::remove_dir_all(&dir_rx);
    let _ = fs::remove_dir_all(&dir_tx);
}

#[tokio::test]
async fn test_send_path_cancellable() {
    let dir_rx = temp_dir("cancel-rx");
    let dir_tx = temp_dir("cancel-tx");
    let server = start_local_node("server", "cancel-tok", dir_rx.clone()).await;
    let client = start_local_node("client", "cancel-tok", dir_tx.clone()).await;

    let src = dir_tx.join("small.txt");
    fs::write(&src, b"hello resumable transfer").unwrap();

    let cancel = Arc::new(AtomicBool::new(true));
    let err = client
        .send_path_cancellable(server.local_addr, &src, 2, cancel)
        .await
        .expect_err("pre-cancelled transfer must abort");
    assert!(
        err.to_string().contains("cancelled"),
        "expected cancelled error, got: {err}"
    );

    let ok = client
        .send_path_cancellable(server.local_addr, &src, 2, Arc::new(AtomicBool::new(false)))
        .await
        .expect("subsequent non-cancelled transfer must succeed");
    assert_eq!(ok.len(), 1);
    assert_eq!(fs::read(&ok[0].saved_path).unwrap(), b"hello resumable transfer");

    client.shutdown();
    server.shutdown();
    let _ = fs::remove_dir_all(&dir_rx);
    let _ = fs::remove_dir_all(&dir_tx);
}

#[tokio::test]
async fn test_agent_bus_and_capabilities() {
    use lanquic::agent::{AgentEnvelope, AgentMsgType};

    let dir_rx = temp_dir("agent-rx");
    let dir_tx = temp_dir("agent-tx");
    let server = start_local_node("server-agent", "tok-agent", dir_rx.clone()).await;
    let client = start_local_node("client-agent", "tok-agent", dir_tx.clone()).await;

    let mut env = AgentEnvelope::new(
        AgentMsgType::ApprovalRequest,
        "Backup request",
        "Transfer 1.2 GB archive",
    );
    env.data = serde_json::json!({ "size_gb": 1.2 });
    let raw = env.to_json_string().unwrap();
    let parsed = AgentEnvelope::parse_or_wrap(&raw);
    assert_eq!(parsed.task_id, env.task_id);
    assert_eq!(parsed.msg_type, AgentMsgType::ApprovalRequest);
    assert!(parsed.requires_approval);

    client
        .send_message(server.local_addr, MessageKind::AgentJson, raw)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let bus_path = dir_rx.join("agent_bus.jsonl");
    let msg_path = dir_rx.join("messages.jsonl");
    let bus_text = fs::read_to_string(&bus_path).expect("agent_bus.jsonl must be written");
    assert!(bus_text.contains(&env.task_id));
    if msg_path.exists() {
        let human_text = fs::read_to_string(&msg_path).unwrap_or_default();
        assert!(
            !human_text.contains(&env.task_id),
            "AgentJson must not pollute human messages.jsonl"
        );
    }

    let caps = client.query_capabilities(server.local_addr).await.unwrap();
    assert_eq!(caps.alias, "server-agent");
    assert!(caps.agent_ready);
    assert!(!caps.arch.is_empty());

    client.shutdown();
    server.shutdown();
    let _ = fs::remove_dir_all(&dir_rx);
    let _ = fs::remove_dir_all(&dir_tx);
}
