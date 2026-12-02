mod muzzle;
mod tls_ca;

use axum::{
    body::Body,
    extract::State,
    http::{header, StatusCode},
    response::{Html, Response},
    routing::{get, post},
    Json, Router,
};
use muzzle::MuzzleEngine;
use serde::Deserialize;
use std::sync::Arc;
use tls_ca::{detect_lan_ip, TlsBundle};

const UI_HTML: &str = include_str!("ui.html");

struct AppState {
    muzzle: MuzzleEngine,
    tls: Option<TlsBundle>,
    lan_ip: String,
}

#[derive(Deserialize)]
struct ModeReq {
    ip: String,
    mode: String,
}

#[derive(Deserialize)]
struct RenameReq {
    ip: String,
    name: String,
}

#[derive(Deserialize)]
struct DomainReq {
    domain: String,
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args: Vec<String> = std::env::args().collect();
    let mut dns_port: u16 = 5354;
    let mut upstream = String::from("1.1.1.1:53");
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--dns-port" if i + 1 < args.len() => {
                dns_port = args[i + 1].parse().unwrap_or(5354);
                i += 2;
            }
            "--upstream" if i + 1 < args.len() => {
                upstream = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let lan_ip = detect_lan_ip().unwrap_or_else(|| "127.0.0.1".into());
    let muzzle_eng = MuzzleEngine::open_default(dns_port, upstream);

    // Spawn embedded Pure-Rust Smart-TV DNS Sinkhole
    tokio::spawn(muzzle_eng.clone().run_dns_server());

    let state = Arc::new(AppState {
        muzzle: muzzle_eng,
        tls: TlsBundle::load_or_generate(8445).ok(),
        lan_ip,
    });

    let app = Router::new()
        .route("/", get(|| async { Html(UI_HTML) }))
        .route("/api/status", get(api_status))
        .route("/api/scan", post(api_scan))
        .route("/api/device/mode", post(api_mode))
        .route("/api/device/rename", post(api_rename))
        .route("/api/block/add", post(api_block_add))
        .route("/api/block/remove", post(api_block_remove))
        .route("/api/simulate", post(api_simulate))
        .route("/api/https/ca.crt", get(api_ca_crt))
        .with_state(state.clone());

    if let Some(bundle) = state.tls.clone() {
        let https_app = app.clone();
        tokio::spawn(async move {
            match bundle.rustls_config().await {
                Ok(cfg) => {
                    let addr: std::net::SocketAddr =
                        format!("0.0.0.0:{}", bundle.https_port).parse().unwrap();
                    eprintln!(
                        "[caprun-muzzle] HTTPS listening on https://{}:{} (CA: /api/https/ca.crt)",
                        bundle.lan_ip, bundle.https_port
                    );
                    if let Err(e) = axum_server::bind_rustls(addr, cfg)
                        .serve(https_app.into_make_service())
                        .await
                    {
                        eprintln!("[caprun-muzzle] HTTPS error: {e}");
                    }
                }
                Err(e) => eprintln!("[caprun-muzzle] rustls init error: {e}"),
            }
        });
    }

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8097")
        .await
        .expect("Failed to bind 0.0.0.0:8097");
    eprintln!("[caprun-muzzle] HTTP listening on http://0.0.0.0:8097");
    axum::serve(listener, app).await.unwrap();
}

async fn api_status(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(st.muzzle.snapshot(&st.lan_ip))
}

async fn api_scan(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let count = st.muzzle.scan_lan_arp();
    Json(serde_json::json!({ "ok": true, "device_count": count }))
}

async fn api_mode(
    State(st): State<Arc<AppState>>,
    Json(req): Json<ModeReq>,
) -> Json<serde_json::Value> {
    match st.muzzle.set_device_mode(&req.ip, &req.mode) {
        Ok(dev) => Json(serde_json::json!({ "ok": true, "device": dev })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_rename(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RenameReq>,
) -> Json<serde_json::Value> {
    match st.muzzle.rename_device(&req.ip, &req.name) {
        Ok(dev) => Json(serde_json::json!({ "ok": true, "device": dev })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_block_add(
    State(st): State<Arc<AppState>>,
    Json(req): Json<DomainReq>,
) -> Json<serde_json::Value> {
    match st.muzzle.add_custom_block(&req.domain) {
        Ok(dom) => Json(serde_json::json!({ "ok": true, "domain": dom })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_block_remove(
    State(st): State<Arc<AppState>>,
    Json(req): Json<DomainReq>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": st.muzzle.remove_custom_block(&req.domain) }))
}

async fn api_simulate(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let tv_ip = "10.0.0.250";
    let _ = st.muzzle.set_device_mode(tv_ip, "MUZZLE");
    let _ = st.muzzle.rename_device(tv_ip, "Demo Smart TV (Simulated)");
    // 1. Streaming CDN -> ALLOWED
    st.muzzle.evaluate_dns_query(tv_ip, "r3---sn-video.googlevideo.com", Some(false));
    st.muzzle.evaluate_dns_query(tv_ip, "ipv4-c001.nflxvideo.net", Some(false));
    // 2. 3 AM Smart-TV ACR & telemetry -> MUZZLED & flagged as 3 AM snoop
    st.muzzle.evaluate_dns_query(tv_ip, "acr.samsungcloudsolution.com", Some(true));
    st.muzzle.evaluate_dns_query(tv_ip, "api.vidaa.com", Some(true));
    st.muzzle.evaluate_dns_query(tv_ip, "scribe.logs.roku.com", Some(true));
    Json(serde_json::json!({ "ok": true }))
}

async fn api_ca_crt(State(st): State<Arc<AppState>>) -> Response {
    let Some(b) = &st.tls else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("CA not initialized"))
            .unwrap();
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-x509-ca-cert")
        .header(header::CONTENT_DISPOSITION, "attachment; filename=\"caprun-muzzle-ca.crt\"")
        .body(Body::from(b.ca_pem.clone()))
        .unwrap()
}
