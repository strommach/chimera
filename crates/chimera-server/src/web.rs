//! Embedded HTTP Web UI server (`axum` + `rust-embed`) serving the exact same
//! Svelte 5 frontend and binary viewport frames as the Tauri desktop shell.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chimera_core::Addr;
use rust_embed::RustEmbed;
use serde::Deserialize;

use crate::session::ChimeraSession;

#[derive(RustEmbed)]
#[folder = "../../ui/dist"]
struct UiAssets;

type SharedSession = Arc<ChimeraSession>;
type ApiResult<T> = Result<Json<T>, (StatusCode, String)>;

fn api_err(err: String) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, err)
}

#[derive(Debug, Deserialize)]
struct OpenTargetReq {
    path: String,
    arch: Option<String>,
    raw: Option<bool>,
    base: Option<Addr>,
}

#[derive(Debug, Deserialize)]
struct PathReq {
    path: String,
}

#[derive(Debug, Deserialize)]
struct PageQuery {
    filter: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct AddrQuery {
    addr: Addr,
}

#[derive(Debug, Deserialize)]
struct DisasmSliceQuery {
    start_line: usize,
    count: usize,
}

#[derive(Debug, Deserialize)]
struct HexSliceQuery {
    va: Addr,
    len: usize,
}

#[derive(Debug, Deserialize)]
struct AnnotationReq {
    kind: String,
    addr: Addr,
    value: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SearchPatternQuery {
    pattern: String,
    limit: Option<usize>,
}

/// Builds the complete Axum router (JSON/binary API + embedded Svelte SPA).
pub fn build_router(session: SharedSession) -> Router {
    Router::new()
        .route("/api/status", get(handle_status))
        .route("/api/open_target", post(handle_open_target))
        .route("/api/save_project", post(handle_save_project))
        .route("/api/functions", get(handle_list_functions))
        .route("/api/strings", get(handle_list_strings))
        .route("/api/xrefs", get(handle_get_xrefs))
        .route("/api/disasm_slice", get(handle_disasm_slice))
        .route("/api/hex_slice", get(handle_hex_slice))
        .route("/api/line_for_address", get(handle_line_for_address))
        .route("/api/annotation", post(handle_annotation))
        .route("/api/undo", post(handle_undo))
        .route("/api/redo", post(handle_redo))
        .route("/api/run_lua", post(handle_run_lua))
        .route("/api/cfg", get(handle_cfg))
        .route("/api/decompile", get(handle_decompile))
        .route("/api/search_pattern", get(handle_search_pattern))
        .fallback(serve_static)
        .with_state(session)
}

/// Binds and serves the embedded Chimera Web UI until Ctrl-C.
pub async fn serve_web_ui(
    session: SharedSession,
    host: &str,
    port: u16,
    open_browser: bool,
) -> io::Result<()> {
    let bind_addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    let local_addr: SocketAddr = listener.local_addr()?;
    let url = format!("http://{local_addr}");

    println!("Chimera Web UI listening on {url}");
    if open_browser {
        open_in_browser(&url);
    }

    let app = build_router(session);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            println!("\nShutting down Chimera Web UI...");
        })
        .await
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

async fn handle_status(State(session): State<SharedSession>) -> ApiResult<Option<crate::ProjectSummary>> {
    session.current_summary().map(Json).map_err(api_err)
}

async fn handle_open_target(
    State(session): State<SharedSession>,
    Json(req): Json<OpenTargetReq>,
) -> ApiResult<crate::ProjectSummary> {
    let summary = tokio::task::spawn_blocking(move || {
        session.open_target(req.path, req.arch, req.raw, req.base)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("task panicked: {e}")))?
    .map_err(api_err)?;
    Ok(Json(summary))
}

async fn handle_save_project(
    State(session): State<SharedSession>,
    Json(req): Json<PathReq>,
) -> ApiResult<String> {
    session.save_project(req.path).map(Json).map_err(api_err)
}

async fn handle_list_functions(
    State(session): State<SharedSession>,
    Query(q): Query<PageQuery>,
) -> ApiResult<crate::FunctionPage> {
    session
        .list_functions(q.filter, q.offset, q.limit)
        .map(Json)
        .map_err(api_err)
}

async fn handle_list_strings(
    State(session): State<SharedSession>,
    Query(q): Query<PageQuery>,
) -> ApiResult<crate::StringPage> {
    session
        .list_strings(q.filter, q.offset, q.limit)
        .map(Json)
        .map_err(api_err)
}

async fn handle_get_xrefs(
    State(session): State<SharedSession>,
    Query(q): Query<AddrQuery>,
) -> ApiResult<crate::XrefBundle> {
    session.get_xrefs(q.addr).map(Json).map_err(api_err)
}

async fn handle_disasm_slice(
    State(session): State<SharedSession>,
    Query(q): Query<DisasmSliceQuery>,
) -> Result<Response, (StatusCode, String)> {
    let bytes = session
        .read_disasm_slice(q.start_line, q.count)
        .map_err(api_err)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

async fn handle_hex_slice(
    State(session): State<SharedSession>,
    Query(q): Query<HexSliceQuery>,
) -> Result<Response, (StatusCode, String)> {
    let bytes = session.read_hex_slice(q.va, q.len).map_err(api_err)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

async fn handle_line_for_address(
    State(session): State<SharedSession>,
    Query(q): Query<AddrQuery>,
) -> ApiResult<Option<usize>> {
    session.line_for_address(q.addr).map(Json).map_err(api_err)
}

async fn handle_annotation(
    State(session): State<SharedSession>,
    Json(req): Json<AnnotationReq>,
) -> ApiResult<crate::MutationStatus> {
    session
        .apply_annotation(&req.kind, req.addr, req.value)
        .map(Json)
        .map_err(api_err)
}

async fn handle_undo(State(session): State<SharedSession>) -> ApiResult<crate::MutationStatus> {
    session.undo_annotation().map(Json).map_err(api_err)
}

async fn handle_redo(State(session): State<SharedSession>) -> ApiResult<crate::MutationStatus> {
    session.redo_annotation().map(Json).map_err(api_err)
}

async fn handle_run_lua(
    State(session): State<SharedSession>,
    Json(req): Json<PathReq>,
) -> ApiResult<crate::PluginRunOutput> {
    session.run_lua_script(&req.path).map(Json).map_err(api_err)
}

async fn handle_cfg(
    State(session): State<SharedSession>,
    Query(q): Query<AddrQuery>,
) -> ApiResult<Option<chimera_core::CfgLayout>> {
    session.get_function_cfg(q.addr).map(Json).map_err(api_err)
}

async fn handle_decompile(
    State(session): State<SharedSession>,
    Query(q): Query<AddrQuery>,
) -> ApiResult<Option<chimera_ir::DecompiledFunction>> {
    session.decompile_function(q.addr).map(Json).map_err(api_err)
}

async fn handle_search_pattern(
    State(session): State<SharedSession>,
    Query(q): Query<SearchPatternQuery>,
) -> ApiResult<Vec<chimera_core::PatternMatch>> {
    session
        .search_bytes_pattern(&q.pattern, q.limit)
        .map(Json)
        .map_err(api_err)
}

async fn serve_static(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let asset_path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(content) = UiAssets::get(asset_path) {
        let mime = mime_guess::from_path(asset_path).first_or_octet_stream();
        return (
            [(header::CONTENT_TYPE, mime.as_ref().to_string())],
            content.data.into_owned(),
        )
            .into_response();
    }

    // SPA fallback to index.html for unknown non-API routes.
    if !raw_path.starts_with("api/") {
        if let Some(index) = UiAssets::get("index.html") {
            return (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                index.data.into_owned(),
            )
                .into_response();
        }
    }

    (StatusCode::NOT_FOUND, "Not Found").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_get(addr: SocketAddr, path: &str) -> (u16, Vec<u8>) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&buf[..sep]);
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, buf[sep + 4..].to_vec())
    }

    #[tokio::test]
    async fn web_ui_serves_static_index_json_status_and_binary_disasm_frame() {
        let tmp = std::env::temp_dir().join(format!("chimera_web_test_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let bin_path = tmp.join("tiny.bin");
        std::fs::write(&bin_path, [0x55u8, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]).unwrap();

        let session = Arc::new(ChimeraSession::new());
        session
            .open_target(
                bin_path.display().to_string(),
                Some("x86_64".into()),
                Some(true),
                Some(0x1000),
            )
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(session);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (st_root, body_root) = http_get(addr, "/").await;
        assert_eq!(st_root, 200);
        assert!(String::from_utf8_lossy(&body_root).contains("<!doctype html>") || String::from_utf8_lossy(&body_root).contains("<html"));

        let (st_status, body_status) = http_get(addr, "/api/status").await;
        assert_eq!(st_status, 200);
        let summary: serde_json::Value = serde_json::from_slice(&body_status).unwrap();
        assert_eq!(summary["arch"], "x86_64");
        assert_eq!(summary["function_count"], 1);

        let (st_frame, frame) = http_get(addr, "/api/disasm_slice?start_line=0&count=16").await;
        assert_eq!(st_frame, 200);
        let total_lines = u32::from_le_bytes(frame[0..4].try_into().unwrap());
        assert_eq!(total_lines, 8);

        let (st_dec, body_dec) = http_get(addr, "/api/decompile?addr=4096").await;
        assert_eq!(st_dec, 200);
        let dec: serde_json::Value = serde_json::from_slice(&body_dec).unwrap();
        assert!(dec["code"].as_str().unwrap().contains("return 0;"));

        server.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
