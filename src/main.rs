mod elf_builder;
mod inspector;
mod json;

use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use crate::elf_builder::all_presets;
use crate::inspector::inspect_elf64;
use crate::json::json_str;

const INDEX_HTML: &str = include_str!("../web/index.html");
const STYLES_CSS: &str = include_str!("../web/styles.css");
const APP_JS: &str = include_str!("../web/app.js");

fn main() {
    let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let addr = format!("0.0.0.0:{}", port);
    let listener = TcpListener::bind(&addr).expect("Failed to bind TCP listener");
    eprintln!("[elf-binary-xray] Listening on http://{}", addr);

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                thread::spawn(move || {
                    handle_connection(s);
                });
            }
            Err(e) => eprintln!("Connection error: {}", e),
        }
    }
}

fn handle_connection(mut stream: TcpStream) {
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(e) => {
            if e != "EOF" {
                let err = format!("{{\"error\":{}}}", json_str(&e));
                send_response(&mut stream, "400 Bad Request", "application/json; charset=utf-8", err.as_bytes());
            }
            return;
        }
    };

    let path = req.path.split('?').next().unwrap_or("/");

    match (req.method.as_str(), path) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(&mut stream, "200 OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes());
        }
        ("GET", "/styles.css") => {
            send_response(&mut stream, "200 OK", "text/css; charset=utf-8", STYLES_CSS.as_bytes());
        }
        ("GET", "/app.js") => {
            send_response(&mut stream, "200 OK", "application/javascript; charset=utf-8", APP_JS.as_bytes());
        }
        ("GET", "/api/health") => {
            let body = r#"{"status":"ok","storageMode":"stateless-memory","schema":"none","engine":"rust-elf-binary-xray","rustEdition":"2021"}"#;
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", body.as_bytes());
        }
        ("GET", "/api/presets") => {
            let mut out = String::from("{\"presets\":[");
            for (i, p) in all_presets().iter().enumerate() {
                if i > 0 { out.push(','); }
                out.push_str(&format!(
                    "{{\"id\":{},\"name\":{},\"tag\":{},\"filename\":{},\"description\":{},\"sizeBytes\":{}}}",
                    json_str(p.id),
                    json_str(p.name),
                    json_str(p.tag),
                    json_str(p.filename),
                    json_str(p.description),
                    p.bytes.len()
                ));
            }
            out.push_str("]}");
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", out.as_bytes());
        }
        ("GET", p) if p.starts_with("/api/preset/") => {
            let id = p.trim_start_matches("/api/preset/");
            match all_presets().into_iter().find(|m| m.id == id) {
                Some(m) => match inspect_elf64(m.filename, &m.bytes) {
                    Ok(report) => {
                        let json = report.to_json();
                        send_response(&mut stream, "200 OK", "application/json; charset=utf-8", json.as_bytes());
                    }
                    Err(e) => {
                        let err = format!("{{\"error\":{}}}", json_str(&e));
                        send_response(&mut stream, "400 Bad Request", "application/json; charset=utf-8", err.as_bytes());
                    }
                },
                None => {
                    let body = r#"{"error":"Preset not found"}"#;
                    send_response(&mut stream, "404 Not Found", "application/json; charset=utf-8", body.as_bytes());
                }
            }
        }
        ("POST", "/api/inspect") => {
            handle_inspect(&mut stream, &req);
        }
        ("OPTIONS", _) => {
            let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-Filename\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        }
        _ => {
            let body = r#"{"error":"Not Found"}"#;
            send_response(&mut stream, "404 Not Found", "application/json; charset=utf-8", body.as_bytes());
        }
    }
}

fn handle_inspect(stream: &mut TcpStream, req: &HttpRequest) {
    let ct_lower = req.content_type.to_ascii_lowercase();
    let (filename, bytes) = if ct_lower.contains("multipart/form-data") {
        match parse_multipart_binary(&req.content_type, &req.body) {
            Ok((fname, data)) => (fname, data),
            Err(e) => {
                let err = format!("{{\"error\":{}}}", json_str(&e));
                send_response(stream, "400 Bad Request", "application/json; charset=utf-8", err.as_bytes());
                return;
            }
        }
    } else {
        let fname = if req.x_filename.is_empty() {
            "uploaded.elf".to_string()
        } else {
            req.x_filename.clone()
        };
        (fname, req.body.clone())
    };

    match inspect_elf64(&filename, &bytes) {
        Ok(report) => {
            let json = report.to_json();
            send_response(stream, "200 OK", "application/json; charset=utf-8", json.as_bytes());
        }
        Err(e) => {
            let err = format!("{{\"error\":{}}}", json_str(&e));
            send_response(stream, "400 Bad Request", "application/json; charset=utf-8", err.as_bytes());
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    content_type: String,
    x_filename: String,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, String> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 16384];
    let header_end;

    loop {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("EOF".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err("Headers too large".to_string());
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut content_length: usize = 0;
    let mut content_type = String::new();
    let mut x_filename = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if kl == "content-length" {
                content_length = v.trim().parse().unwrap_or(0);
            } else if kl == "content-type" {
                content_type = v.trim().to_string();
            } else if kl == "x-filename" {
                x_filename = v.trim().to_string();
            }
        }
    }

    if content_length > 16 * 1024 * 1024 {
        return Err("Binary exceeds 16 MB upload limit".to_string());
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(HttpRequest {
        method,
        path,
        content_type,
        x_filename,
        body,
    })
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_multipart_binary(content_type: &str, body: &[u8]) -> Result<(String, Vec<u8>), String> {
    let boundary = content_type
        .split(';')
        .find_map(|part| {
            let t = part.trim();
            t.strip_prefix("boundary=").map(|b| b.trim_matches('"').to_string())
        })
        .ok_or_else(|| "Missing multipart boundary".to_string())?;

    let delim = format!("--{}", boundary).into_bytes();
    let mut cursor = 0usize;

    while let Some(pos) = find_subsequence(&body[cursor..], &delim) {
        let part_start = cursor + pos + delim.len();
        if part_start + 2 <= body.len() && &body[part_start..part_start + 2] == b"--" {
            break;
        }
        let next_pos = match find_subsequence(&body[part_start..], &delim) {
            Some(np) => part_start + np,
            None => body.len(),
        };
        let part = &body[part_start..next_pos];
        if let Some(hdr_end) = find_subsequence(part, b"\r\n\r\n") {
            let headers_str = String::from_utf8_lossy(&part[..hdr_end]);
            if headers_str.contains("name=\"file\"") || headers_str.contains("filename=") {
                let fname = extract_filename(&headers_str).unwrap_or_else(|| "uploaded.elf".to_string());
                let mut content = &part[hdr_end + 4..];
                if content.ends_with(b"\r\n") {
                    content = &content[..content.len() - 2];
                }
                return Ok((fname, content.to_vec()));
            }
        }
        cursor = next_pos;
    }

    Err("No 'file' field found in multipart upload".to_string())
}

fn extract_filename(headers: &str) -> Option<String> {
    for line in headers.lines() {
        if line.to_ascii_lowercase().contains("content-disposition") {
            if let Some(pos) = line.find("filename=\"") {
                let rest = &line[pos + 10..];
                if let Some(end) = rest.find('"') {
                    let name = &rest[..end];
                    if !name.is_empty() {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

fn send_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}
