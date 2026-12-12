//! CodeFree-O native CLI credential bridge.
//!
//! Reads the refresh token from CodeFree-O's own credential store, exchanges it
//! for the short-lived `x_cf_token`, and sends the signed CodeFree request
//! headers without running a separate local proxy process.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hmac;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, sync::OnceLock, time::Duration};
use tokio::sync::Mutex;

const APP_ID: &str = "2542334461226y3rzqmr";
const CLIENT_SECRET: &str = "254233446135xuMOKaXTmgNMby4f42Ae7DRhEBAe";
const SIGNING_SECRET_B64: &str = "HJhzHSFDctmDwSiXLdiidecX8p1uBmG2HHbTf5rD9n4=";
const TOKEN_URL: &str = "https://www.srdcloud.cn/api/usercenterbackend/oauth/access_token";
pub const COMPLETIONS_URL: &str = "https://www.srdcloud.cn/api/acbackend/codechat/v1/completions";
const ENCRYPTION_KEY_LABEL: &[u8] = b"codefree-o-refresh-token-local-encryption-key-v1";
const CLIENT_VERSION: &str = "1.12.0";

#[derive(Debug)]
struct CachedToken {
    user_id: String,
    refresh_token: String,
    cf_token: String,
    expires_at_ms: i64,
}

static TOKEN_CACHE: OnceLock<Mutex<Option<CachedToken>>> = OnceLock::new();

fn cache() -> &'static Mutex<Option<CachedToken>> {
    TOKEN_CACHE.get_or_init(|| Mutex::new(None))
}

fn credential_path() -> Result<PathBuf, String> {
    dirs::home_dir()
        .map(|home| home.join(".codefree-o/.local/share/codefree.json"))
        .ok_or_else(|| "无法定位用户主目录".to_string())
}

fn encryption_key() -> [u8; 32] {
    Sha256::digest(ENCRYPTION_KEY_LABEL).into()
}

fn decrypt_refresh_token(encrypted: &str) -> Result<String, String> {
    let parts = encrypted.split(':').collect::<Vec<_>>();
    if parts.len() != 4 || parts[0] != "v1" {
        return Err("CodeFree-O refresh token 格式不受支持，请重新登录 CodeFree-O".into());
    }
    let nonce = STANDARD
        .decode(parts[1])
        .map_err(|_| "CodeFree-O token IV 无效")?;
    let nonce: [u8; 12] = nonce
        .try_into()
        .map_err(|_| "CodeFree-O token IV 长度无效")?;
    let mut ciphertext = STANDARD
        .decode(parts[2])
        .map_err(|_| "CodeFree-O token 密文无效")?;
    ciphertext.extend(
        STANDARD
            .decode(parts[3])
            .map_err(|_| "CodeFree-O token 校验标签无效")?,
    );
    let key = UnboundKey::new(&AES_256_GCM, &encryption_key())
        .map_err(|_| "无法初始化 CodeFree-O token 解密")?;
    let key = LessSafeKey::new(key);
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut ciphertext,
        )
        .map_err(|_| "无法解密 CodeFree-O 登录态，请重新登录 CodeFree-O")?;
    String::from_utf8(plaintext.to_vec())
        .map_err(|_| "CodeFree-O refresh token 不是有效文本".into())
}

fn encrypt_refresh_token(token: &str) -> Result<String, String> {
    let rng = ring::rand::SystemRandom::new();
    let mut nonce = [0u8; 12];
    use ring::rand::SecureRandom;
    rng.fill(&mut nonce)
        .map_err(|_| "无法生成 CodeFree-O token nonce")?;
    let key = UnboundKey::new(&AES_256_GCM, &encryption_key())
        .map_err(|_| "无法初始化 CodeFree-O token 加密")?;
    let key = LessSafeKey::new(key);
    let mut ciphertext = token.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::empty(),
        &mut ciphertext,
    )
    .map_err(|_| "无法加密 CodeFree-O refresh token")?;
    let tag_at = ciphertext.len() - 16;
    Ok(format!(
        "v1:{}:{}:{}",
        STANDARD.encode(nonce),
        STANDARD.encode(&ciphertext[..tag_at]),
        STANDARD.encode(&ciphertext[tag_at..])
    ))
}

async fn save_rotated_refresh_token(
    path: &PathBuf,
    raw: &Value,
    token: &str,
    expires_at: i64,
    user_id: &str,
) -> Result<(), String> {
    let mut next = raw.clone();
    let object = next
        .as_object_mut()
        .ok_or("CodeFree-O 登录态必须是 JSON 对象")?;
    object.insert(
        "encryptedRefreshCfToken".into(),
        Value::String(encrypt_refresh_token(token)?),
    );
    object.insert("refreshCfTokenExpiresAt".into(), Value::from(expires_at));
    object.insert("userId".into(), Value::String(user_id.to_string()));
    object.remove("refreshCfToken");

    let temp_path = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let bytes =
        serde_json::to_vec(&next).map_err(|e| format!("序列化 CodeFree-O 登录态失败: {e}"))?;
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temp_path)
        .map_err(|e| format!("写入 CodeFree-O 登录态失败: {e}"))?;
    let write_result = (|| -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("设置 CodeFree-O 登录态权限失败: {e}"))?;
        }
        file.write_all(&bytes)
            .map_err(|e| format!("写入 CodeFree-O 登录态失败: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("保存 CodeFree-O 登录态失败: {e}"))
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "CodeFree-O 已轮换 refresh token，但保存本地登录态失败，请重新登录后重试: {error}"
        ));
    }
    if let Err(error) = replace_file(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "CodeFree-O 已轮换 refresh token，但写回本地登录态失败，请重新登录后重试: {error}"
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace_file(source: &PathBuf, destination: &PathBuf) -> std::io::Result<()> {
    fs::rename(source, destination)
}

#[cfg(windows)]
fn replace_file(source: &PathBuf, destination: &PathBuf) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let source = source
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let destination = destination
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let replaced = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if replaced == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

async fn get_cf_token(
    path: &PathBuf,
    raw: &Value,
    user_id: &str,
    refresh_token: &str,
) -> Result<String, String> {
    let mut cached = cache().lock().await;
    let now = chrono::Utc::now().timestamp_millis();
    if let Some(entry) = cached.as_ref().filter(|entry| {
        entry.user_id == user_id
            && entry.refresh_token == refresh_token
            && entry.expires_at_ms > now + 30_000
    }) {
        return Ok(entry.cf_token.clone());
    }

    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("创建 CodeFree-O OAuth 客户端失败: {e}"))?
        .post(TOKEN_URL)
        .header("accept", "application/json")
        .form(&[
            ("grant_type", "refresh_x_cf_token"),
            ("client_id", APP_ID),
            ("client_secret", CLIENT_SECRET),
            ("x_cf_refresh_token", refresh_token),
        ])
        .send()
        .await
        .map_err(|e| format!("刷新 CodeFree-O 登录态失败: {e}"))?;
    let status = response.status();
    let response_text = response
        .text()
        .await
        .map_err(|e| format!("读取 CodeFree-O 刷新结果失败: {e}"))?;
    let data: Value = serde_json::from_str(&response_text).unwrap_or_else(|_| {
        Value::Object(
            url::form_urlencoded::parse(response_text.as_bytes())
                .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
                .collect(),
        )
    });
    let cf_token = data
        .get("x_cf_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("CodeFree-O 刷新失败（HTTP {status}），请重新登录 CodeFree-O"))?
        .to_string();
    if !status.is_success() {
        return Err(format!(
            "CodeFree-O 刷新失败（HTTP {status}），请重新登录 CodeFree-O"
        ));
    }

    let expires_in = data
        .get("x_cf_token_expires_in")
        .and_then(Value::as_i64)
        .filter(|s| *s > 0)
        .unwrap_or(7200);
    let expires_at = now + expires_in * 1000;
    let next_refresh = data
        .get("x_cf_refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(refresh_token);
    let next_user_id = data
        .get("uid")
        .map(|value| {
            value
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| value.to_string())
        })
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| user_id.to_string());
    let next_refresh_expires = data
        .get("x_cf_refresh_token_expires_in")
        .and_then(Value::as_i64)
        .filter(|s| *s > 0)
        .map(|ttl| now + ttl * 1000)
        .or_else(|| raw.get("refreshCfTokenExpiresAt").and_then(Value::as_i64))
        .unwrap_or(0);
    if next_refresh != refresh_token || next_user_id != user_id {
        save_rotated_refresh_token(path, raw, next_refresh, next_refresh_expires, &next_user_id)
            .await?;
    }
    *cached = Some(CachedToken {
        user_id: next_user_id,
        refresh_token: next_refresh.to_string(),
        cf_token: cf_token.clone(),
        expires_at_ms: expires_at,
    });
    Ok(cf_token)
}

/// Drops the cached x_cf_token after upstream rejected it (401), so the next
/// request exchanges the refresh token for a fresh one. The server-side TTL can
/// be shorter than the advertised/default lifetime, and concurrent CLI logins
/// may invalidate a token early; the cache alone cannot detect either.
pub async fn invalidate_cached_token() {
    *cache().lock().await = None;
}

/// Loads the CodeFree-O login state and exchanges the refresh token for a valid
/// `x_cf_token`. Returns `(userId, x_cf_token, refresh_token)`; the refresh token
/// is only used for redaction and must never be logged.
async fn load_identity() -> Result<(String, String, String), String> {
    let path = credential_path()?;
    let bytes = fs::read(&path).map_err(|e| format!("读取 CodeFree-O 登录态失败: {e}"))?;
    let raw: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("CodeFree-O 登录态不是有效 JSON: {e}"))?;
    let user_id = raw
        .get("userId")
        .map(|value| {
            value
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| value.to_string())
        })
        .filter(|s| !s.is_empty())
        .ok_or("CodeFree-O 登录态缺少 userId，请重新登录 CodeFree-O")?;
    let encrypted = raw
        .get("encryptedRefreshCfToken")
        .and_then(Value::as_str)
        .ok_or("CodeFree-O 登录态缺少 refresh token，请升级并重新登录 CodeFree-O")?;
    let refresh_token = decrypt_refresh_token(encrypted)?;
    let cf_token = get_cf_token(&path, &raw, &user_id, &refresh_token).await?;
    Ok((user_id, cf_token, refresh_token))
}

/// Builds the four `X-Cf-*` HMAC signature headers for the given HTTP method.
/// The signing payload is `METHOD\nAPP_ID\ntimestamp\nnonce` (method upper-case).
fn cf_signature_headers(method: &str) -> Result<Vec<(String, String)>, String> {
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let nonce = format!(
        "remote-cf-token-hmac-manual-{}-{}",
        chrono::Utc::now().timestamp_millis(),
        uuid::Uuid::new_v4()
    );
    let payload = format!("{method}\n{APP_ID}\n{timestamp}\n{nonce}");
    let signing_key = STANDARD
        .decode(SIGNING_SECRET_B64)
        .map_err(|_| "CodeFree-O 签名配置无效")?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &signing_key);
    let signature = STANDARD.encode(hmac::sign(&key, payload.as_bytes()).as_ref());
    Ok(vec![
        ("X-Cf-AppId".into(), APP_ID.into()),
        ("X-Cf-Timestamp".into(), timestamp),
        ("X-Cf-Nonce".into(), nonce),
        ("X-Cf-Signature".into(), signature),
    ])
}

/// Builds CodeFree-O's direct upstream request headers. Returned secret strings
/// are only used by the forwarder's redaction policy and must never be logged.
pub async fn request_headers(
    model: &str,
) -> Result<(Vec<(http::HeaderName, http::HeaderValue)>, Vec<String>), String> {
    let (user_id, cf_token, refresh_token) = load_identity().await?;

    let timestamp = chrono::Utc::now().timestamp().to_string();
    let nonce = format!(
        "remote-cf-token-hmac-manual-{}-{}",
        chrono::Utc::now().timestamp_millis(),
        uuid::Uuid::new_v4()
    );
    let payload = format!("POST\n{APP_ID}\n{timestamp}\n{nonce}");
    let signing_key = STANDARD
        .decode(SIGNING_SECRET_B64)
        .map_err(|_| "CodeFree-O 签名配置无效")?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &signing_key);
    let signature = STANDARD.encode(hmac::sign(&key, payload.as_bytes()).as_ref());

    let mut headers = Vec::new();
    for (name, value) in [
        ("authorization", "Bearer codefree".to_string()),
        ("userId", user_id.clone()),
        ("projectId", "0".into()),
        ("subService", "codefree_o_chat".into()),
        ("clientType", "codefree-o".into()),
        ("clientVersion", CLIENT_VERSION.into()),
        ("codefreeClient", "codefreeo".into()),
        ("modelName", model.into()),
        ("X-Codefree-Quota-Schema", "1".into()),
        ("X-Cf-AppId", APP_ID.into()),
        ("X-Cf-Timestamp", timestamp),
        ("X-Cf-Nonce", nonce),
        ("X-Cf-Signature", signature),
        ("X-Cf-Token", cf_token.clone()),
        ("content-type", "application/json".into()),
        ("accept", "text/event-stream".into()),
    ] {
        let name = http::HeaderName::from_bytes(name.as_bytes()).map_err(|e| e.to_string())?;
        let value = http::HeaderValue::from_str(&value)
            .map_err(|e| format!("CodeFree-O 请求头无效: {e}"))?;
        headers.push((name, value));
    }
    let secrets = vec![refresh_token, cf_token];
    Ok((headers, secrets))
}

/// A model discovered from CodeFree-O's live catalog, with the capability
/// metadata the server reports so the provider card can auto-fill it.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeFreeCatalogModel {
    /// User-facing model id (canonical `-TokenPlan` suffix stripped) for display
    /// and matching against the preset catalog.
    pub id: String,
    /// Exact upstream `modelName` from the server. New models may NOT use the
    /// `-TokenPlan` suffix, so the proxy passes this through unchanged for them.
    pub model_name: String,
    pub display_name: String,
    /// Context window: `maxTotalTokens`, else `maxTokens + maxOutputTokens`.
    pub context_window: u64,
    /// `modelType == "multimodal"` → accepts image input.
    pub supports_image: bool,
}

/// Fetches the live model catalog from CodeFree-O's model-manager endpoint.
///
/// Mirrors the CLI's `GET {base}/api/acbackend/modelmgr/v1/clients/codefree-o/versions/{version}`
/// discovery call: same signed `X-Cf-*` headers (method `GET`), `X-Cf-Token`,
/// `userId` and `projectId`. On a 401 the cached token is dropped and the request
/// is retried once with a freshly exchanged token, exactly like the CLI's `kQ`.
///
/// Returns user-facing model ids (the canonical `-TokenPlan` suffix stripped, to
/// match the preset catalog) plus the server-reported context window and image
/// capability, so newly added models get their metadata auto-filled.
pub async fn fetch_model_catalog() -> Result<Vec<CodeFreeCatalogModel>, String> {
    let url = format!(
        "https://www.srdcloud.cn/api/acbackend/modelmgr/v1/clients/codefree-o/versions/{CLIENT_VERSION}"
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("创建 CodeFree-O 模型目录客户端失败: {e}"))?;

    let mut retried = false;
    loop {
        let (user_id, cf_token, _refresh_token) = load_identity().await?;
        let mut request = client
            .get(&url)
            .header("accept", "application/json")
            .header("X-Cf-Token", cf_token.as_str())
            .header("userId", user_id.as_str())
            .header("projectId", "0");
        for (name, value) in cf_signature_headers("GET")? {
            request = request.header(name, value);
        }
        let response = request
            .send()
            .await
            .map_err(|e| format!("拉取 CodeFree-O 模型目录失败: {e}"))?;
        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED && !retried {
            retried = true;
            invalidate_cached_token().await;
            continue;
        }
        let text = response
            .text()
            .await
            .map_err(|e| format!("读取 CodeFree-O 模型目录失败: {e}"))?;
        if !status.is_success() {
            return Err(format!("CodeFree-O 模型目录拉取失败（HTTP {status}）"));
        }
        let data: Value = serde_json::from_str(&text)
            .map_err(|e| format!("CodeFree-O 模型目录响应不是有效 JSON: {e}"))?;
        if data.get("optResult").and_then(Value::as_i64) != Some(0) {
            let msg = data
                .get("msg")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("未知错误");
            return Err(format!("CodeFree-O 模型目录拉取失败：{msg}"));
        }
        let entries = data
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut models = Vec::new();
        let mut raw_names = Vec::new();
        let mut model_types = Vec::new();
        for entry in entries {
            let Some(model_name) = entry
                .get("modelName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            raw_names.push(model_name.to_string());
            let model_type = entry
                .get("modelType")
                .and_then(Value::as_str)
                .unwrap_or("?");
            model_types.push(format!("{model_name}:{model_type}"));
            let id = model_name
                .strip_suffix("-TokenPlan")
                .unwrap_or(model_name)
                .to_string();
            let display_name = entry
                .get("displayName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(model_name)
                .to_string();
            // Same defaults as the CLI's catalog mapping (iG).
            let positive = |key: &str| -> Option<u64> {
                entry.get(key).and_then(Value::as_u64).filter(|v| *v > 0)
            };
            let max_tokens = positive("maxTokens").unwrap_or(80_000);
            let max_output = positive("maxOutputTokens").unwrap_or(8_000);
            let context_window = positive("maxTotalTokens").unwrap_or(max_tokens + max_output);
            let supports_image = model_type == "multimodal";
            models.push(CodeFreeCatalogModel {
                id,
                model_name: model_name.to_string(),
                display_name,
                context_window,
                supports_image,
            });
        }
        log::info!(
            "[CodeFree-O] 模型目录拉取成功：{} 个模型 [{}]；原始 modelName [{}]；modelType [{}]",
            models.len(),
            models
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            raw_names.join(", "),
            model_types.join(", ")
        );
        return Ok(models);
    }
}

/// Map supported user-facing names to CodeFree-O's canonical TokenPlan models.
pub fn upstream_model(model: &str) -> Result<String, String> {
    let trimmed = model.trim();
    let base = trimmed.strip_suffix("[1M]").unwrap_or(trimmed);
    let base = base.strip_suffix("-TokenPlan").unwrap_or(base);
    let base = base.strip_suffix("[1M]").unwrap_or(base);
    let mapped = [
        "DeepSeek-V4-Flash-0731",
        "DeepSeek-V4.1-Flash-1017",
        "GLM-5.2",
        "GLM-5.3",
        "Qwen3.8-27B",
    ]
    .iter()
    .find(|candidate| candidate.eq_ignore_ascii_case(base))
    .copied()
    .or_else(|| {
        let normalized = base.to_ascii_lowercase().replace('-', "").replace('.', "");
        match normalized.as_str() {
            "deepseekv4flash0731" | "deepseekv4flash" => Some("DeepSeek-V4-Flash-0731"),
            "deepseekv41flash1017" | "deepseekv41flash" => Some("DeepSeek-V4.1-Flash-1017"),
            "glm52" => Some("GLM-5.2"),
            "glm53" => Some("GLM-5.3"),
            "qwen3827b" | "qwen38" => Some("Qwen3.8-27B"),
            _ => None,
        }
    });
    match mapped {
        Some(canonical) => Ok(format!("{canonical}-TokenPlan")),
        // Unknown models pass through verbatim: newer catalog entries (e.g.
        // TeleXing4.0-29B-A4B, Xing4.1-Preview) are served WITHOUT the
        // -TokenPlan suffix (verified against the live gateway). Upstream
        // rejects genuinely invalid names.
        None => Ok(base.to_string()),
    }
}

pub fn supports_image_input(model: &str) -> bool {
    let trimmed = model.trim();
    let base = trimmed.strip_suffix("-TokenPlan").unwrap_or(trimmed);
    base.eq_ignore_ascii_case("DeepSeek-V4.1-Flash-1017")
        || base.eq_ignore_ascii_case("Qwen3.8-27B")
}
