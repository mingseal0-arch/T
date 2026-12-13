use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::config::AppPaths;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreManifest {
    pub version: String,
    pub asset_name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct LocatedCore {
    pub path: PathBuf,
    pub version: String,
    pub sha256: String,
}

/// Computes lowercase hex SHA-256 of a file.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("无法打开内核文件 {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("读取内核文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Searches standard locations for `mihomo.exe` and validates against `core-manifest.json` if present.
/// `paths.core_dir` is checked first so in-app kernel updates take precedence over any bundled fallback.
#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub fn locate_and_verify_core(paths: &AppPaths) -> Result<LocatedCore, String> {
    let mut candidates = vec![paths.core_dir.join("mihomo.exe")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("core").join("mihomo.exe"));
            candidates.push(dir.join("mihomo.exe"));
            if let Some(parent) = dir.parent().and_then(|p| p.parent()) {
                candidates.push(parent.join("core").join("mihomo.exe"));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("core").join("mihomo.exe"));
    }

    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let actual_sha = sha256_file(&candidate)?;
        let manifest_path = candidate
            .parent()
            .map(|p| p.join("core-manifest.json"));
        let mut version = "v1.19.34".to_string();
        if let Some(mp) = manifest_path.filter(|p| p.is_file()) {
            let raw = std::fs::read_to_string(&mp)
                .map_err(|e| format!("读取内核校验清单失败: {e}"))?;
            let manifest: CoreManifest = serde_json::from_str(&raw)
                .map_err(|e| format!("内核校验清单格式无效: {e}"))?;
            if !manifest.sha256.eq_ignore_ascii_case(&actual_sha) {
                return Err(format!(
                    "Mihomo 内核校验失败（SHA-256 不匹配）：期望 {}，实际 {}",
                    manifest.sha256, actual_sha
                ));
            }
            version = manifest.version;
        }
        return Ok(LocatedCore {
            path: candidate,
            version,
            sha256: actual_sha,
        });
    }

    Err("未找到 Mihomo 内核 (core/mihomo.exe)，请确认安装包完整".to_string())
}

/// Locates and verifies the requested proxy core engine (`Mihomo` or `SingBox`).
#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub fn locate_and_verify_core_for(
    paths: &AppPaths,
    engine: crate::config::CoreEngine,
) -> Result<LocatedCore, String> {
    match engine {
        crate::config::CoreEngine::Mihomo => locate_and_verify_core(paths),
        crate::config::CoreEngine::SingBox => {
            let mut candidates = vec![paths.core_dir.join("sing-box.exe")];
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    candidates.push(dir.join("core").join("sing-box.exe"));
                    candidates.push(dir.join("sing-box.exe"));
                    if let Some(parent) = dir.parent().and_then(|p| p.parent()) {
                        candidates.push(parent.join("core").join("sing-box.exe"));
                    }
                }
            }
            if let Ok(cwd) = std::env::current_dir() {
                candidates.push(cwd.join("core").join("sing-box.exe"));
            }

            for candidate in candidates {
                if !candidate.is_file() {
                    continue;
                }
                let actual_sha = sha256_file(&candidate)?;
                return Ok(LocatedCore {
                    path: candidate,
                    version: "sing-box".to_string(),
                    sha256: actual_sha,
                });
            }
            Err("未找到 sing-box 内核 (core/sing-box.exe)，请确认安装包完整或切换回 Mihomo 内核".to_string())
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "android"))]
pub fn locate_and_verify_core_for(
    paths: &AppPaths,
    _engine: crate::config::CoreEngine,
) -> Result<LocatedCore, String> {
    locate_and_verify_core(paths)
}

/// Locates `T-helper.exe` next to the running `T.exe`.
pub fn locate_helper_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let sibling = dir.join("T-helper.exe");
    if sibling.is_file() {
        return Some(sibling);
    }
    None
}

/// Locates `T-helper.exe` next to `T.exe` or inside `paths.core_dir` (extracted from embedded binary).
pub fn locate_helper_exe_in(paths: &AppPaths) -> Option<PathBuf> {
    if let Some(sibling) = locate_helper_exe() {
        return Some(sibling);
    }
    let extracted = paths.core_dir.join("T-helper.exe");
    if extracted.is_file() {
        return Some(extracted);
    }
    None
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = dest.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("写入文件 {} 失败: {e}", tmp.display()))?;
    if dest.exists() {
        let _ = std::fs::remove_file(dest);
    }
    std::fs::rename(&tmp, dest).map_err(|e| format!("替换文件 {} 失败: {e}", dest.display()))
}

pub fn current_core_version(paths: &AppPaths) -> String {
    let manifest_path = paths.core_dir.join("core-manifest.json");
    if let Ok(raw) = std::fs::read_to_string(&manifest_path) {
        if let Ok(m) = serde_json::from_str::<CoreManifest>(&raw) {
            return m.version;
        }
    }
    if let Ok(core) = locate_and_verify_core(paths) {
        return core.version;
    }
    "未安装".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub download_url: String,
    pub asset_name: String,
    pub has_update: bool,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseResp {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GithubReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseAsset {
    name: String,
    browser_download_url: String,
}

#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub async fn check_latest_mihomo(paths: &AppPaths) -> Result<CoreUpdateInfo, String> {
    let current_version = current_core_version(paths);
    let client = reqwest::Client::builder()
        .user_agent("T-Client/1.0")
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("创建网络客户端失败: {e}"))?;
    let resp = client
        .get("https://api.github.com/repos/MetaCubeX/mihomo/releases/latest")
        .send()
        .await
        .map_err(|e| format!("检查 Mihomo 最新版本失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub API 返回异常状态: {}", resp.status()));
    }
    let rel: GithubReleaseResp = resp
        .json()
        .await
        .map_err(|e| format!("解析 Mihomo 版本信息失败: {e}"))?;
    let asset = rel
        .assets
        .into_iter()
        .find(|a| {
            a.name.starts_with("mihomo-windows-amd64-compatible-")
                && a.name.ends_with(".zip")
        })
        .ok_or_else(|| "未在最新 Release 中找到 Windows x64 兼容版内核包".to_string())?;
    let has_update = !current_version.eq_ignore_ascii_case(rel.tag_name.trim());
    Ok(CoreUpdateInfo {
        current_version,
        latest_version: rel.tag_name,
        download_url: asset.browser_download_url,
        asset_name: asset.name,
        has_update,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub async fn download_and_install_mihomo(
    paths: &AppPaths,
    info: &CoreUpdateInfo,
) -> Result<String, String> {
    std::fs::create_dir_all(&paths.core_dir)
        .map_err(|e| format!("创建内核目录失败: {e}"))?;
    let client = reqwest::Client::builder()
        .user_agent("T-Client/1.0")
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| format!("创建下载客户端失败: {e}"))?;
    let resp = client
        .get(&info.download_url)
        .send()
        .await
        .map_err(|e| format!("下载 Mihomo 内核失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("下载 Mihomo 内核失败 (HTTP {})", resp.status()));
    }
    let zip_bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("读取内核压缩包失败: {e}"))?;

    let core_dir = paths.core_dir.clone();
    let asset_name = info.asset_name.clone();
    let latest_version = info.latest_version.clone();
    tokio::task::spawn_blocking(move || {
        let zip_path = core_dir.join("mihomo-update.zip");
        let extract_dir = core_dir.join("mihomo-extract-tmp");
        let _ = std::fs::remove_dir_all(&extract_dir);
        std::fs::create_dir_all(&extract_dir)
            .map_err(|e| format!("创建解压临时目录失败: {e}"))?;
        std::fs::write(&zip_path, &zip_bytes)
            .map_err(|e| format!("写入内核压缩包失败: {e}"))?;

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let zip_escaped = zip_path.display().to_string().replace('\'', "''");
            let ext_escaped = extract_dir.display().to_string().replace('\'', "''");
            let script = format!(
                "Expand-Archive -LiteralPath '{zip_escaped}' -DestinationPath '{ext_escaped}' -Force"
            );
            let out = std::process::Command::new("powershell")
                .args(["-NoProfile", "-Command", &script])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("调用 PowerShell 解压内核失败: {e}"))?;
            if !out.status.success() {
                let _ = std::fs::remove_file(&zip_path);
                let _ = std::fs::remove_dir_all(&extract_dir);
                return Err(format!(
                    "解压 Mihomo 内核失败: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }

        let mut exe_found: Option<PathBuf> = None;
        if let Ok(entries) = std::fs::read_dir(&extract_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                {
                    exe_found = Some(p);
                    break;
                }
            }
        }
        let exe_src = exe_found.ok_or_else(|| "压缩包内未找到可执行文件".to_string())?;
        let new_bytes = std::fs::read(&exe_src)
            .map_err(|e| format!("读取新内核文件失败: {e}"))?;
        let new_sha = sha256_bytes(&new_bytes);
        let new_size = new_bytes.len() as u64;
        let mihomo_dst = core_dir.join("mihomo.exe");
        write_atomic(&mihomo_dst, &new_bytes)?;

        let manifest = CoreManifest {
            version: latest_version.clone(),
            asset_name,
            sha256: new_sha,
            size: new_size,
        };
        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("序列化内核清单失败: {e}"))?;
        write_atomic(&core_dir.join("core-manifest.json"), manifest_json.as_bytes())?;

        let _ = std::fs::remove_file(&zip_path);
        let _ = std::fs::remove_dir_all(&extract_dir);
        Ok(latest_version)
    })
    .await
    .map_err(|e| format!("内核更新任务异常: {e}"))?
}

#[cfg(any(target_os = "macos", target_os = "android"))]
pub fn locate_and_verify_core(_: &AppPaths) -> Result<LocatedCore, String> {
    #[cfg(target_os = "macos")]
    let (path, checksum) = {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let contents = exe.parent().and_then(Path::parent).ok_or("无法定位应用资源")?;
        (contents.join("Resources/core/mihomo"), "a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34")
    };
    #[cfg(target_os = "android")]
    let (path, checksum) = (crate::android::native_library_dir()?.join("libmihomo.so"),
        include_str!("../../../core/android-arm64.sha256").trim());
    let sha256 = sha256_file(&path)?;
    if sha256 != checksum { return Err("应用内的 Mihomo 内核校验失败".into()); }
    Ok(LocatedCore { path, sha256, version: "v1.19.34".into() })
}
