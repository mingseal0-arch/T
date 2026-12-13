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

/// Searches standard locations for `sing-box.exe` and validates against `core-manifest.json`.
/// `paths.core_dir` is checked first so in-app kernel updates take precedence over any bundled fallback;
/// if `paths.core_dir` fails verification, bundled copies next to the executable are tried next.
#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub fn locate_and_verify_core(paths: &AppPaths) -> Result<LocatedCore, String> {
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

    let mut last_err: Option<String> = None;
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let actual_sha = match sha256_file(&candidate) {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let actual_size = std::fs::metadata(&candidate).map(|m| m.len()).unwrap_or(0);
        let manifest_path = candidate
            .parent()
            .map(|p| p.join("core-manifest.json"));
        let mut version = "sing-box".to_string();
        if let Some(mp) = manifest_path.filter(|p| p.is_file()) {
            let raw = match std::fs::read_to_string(&mp) {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(format!("读取内核校验清单失败: {e}"));
                    continue;
                }
            };
            let manifest: CoreManifest = match serde_json::from_str(&raw) {
                Ok(m) => m,
                Err(e) => {
                    last_err = Some(format!("内核校验清单格式无效: {e}"));
                    continue;
                }
            };
            if !manifest.sha256.is_empty() && !manifest.sha256.eq_ignore_ascii_case(&actual_sha) {
                last_err = Some(format!(
                    "sing-box 内核校验失败（SHA-256 不匹配）：期望 {}，实际 {}",
                    manifest.sha256, actual_sha
                ));
                continue;
            }
            if manifest.size > 0 && manifest.size != actual_size {
                last_err = Some(format!(
                    "sing-box 内核校验失败（文件大小不匹配）：期望 {}，实际 {}",
                    manifest.size, actual_size
                ));
                continue;
            }
            version = manifest.version;
        }
        return Ok(LocatedCore {
            path: candidate,
            version,
            sha256: actual_sha,
        });
    }

    Err(last_err.unwrap_or_else(|| {
        "未找到 sing-box 内核 (core/sing-box.exe)，请确认安装包完整".to_string()
    }))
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
    use std::io::Write;
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("创建临时文件失败: {e}"))?;
    tmp.write_all(bytes)
        .map_err(|e| format!("写入临时文件失败: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("刷新临时文件失败: {e}"))?;
    tmp.persist(dest)
        .map_err(|e| format!("替换文件 {} 失败: {}", dest.display(), e.error))?;
    Ok(())
}

pub fn current_core_version(paths: &AppPaths) -> String {
    if let Ok(core) = locate_and_verify_core(paths) {
        return core.version;
    }
    "未安装".to_string()
}

fn parse_semver_tuple(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches(['v', 'V']);
    let main = core.split(['-', '+']).next()?;
    let mut parts = main.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn is_newer_version(current: &str, latest: &str) -> bool {
    let cur = current.trim().trim_start_matches(['v', 'V']);
    let lat = latest.trim().trim_start_matches(['v', 'V']);
    if cur.eq_ignore_ascii_case(lat) {
        return false;
    }
    match (parse_semver_tuple(cur), parse_semver_tuple(lat)) {
        (Some(c), Some(l)) => {
            if l != c {
                l > c
            } else {
                // Stable release (no `-prerelease`) is newer than a pre-release of the same version.
                let cur_pre = cur.contains('-');
                let lat_pre = lat.contains('-');
                cur_pre && !lat_pre
            }
        }
        _ => true,
    }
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
pub async fn check_latest_singbox(paths: &AppPaths) -> Result<CoreUpdateInfo, String> {
    let current_version = current_core_version(paths);
    let client = reqwest::Client::builder()
        .user_agent("T-Client/1.0")
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("创建网络客户端失败: {e}"))?;
    let resp = client
        .get("https://api.github.com/repos/SagerNet/sing-box/releases/latest")
        .send()
        .await
        .map_err(|e| format!("检查 sing-box 最新版本失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub API 返回异常状态: {}", resp.status()));
    }
    let rel: GithubReleaseResp = resp
        .json()
        .await
        .map_err(|e| format!("解析 sing-box 版本信息失败: {e}"))?;
    let asset = rel
        .assets
        .into_iter()
        .find(|a| {
            a.name.starts_with("sing-box-")
                && a.name.ends_with("-windows-amd64.zip")
        })
        .ok_or_else(|| "未在最新 Release 中找到 Windows x64 sing-box 内核包".to_string())?;
    let has_update = is_newer_version(&current_version, &rel.tag_name);
    Ok(CoreUpdateInfo {
        current_version,
        latest_version: rel.tag_name,
        download_url: asset.browser_download_url,
        asset_name: asset.name,
        has_update,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub async fn download_and_install_singbox(
    paths: &AppPaths,
    info: &CoreUpdateInfo,
) -> Result<String, String> {
    let parsed_url = url::Url::parse(&info.download_url)
        .map_err(|_| "无效的内核下载地址".to_string())?;
    let host_ok = parsed_url.scheme() == "https"
        && parsed_url.host_str().is_some_and(|h| {
            h.eq_ignore_ascii_case("github.com")
                || h.ends_with(".githubusercontent.com")
        });
    if !host_ok {
        return Err("拒绝从不受信任的来源下载 sing-box 内核".to_string());
    }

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
        .map_err(|e| format!("下载 sing-box 内核失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("下载 sing-box 内核失败 (HTTP {})", resp.status()));
    }
    let zip_bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("读取内核压缩包失败: {e}"))?;

    let core_dir = paths.core_dir.clone();
    let asset_name = info.asset_name.clone();
    let latest_version = info.latest_version.clone();
    tokio::task::spawn_blocking(move || {
        struct TempCleanup(PathBuf, PathBuf);
        impl Drop for TempCleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
                let _ = std::fs::remove_dir_all(&self.1);
            }
        }
        let zip_path = core_dir.join("singbox-update.zip");
        let extract_dir = core_dir.join("singbox-extract-tmp");
        let _cleanup = TempCleanup(zip_path.clone(), extract_dir.clone());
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
            let ps_exe = std::env::var_os("SystemRoot")
                .map(|r| PathBuf::from(r).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"));
            let out = std::process::Command::new(&ps_exe)
                .args(["-NoProfile", "-Command", &script])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("调用 PowerShell 解压内核失败: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "解压 sing-box 内核失败: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }

        let exe_src = find_exe_recursive(&extract_dir)
            .ok_or_else(|| "压缩包内未找到 sing-box.exe".to_string())?;
        let new_bytes = std::fs::read(&exe_src)
            .map_err(|e| format!("读取新内核文件失败: {e}"))?;
        let new_sha = sha256_bytes(&new_bytes);
        let new_size = new_bytes.len() as u64;
        let sb_dst = core_dir.join("sing-box.exe");
        write_atomic(&sb_dst, &new_bytes)?;

        let manifest = CoreManifest {
            version: latest_version.clone(),
            asset_name,
            sha256: new_sha,
            size: new_size,
        };
        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("序列化内核清单失败: {e}"))?;
        write_atomic(&core_dir.join("core-manifest.json"), manifest_json.as_bytes())?;

        Ok(latest_version)
    })
    .await
    .map_err(|e| format!("内核更新任务异常: {e}"))?
}

#[cfg(not(any(target_os = "macos", target_os = "android")))]
fn find_exe_recursive(dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file()
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("sing-box.exe"))
        {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_exe_recursive(&p) {
                return Some(found);
            }
        }
    }
    None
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
