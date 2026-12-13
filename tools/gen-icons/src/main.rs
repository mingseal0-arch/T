use std::fs::{self, File};
use std::path::Path;

/// T 品牌图标：深海蓝圆角方块 + 极简几何「T」字标与微光描边。
///
/// `small = true` 生成 ≤32px 用的加粗简化版，保证任务栏 / 托盘尺寸下轮廓锐利清晰。
fn build_t_svg(small: bool) -> String {
    let (bar_h, stem_w, pad_x, top_y, bot_y) = if small {
        (68, 76, 108, 120, 404)
    } else {
        (56, 62, 122, 130, 396)
    };
    let bar_w = 512 - pad_x * 2;
    let stem_x = (512 - stem_w) / 2;
    let stem_y = top_y + bar_h - 6;
    let stem_h = bot_y - stem_y;
    let accent_ring = if small {
        r##"<rect x="18" y="18" width="476" height="476" rx="106" fill="none" stroke="#60a5fa" stroke-opacity="0.45" stroke-width="14"/>"##
    } else {
        r##"<rect x="14" y="14" width="484" height="484" rx="110" fill="none" stroke="#60a5fa" stroke-opacity="0.32" stroke-width="6"/>"##
    };

    format!(
        r##"<svg width="1024" height="1024" viewBox="0 0 512 512" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="tBg" x1="0" y1="0" x2="512" y2="512" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#1e3a8a"/>
      <stop offset="0.55" stop-color="#0f172a"/>
      <stop offset="1" stop-color="#090d16"/>
    </linearGradient>
    <radialGradient id="tGlow" cx="50%" cy="32%" r="62%">
      <stop offset="0" stop-color="#3b82f6" stop-opacity="0.42"/>
      <stop offset="1" stop-color="#3b82f6" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="tGlyph" x1="256" y1="120" x2="256" y2="404" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#ffffff"/>
      <stop offset="1" stop-color="#dbeafe"/>
    </linearGradient>
  </defs>
  <rect width="512" height="512" rx="120" fill="url(#tBg)"/>
  <rect width="512" height="512" rx="120" fill="url(#tGlow)"/>
  {accent_ring}
  <g fill="url(#tGlyph)">
    <rect x="{pad_x}" y="{top_y}" width="{bar_w}" height="{bar_h}" rx="18"/>
    <rect x="{stem_x}" y="{stem_y}" width="{stem_w}" height="{stem_h}" rx="18"/>
  </g>
</svg>
"##
    )
}

fn render_rgba(tree: &resvg::usvg::Tree, size: u32) -> Vec<u8> {
    // 2x supersampling + box average for razor-sharp small icon anti-aliasing!
    let ss = if size <= 64 { 2 } else { 1 };
    let render_sz = size * ss;
    let mut pixmap = resvg::tiny_skia::Pixmap::new(render_sz, render_sz).expect("pixmap");
    let scale = render_sz as f32 / tree.size().width();
    let transform = resvg::tiny_skia::Transform::from_scale(scale, scale);
    resvg::render(tree, transform, &mut pixmap.as_mut());

    let mut out = vec![0u8; (size * size * 4) as usize];
    if ss == 1 {
        for (dst, src) in out.chunks_exact_mut(4).zip(pixmap.data().chunks_exact(4)) {
            unpremultiply(dst, src[0] as f32, src[1] as f32, src[2] as f32, src[3] as f32);
        }
    } else {
        let data = pixmap.data();
        let stride = (render_sz * 4) as usize;
        for y in 0..size as usize {
            for x in 0..size as usize {
                let mut pr = 0.0_f32;
                let mut pg = 0.0_f32;
                let mut pb = 0.0_f32;
                let mut pa = 0.0_f32;
                for dy in 0..2 {
                    for dx in 0..2 {
                        let idx = (y * 2 + dy) * stride + (x * 2 + dx) * 4;
                        pr += data[idx] as f32;
                        pg += data[idx + 1] as f32;
                        pb += data[idx + 2] as f32;
                        pa += data[idx + 3] as f32;
                    }
                }
                let dst = &mut out[(y * size as usize + x) * 4..(y * size as usize + x + 1) * 4];
                unpremultiply(dst, pr * 0.25, pg * 0.25, pb * 0.25, pa * 0.25);
            }
        }
    }
    out
}

fn unpremultiply(dst: &mut [u8], pr: f32, pg: f32, pb: f32, pa: f32) {
    let a = pa.round().clamp(0.0, 255.0) as u8;
    if a == 0 {
        dst.copy_from_slice(&[0, 0, 0, 0]);
    } else {
        let af = pa / 255.0;
        dst[0] = (pr / af).round().clamp(0.0, 255.0) as u8;
        dst[1] = (pg / af).round().clamp(0.0, 255.0) as u8;
        dst[2] = (pb / af).round().clamp(0.0, 255.0) as u8;
        dst[3] = a;
    }
}

fn to_dormant_grayscale(rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgba.len());
    for px in rgba.chunks_exact(4) {
        let luma = (0.299 * px[0] as f32 + 0.587 * px[1] as f32 + 0.114 * px[2] as f32) as u8;
        let r = ((luma as f32) * 0.92).min(255.0) as u8;
        let g = ((luma as f32) * 0.96).min(255.0) as u8;
        let b = ((luma as f32) * 1.04).min(255.0) as u8;
        let a = ((px[3] as f32) * 0.72).round() as u8;
        out.extend_from_slice(&[r, g, b, a]);
    }
    out
}

fn write_png(path: &Path, size: u32, straight_rgba: &[u8]) {
    let mut pixmap = resvg::tiny_skia::Pixmap::new(size, size).expect("pixmap");
    for (dst, src) in pixmap.data_mut().chunks_exact_mut(4).zip(straight_rgba.chunks_exact(4)) {
        let af = src[3] as f32 / 255.0;
        dst[0] = (src[0] as f32 * af).round() as u8;
        dst[1] = (src[1] as f32 * af).round() as u8;
        dst[2] = (src[2] as f32 * af).round() as u8;
        dst[3] = src[3];
    }
    pixmap.save_png(path).expect("save png");
}

fn main() {
    let assets_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets");
    let assets_dir = assets_dir.as_path();
    fs::create_dir_all(assets_dir).expect("mkdir assets");

    let svg = build_t_svg(false);
    fs::write(assets_dir.join("t.svg"), svg.as_bytes()).expect("write t.svg");

    let opts = resvg::usvg::Options::default();
    let tree_full = resvg::usvg::Tree::from_data(svg.as_bytes(), &opts).expect("parse svg");
    let tree_small = resvg::usvg::Tree::from_data(build_t_svg(true).as_bytes(), &opts).expect("parse small svg");
    // ≤32px 用简化放大版，其余用完整版。
    let pick = |sz: u32| if sz <= 32 { &tree_small } else { &tree_full };

    // 1. Multi-resolution Windows .ico covering EVERY Windows 100%-250% DPI taskbar/titlebar size!
    let mut icon_dir = ico::IconDir::new(ico::ResourceType::Icon);
    for &sz in &[256u32, 128, 64, 48, 40, 32, 24, 20, 16] {
        let rgba = render_rgba(pick(sz), sz);
        let img = ico::IconImage::from_rgba_data(sz, sz, rgba);
        icon_dir.add_entry(ico::IconDirEntry::encode(&img).expect("encode ico entry"));
    }
    let mut ico_file = File::create(assets_dir.join("t.ico")).expect("create t.ico");
    icon_dir.write(&mut ico_file).expect("write t.ico");

    // 2. Exact DPI-bucketed supersampled PNGs for crisp titlebar logo (zero >1.3x GPU downscale!)
    for &sz in &[24u32, 32, 40, 48, 64, 256] {
        let rgba = render_rgba(pick(sz), sz);
        write_png(&assets_dir.join(format!("t-{sz}.png")), sz, &rgba);
    }

    // 3. System tray active & dormant 32px RGBA + preview PNG
    let rgba_32 = render_rgba(pick(32), 32);
    write_png(&assets_dir.join("t-tray-on.png"), 32, &rgba_32);
    let gray_32 = to_dormant_grayscale(&rgba_32);
    write_png(&assets_dir.join("t-tray-off.png"), 32, &gray_32);
    fs::write(assets_dir.join("tray-on-32.rgba"), &rgba_32).expect("write tray-on");
    fs::write(assets_dir.join("tray-off-32.rgba"), &gray_32).expect("write tray-off");

    println!("Generated T icons successfully!");
}
