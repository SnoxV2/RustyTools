//! The RustyTools logo, rendered to an RGBA buffer with anti-aliasing so the
//! exact same mark serves as both the window/dock icon and the in-app header
//! texture: a gold rounded tile, two faint "signal" rings, and a Zilla
//! Slab "R". No external asset pipeline — the glyph is rasterized from the
//! bundled Bold font with ab_glyph, everything else is drawn with SDFs.

use ab_glyph::{Font, FontRef, PxScale};

use crate::theme::{ACCENT, LOGO_INK};

const FONT_BOLD: &[u8] = include_bytes!("../assets/fonts/ZillaSlab-Bold.ttf");

/// Renders the logo into a `size`×`size` straight-alpha RGBA buffer.
pub fn render_rgba(size: u32) -> Vec<u8> {
    let s = size as f32;
    let mut buf = vec![0u8; (size * size * 4) as usize];

    let tile = [ACCENT.r(), ACCENT.g(), ACCENT.b()];
    let ink = [LOGO_INK.r(), LOGO_INK.g(), LOGO_INK.b()];

    // Rounded tile, slight margin so the dock icon isn't edge-to-edge.
    let margin = s * 0.04;
    let half = (s - 2.0 * margin) / 2.0;
    let center = s / 2.0;
    let radius = half * 0.46;

    // Two engraved signal rings (dark, faint) inside the tile.
    let ring_w = s * 0.025;
    let rings = [half * 0.82, half * 0.58];

    for y in 0..size {
        for x in 0..size {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;

            let tile_cov = coverage(-rounded_box_sdf(
                px - center,
                py - center,
                half,
                half,
                radius,
            ));
            if tile_cov <= 0.0 {
                continue;
            }
            blend(&mut buf, size, x, y, tile, tile_cov);

            let dist_c = ((px - center).powi(2) + (py - center).powi(2)).sqrt();
            for r in rings {
                let ring_cov = coverage(ring_w * 0.5 - (dist_c - r).abs());
                if ring_cov > 0.0 {
                    blend(&mut buf, size, x, y, ink, 0.16 * ring_cov * tile_cov);
                }
            }
        }
    }

    draw_r(&mut buf, size, center, ink);
    buf
}

/// Window/dock icon at a comfortable resolution.
pub fn icon() -> eframe::egui::IconData {
    let size = 256;
    eframe::egui::IconData {
        rgba: render_rgba(size),
        width: size,
        height: size,
    }
}

fn draw_r(buf: &mut [u8], size: u32, center: f32, ink: [u8; 3]) {
    let font = match FontRef::try_from_slice(FONT_BOLD) {
        Ok(f) => f,
        Err(_) => return,
    };
    let scale = PxScale::from(size as f32 * 0.62);
    let glyph = font.glyph_id('R').with_scale(scale);
    let Some(outlined) = font.outline_glyph(glyph) else {
        return;
    };
    let b = outlined.px_bounds();
    // Center the glyph's ink box on the tile.
    let off_x = center - (b.min.x + b.width() / 2.0);
    let off_y = center - (b.min.y + b.height() / 2.0);
    outlined.draw(|gx, gy, c| {
        if c <= 0.0 {
            return;
        }
        let xi = (b.min.x + gx as f32 + off_x).round() as i32;
        let yi = (b.min.y + gy as f32 + off_y).round() as i32;
        if xi >= 0 && yi >= 0 && (xi as u32) < size && (yi as u32) < size {
            blend(buf, size, xi as u32, yi as u32, ink, c);
        }
    });
}

/// Signed distance to a rounded box centered at the origin (negative inside).
fn rounded_box_sdf(px: f32, py: f32, half_w: f32, half_h: f32, r: f32) -> f32 {
    let qx = px.abs() - (half_w - r);
    let qy = py.abs() - (half_h - r);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) - r
}

/// 1px-wide linear anti-aliasing from a signed coverage value.
fn coverage(v: f32) -> f32 {
    (v + 0.5).clamp(0.0, 1.0)
}

/// Straight-alpha "over" compositing of `color` at `alpha` onto the buffer.
fn blend(buf: &mut [u8], size: u32, x: u32, y: u32, color: [u8; 3], alpha: f32) {
    let a = alpha.clamp(0.0, 1.0);
    if a <= 0.0 {
        return;
    }
    let idx = ((y * size + x) * 4) as usize;
    let dst_a = buf[idx + 3] as f32 / 255.0;
    let out_a = a + dst_a * (1.0 - a);
    if out_a <= 0.0 {
        return;
    }
    for c in 0..3 {
        let src = color[c] as f32;
        let dst = buf[idx + c] as f32;
        let out = (src * a + dst * dst_a * (1.0 - a)) / out_a;
        buf[idx + c] = out.round().clamp(0.0, 255.0) as u8;
    }
    buf[idx + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
}

/// The logo as a Windows .ico file (uncompressed 32-bit images), which
/// build.rs embeds as the icon of RustyTools.exe.
#[cfg(test)]
fn windows_ico() -> Vec<u8> {
    const SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];
    let images: Vec<Vec<u8>> = SIZES
        .iter()
        .map(|&size| {
            let rgba = render_rgba(size);
            let mut dib = Vec::new();
            // BITMAPINFOHEADER: the height counts the color rows and the mask.
            for v in [40, size, size * 2] {
                dib.extend_from_slice(&v.to_le_bytes());
            }
            dib.extend_from_slice(&1u16.to_le_bytes());
            dib.extend_from_slice(&32u16.to_le_bytes());
            dib.extend_from_slice(&[0; 24]);
            // BGRA rows, bottom-up.
            for y in (0..size).rev() {
                for x in 0..size {
                    let i = ((y * size + x) * 4) as usize;
                    dib.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
                }
            }
            // AND mask, unused with an alpha channel: rows padded to 32 bits.
            dib.resize(dib.len() + (size.div_ceil(32) * 4 * size) as usize, 0);
            dib
        })
        .collect();

    let mut ico = Vec::new();
    for v in [0u16, 1, SIZES.len() as u16] {
        ico.extend_from_slice(&v.to_le_bytes());
    }
    let mut offset = 6 + 16 * SIZES.len() as u32;
    for (size, image) in SIZES.iter().zip(&images) {
        // 256 is written as 0 in the one-byte width and height.
        let side = (*size % 256) as u8;
        ico.extend_from_slice(&[side, side, 0, 0]);
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(image.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += image.len() as u32;
    }
    for image in &images {
        ico.extend_from_slice(image);
    }
    ico
}

#[cfg(test)]
mod tests {
    use super::*;

    const ICO_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/rustytools.ico");

    /// The icon embedded in the exe must be the logo the app draws. Windows
    /// only: the float rendering may differ by a bit on other CPUs.
    #[cfg(windows)]
    #[test]
    fn the_exe_icon_is_the_logo() {
        let committed = std::fs::read(ICO_PATH).expect("assets/rustytools.ico");
        assert!(
            committed == windows_ico(),
            "the logo changed: run `cargo test -- --ignored write_windows_icon`"
        );
    }

    #[test]
    #[ignore = "writes assets/rustytools.ico"]
    fn write_windows_icon() {
        std::fs::write(ICO_PATH, windows_ico()).unwrap();
    }
}
