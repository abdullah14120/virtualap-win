use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let custom_icon = manifest_dir.join("icons").join("icon.ico");

    // إذا وضعت لاحقاً أيقونة مخصصة في crates/vap-gui/icons/icon.ico فسيستخدمها تلقائياً
    let icon_path = if custom_icon.exists() {
        println!("cargo:rerun-if-changed={}", custom_icon.display());
        custom_icon
    } else {
        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
        let generated = out_dir.join("virtualap-default.ico");
        fs::write(&generated, generate_default_ico())
            .expect("failed to write generated default icon.ico");
        generated
    };

    // تضمين UAC Manifest لطلب صلاحيات Administrator تلقائياً عند تشغيل الواجهة
    let manifest = r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#;

    let windows = tauri_build::WindowsAttributes::new()
        .window_icon_path(&icon_path)
        .app_manifest(manifest);

    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
        .expect("failed to run tauri-build");
}

/// توليد ملف Windows .ico قياسي (32×32 بت عمق 32-bit BGRA) بدون أي تبعيات خارجية
fn generate_default_ico() -> Vec<u8> {
    const W: usize = 32;
    const H: usize = 32;
    const PIXEL_BYTES: usize = W * H * 4;
    const AND_MASK_BYTES: usize = H * (W / 8); // 4 بايت لكل صف
    const DIB_SIZE: u32 = (40 + PIXEL_BYTES + AND_MASK_BYTES) as u32;

    let mut out = Vec::with_capacity(22 + DIB_SIZE as usize);

    // 1. ICONDIR (6 bytes)
    out.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // Type = ICO
    out.extend_from_slice(&1u16.to_le_bytes()); // Image count = 1

    // 2. ICONDIRENTRY (16 bytes)
    out.push(W as u8);
    out.push(H as u8);
    out.push(0); // Color count
    out.push(0); // Reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // Planes
    out.extend_from_slice(&32u16.to_le_bytes()); // BitCount = 32-bit BGRA
    out.extend_from_slice(&DIB_SIZE.to_le_bytes());
    out.extend_from_slice(&22u32.to_le_bytes()); // Offset = 6 + 16

    // 3. BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&(W as i32).to_le_bytes());
    out.extend_from_slice(&((H * 2) as i32).to_le_bytes()); // 2*H (XOR + AND)
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    out.extend_from_slice(&0u32.to_le_bytes()); // biSizeImage
    out.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    out.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    // 4. رسم الأيقونة (صفوف من الأسفل للأعلى حسب مواصفة BMP/ICO)
    let mut and_mask = vec![0u8; AND_MASK_BYTES];
    for row_idx in 0..H {
        let y = (H - 1 - row_idx) as i32; // y=0 أعلى الأيقونة
        for x in 0..W {
            let xi = x as i32;
            let bgra = render_pixel(xi, y);
            out.extend_from_slice(&bgra);

            if bgra[3] == 0 {
                let byte_i = row_idx * (W / 8) + (x / 8);
                and_mask[byte_i] |= 1 << (7 - (x % 8));
            }
        }
    }

    // 5. AND Mask
    out.extend_from_slice(&and_mask);
    out
}

fn render_pixel(x: i32, y: i32) -> [u8; 4] {
    // قص الزوايا لإنشاء مربع دائري الحواف (نصف قطر 6 بكسل)
    let in_corner = |cx: i32, cy: i32| -> bool {
        let dx = x - cx;
        let dy = y - cy;
        dx * dx + dy * dy > 36
    };
    if (x < 6 && y < 6 && in_corner(6, 6))
        || (x > 25 && y < 6 && in_corner(25, 6))
        || (x < 6 && y > 25 && in_corner(6, 25))
        || (x > 25 && y > 25 && in_corner(25, 25))
    {
        return [0, 0, 0, 0]; // شفاف
    }

    // الألوان بترتيب BGRA
    const BG: [u8; 4] = [0x22, 0x1B, 0x16, 0xFF]; // #161B22
    const BORDER: [u8; 4] = [0x99, 0xD3, 0x34, 0xFF]; // #34D399
    const EMERALD: [u8; 4] = [0x99, 0xD3, 0x34, 0xFF]; // #34D399

    // إطار رفيع حول الأيقونة
    if x == 0 || x == 31 || y == 0 || y == 31 {
        return BORDER;
    }

    // رمز بث Wi-Fi في المنتصف (نقطة سفلية + قوسان علويان)
    let dx = (x - 16) as f32;
    let dy = (y - 23) as f32;
    let dist = (dx * dx + dy * dy).sqrt();

    if dist <= 2.6 {
        return EMERALD;
    }
    if dy < 0.0 && dx.abs() <= -dy * 1.15 {
        if (dist - 7.5).abs() <= 1.35 || (dist - 13.0).abs() <= 1.35 {
            return EMERALD;
        }
    }

    BG
}
