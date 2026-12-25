use std::path::PathBuf;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=assets/netsense.ico");
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let ico = fs::read("assets/netsense.ico").expect("failed to read assets/netsense.ico");
    let res_bytes = ico_to_win32_res(&ico).expect("invalid ICO file in assets/netsense.ico");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR not set"));
    let res_path = out_dir.join("netsense_icon.res");
    fs::write(&res_path, res_bytes).expect("failed to write Windows icon resource");
    println!("cargo:rustc-link-arg-bin=netsense={}", res_path.display());
}

fn ico_to_win32_res(ico: &[u8]) -> Result<Vec<u8>, &'static str> {
    if ico.len() < 6 {
        return Err("ICO header too short");
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let ico_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if reserved != 0 || ico_type != 1 || count == 0 {
        return Err("unsupported ICO header");
    }
    if ico.len() < 6 + count * 16 {
        return Err("ICO directory truncated");
    }

    let mut res = Vec::with_capacity(ico.len() + 512);
    // Standard 32-byte empty resource header required at the start of a Win32 .res file.
    push_res_entry(&mut res, 0, 0, 0, 0, &[]);

    let mut group_dir = Vec::with_capacity(6 + count * 14);
    group_dir.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    group_dir.extend_from_slice(&1u16.to_le_bytes()); // idType = ICON
    group_dir.extend_from_slice(&(count as u16).to_le_bytes()); // idCount

    for idx in 0..count {
        let base = 6 + idx * 16;
        let width = ico[base];
        let height = ico[base + 1];
        let color_count = ico[base + 2];
        let entry_reserved = ico[base + 3];
        let planes = u16::from_le_bytes([ico[base + 4], ico[base + 5]]);
        let bit_count = u16::from_le_bytes([ico[base + 6], ico[base + 7]]);
        let bytes_in_res =
            u32::from_le_bytes([ico[base + 8], ico[base + 9], ico[base + 10], ico[base + 11]])
                as usize;
        let image_offset = u32::from_le_bytes([
            ico[base + 12],
            ico[base + 13],
            ico[base + 14],
            ico[base + 15],
        ]) as usize;

        if image_offset + bytes_in_res > ico.len() {
            return Err("ICO image entry out of bounds");
        }
        let img = &ico[image_offset..image_offset + bytes_in_res];
        let icon_id = (idx + 1) as u16;
        push_res_entry(&mut res, 3, icon_id, 0x1030, 0x0409, img); // RT_ICON = 3

        group_dir.push(width);
        group_dir.push(height);
        group_dir.push(color_count);
        group_dir.push(entry_reserved);
        group_dir.extend_from_slice(&planes.to_le_bytes());
        group_dir.extend_from_slice(&bit_count.to_le_bytes());
        group_dir.extend_from_slice(&(bytes_in_res as u32).to_le_bytes());
        group_dir.extend_from_slice(&icon_id.to_le_bytes());
    }

    push_res_entry(&mut res, 14, 1, 0x1030, 0x0409, &group_dir); // RT_GROUP_ICON = 14
    Ok(res)
}

fn push_res_entry(
    out: &mut Vec<u8>,
    type_id: u16,
    name_id: u16,
    memory_flags: u16,
    language_id: u16,
    data: &[u8],
) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // DataSize
    out.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&type_id.to_le_bytes()); // TYPE
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&name_id.to_le_bytes()); // NAME
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&memory_flags.to_le_bytes()); // MemoryFlags
    out.extend_from_slice(&language_id.to_le_bytes()); // LanguageId
    out.extend_from_slice(&0u32.to_le_bytes()); // Version
    out.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}
