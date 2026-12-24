use std::path::PathBuf;
use std::time::Instant;

use crate::report::{SpikeReport, SubCheck};

const FORBIDDEN_CRT_EXACT: &[&str] = &[
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "msvcp140_1.dll",
    "ucrtbase.dll",
    "concrt140.dll",
];

pub fn is_forbidden_crt_dll(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    FORBIDDEN_CRT_EXACT.contains(&lower.as_str()) || lower.starts_with("api-ms-win-crt-")
}

#[derive(Debug, Clone)]
struct SectionHeader {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn rva_to_offset(rva: u32, sections: &[SectionHeader]) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some(s.raw_offset.saturating_add(delta) as usize);
            }
        }
    }
    None
}

fn read_c_string(bytes: &[u8], off: usize) -> Option<String> {
    let tail = bytes.get(off..)?;
    let end = tail.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

pub fn parse_pe32_plus_imports(bytes: &[u8]) -> Result<Vec<String>, String> {
    if bytes.get(0..2) != Some(b"MZ") {
        return Err("Missing MZ DOS signature".to_owned());
    }
    let pe_off = read_u32_le(bytes, 0x3C).ok_or("Missing e_lfanew")? as usize;
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("Missing PE signature".to_owned());
    }

    let coff_off = pe_off + 4;
    let num_sections =
        read_u16_le(bytes, coff_off + 2).ok_or("Missing COFF NumberOfSections")? as usize;
    let opt_size =
        read_u16_le(bytes, coff_off + 16).ok_or("Missing COFF SizeOfOptionalHeader")? as usize;

    let opt_off = coff_off + 20;
    let magic = read_u16_le(bytes, opt_off).ok_or("Missing OptionalHeader Magic")?;
    if magic != 0x20B {
        return Err(format!(
            "Unsupported OptionalHeader magic: 0x{magic:04X} (expected PE32+ 0x020B)"
        ));
    }

    // В PE32+ DataDirectory начинается со смещения 112 от начала Optional Header;
    // Import Table — это DataDirectory[1] (смещение +8).
    let import_dir_off = opt_off + 112 + 8;
    if opt_size < 112 + 16 {
        return Err("OptionalHeader too small for Import DataDirectory".to_owned());
    }
    let import_rva = read_u32_le(bytes, import_dir_off).ok_or("Missing Import Table RVA")?;
    let import_size = read_u32_le(bytes, import_dir_off + 4).ok_or("Missing Import Table size")?;

    if import_rva == 0 || import_size == 0 {
        return Ok(Vec::new());
    }

    let sec_table_off = opt_off + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let off = sec_table_off + i * 40;
        let virtual_size = read_u32_le(bytes, off + 8).ok_or("Truncated section header")?;
        let virtual_address = read_u32_le(bytes, off + 12).ok_or("Truncated section header")?;
        let raw_size = read_u32_le(bytes, off + 16).ok_or("Truncated section header")?;
        let raw_offset = read_u32_le(bytes, off + 20).ok_or("Truncated section header")?;
        sections.push(SectionHeader {
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
        });
    }

    let mut desc_off = rva_to_offset(import_rva, &sections)
        .ok_or_else(|| format!("Import Table RVA 0x{import_rva:X} not mapped to any section"))?;

    let mut dlls = Vec::new();
    for _ in 0..1024 {
        let orig_thunk = read_u32_le(bytes, desc_off).ok_or("Truncated IMAGE_IMPORT_DESCRIPTOR")?;
        let name_rva =
            read_u32_le(bytes, desc_off + 12).ok_or("Truncated IMAGE_IMPORT_DESCRIPTOR")?;
        let first_thunk =
            read_u32_le(bytes, desc_off + 16).ok_or("Truncated IMAGE_IMPORT_DESCRIPTOR")?;
        if orig_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        let name_off = rva_to_offset(name_rva, &sections)
            .ok_or_else(|| format!("DLL name RVA 0x{name_rva:X} not mapped to any section"))?;
        let dll_name = read_c_string(bytes, name_off).ok_or("Unterminated DLL name")?;
        dlls.push(dll_name);
        desc_off += 20;
    }

    Ok(dlls)
}

pub fn run(binary: Option<PathBuf>) -> SpikeReport {
    let t0 = Instant::now();
    let path = match binary.or_else(|| std::env::current_exe().ok()) {
        Some(p) => p,
        None => {
            return SpikeReport::from_checks(
                "CRT",
                "Статический CRT и зависимости EXE (PE32+)",
                vec![SubCheck::fail(
                    "crt.pe_imports",
                    "Проверка таблицы импорта PE32+",
                    t0.elapsed().as_millis() as u64,
                    "Не удалось определить путь к исполняемому файлу",
                    serde_json::json!({}),
                )],
            );
        }
    };

    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            return SpikeReport::from_checks(
                "CRT",
                "Статический CRT и зависимости EXE (PE32+)",
                vec![SubCheck::fail(
                    "crt.pe_imports",
                    "Проверка таблицы импорта PE32+",
                    t0.elapsed().as_millis() as u64,
                    format!("Не удалось прочитать {}: {e}", path.display()),
                    serde_json::json!({ "path": path.display().to_string(), "error": e.to_string() }),
                )],
            );
        }
    };

    let file_size = bytes.len();
    let file_size_mib = (file_size as f64) / (1024.0 * 1024.0);

    match parse_pe32_plus_imports(&bytes) {
        Ok(dlls) => {
            let forbidden: Vec<String> = dlls
                .iter()
                .filter(|d| is_forbidden_crt_dll(d))
                .cloned()
                .collect();
            let details = serde_json::json!({
                "path": path.display().to_string(),
                "file_size_bytes": file_size,
                "file_size_mib": format!("{file_size_mib:.2}"),
                "imported_dlls": dlls,
                "forbidden_crt_dlls": forbidden,
            });
            let check = if forbidden.is_empty() {
                SubCheck::pass(
                    "crt.pe_imports",
                    "Проверка таблицы импорта PE32+ на отсутствие динамического CRT",
                    t0.elapsed().as_millis() as u64,
                    format!(
                        "OK: динамический CRT отсутствует; импортировано {} DLL; размер {file_size} Б ({file_size_mib:.2} МиБ)",
                        dlls.len()
                    ),
                    details,
                )
            } else {
                SubCheck::fail(
                    "crt.pe_imports",
                    "Проверка таблицы импорта PE32+ на отсутствие динамического CRT",
                    t0.elapsed().as_millis() as u64,
                    format!("Обнаружен динамический CRT: {forbidden:?}"),
                    details,
                )
            };
            SpikeReport::from_checks(
                "CRT",
                "Статический CRT и зависимости EXE (PE32+)",
                vec![check],
            )
        }
        Err(err) => {
            let check = if cfg!(windows) {
                SubCheck::fail(
                    "crt.pe_imports",
                    "Проверка таблицы импорта PE32+",
                    t0.elapsed().as_millis() as u64,
                    format!("Ошибка разбора PE32+: {err}"),
                    serde_json::json!({ "path": path.display().to_string(), "file_size_bytes": file_size }),
                )
            } else {
                SubCheck::not_verified(
                    "crt.pe_imports",
                    "Проверка таблицы импорта PE32+",
                    t0.elapsed().as_millis() as u64,
                    format!("Файл не является PE32+: {err}"),
                    "Передайте путь к Windows EXE через --binary или запустите на Windows",
                    serde_json::json!({ "path": path.display().to_string(), "file_size_bytes": file_size }),
                )
            };
            SpikeReport::from_checks(
                "CRT",
                "Статический CRT и зависимости EXE (PE32+)",
                vec![check],
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_dll_detection() {
        assert!(is_forbidden_crt_dll("VCRUNTIME140.dll"));
        assert!(is_forbidden_crt_dll("vcruntime140_1.dll"));
        assert!(is_forbidden_crt_dll("MSVCP140.dll"));
        assert!(is_forbidden_crt_dll("ucrtbase.dll"));
        assert!(is_forbidden_crt_dll("api-ms-win-crt-runtime-l1-1-0.dll"));
        assert!(is_forbidden_crt_dll("api-ms-win-crt-heap-l1-1-0.dll"));
        assert!(!is_forbidden_crt_dll("KERNEL32.dll"));
        assert!(!is_forbidden_crt_dll("WS2_32.dll"));
        assert!(!is_forbidden_crt_dll("winhttp.dll"));
    }

    #[test]
    fn parses_synthetic_pe32_plus_import_table() {
        // Минимальный PE32+ буфер с одной секцией .rdata (RVA 0x1000, raw 0x200)
        // и одной импортируемой DLL "KERNEL32.dll".
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF header (0x84..0x98): 1 section, optional header size = 0xF0 (240)
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        // Optional header PE32+ (0x98..0x188)
        buf[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
        // DataDirectory[1] (Import Table) at 0x98 + 112 + 8 = 0x110
        buf[0x110..0x114].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x114..0x118].copy_from_slice(&40u32.to_le_bytes());
        // Section header at 0x188
        buf[0x188..0x18E].copy_from_slice(b".rdata");
        buf[0x190..0x194].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        buf[0x194..0x198].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        buf[0x198..0x19C].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        buf[0x19C..0x1A0].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        // IMAGE_IMPORT_DESCRIPTOR at raw 0x200 (RVA 0x1000)
        buf[0x20C..0x210].copy_from_slice(&0x1040u32.to_le_bytes()); // Name RVA
        // DLL name at raw 0x240 (RVA 0x1040)
        let dll = b"KERNEL32.dll\0";
        buf[0x240..0x240 + dll.len()].copy_from_slice(dll);

        let imports = parse_pe32_plus_imports(&buf).expect("should parse valid PE32+");
        assert_eq!(imports, vec!["KERNEL32.dll"]);
    }

    #[cfg(windows)]
    #[test]
    fn parses_own_test_executable() {
        let exe = std::env::current_exe().unwrap();
        let bytes = std::fs::read(exe).unwrap();
        let imports = parse_pe32_plus_imports(&bytes).expect("own PE32+ must parse");
        assert!(!imports.is_empty());
    }
}
