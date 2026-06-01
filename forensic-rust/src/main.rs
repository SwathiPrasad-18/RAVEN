// RAVEN Forensic Binary Analyzer (Rust)
// ========================================
// Fast binary inspection: strings extraction, entropy analysis,
// ELF/PE header parsing, file type detection, metadata extraction.
//
// Build: cargo build --release
// Usage: ./target/release/raven-forensic --analyze <file>

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};

// ─── Structs ──────────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Debug)]
struct FileInfo {
    name: String,
    size: u64,
    size_human: String,
    file_type: String,
    extension: String,
    magic_bytes: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct EntropyResult {
    overall: f64,
    interpretation: String,
    high_entropy_regions: usize,
    chunks: Vec<EntropyChunk>,
}

#[derive(Serialize, Deserialize, Debug)]
struct EntropyChunk {
    offset: String,
    entropy: f64,
}

#[derive(Serialize, Deserialize, Debug)]
struct StringEntry {
    offset: String,
    value: String,
    length: usize,
    encoding: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct ElfInfo {
    bits: u8,
    endianness: String,
    elf_type: String,
    machine: String,
    entry_point: String,
    os_abi: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct PeInfo {
    machine: String,
    characteristics: u16,
    timestamp: u32,
    sections: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct AnalysisReport {
    file_info: FileInfo,
    entropy: Option<EntropyResult>,
    strings: Option<StringsReport>,
    elf_info: Option<ElfInfo>,
    pe_info: Option<PeInfo>,
    interesting_findings: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct StringsReport {
    total_count: usize,
    interesting_count: usize,
    strings: Vec<StringEntry>,
    interesting: Vec<StringEntry>,
}

// ─── File Type Detection ──────────────────────────────────────────────────────

fn detect_filetype(data: &[u8]) -> (String, String) {
    let magic_map: &[(&[u8], &str, &str)] = &[
        (b"\x7fELF", "ELF Executable", "elf"),
        (b"MZ", "PE/Windows Executable", "pe"),
        (b"\x89PNG\r\n\x1a\n", "PNG Image", "png"),
        (b"\xff\xd8\xff", "JPEG Image", "jpg"),
        (b"GIF87a", "GIF Image", "gif"),
        (b"GIF89a", "GIF Image", "gif"),
        (b"PK\x03\x04", "ZIP Archive", "zip"),
        (b"\x1f\x8b", "GZIP Archive", "gz"),
        (b"BZh", "BZIP2 Archive", "bz2"),
        (b"\xfd7zXZ", "XZ Archive", "xz"),
        (b"Rar!", "RAR Archive", "rar"),
        (b"%PDF", "PDF Document", "pdf"),
        (b"SQLite format 3", "SQLite Database", "sqlite"),
        (b"OggS", "OGG Audio", "ogg"),
        (b"ID3", "MP3 Audio", "mp3"),
        (b"#!", "Script", "script"),
        (b"<?php", "PHP Script", "php"),
        (b"<!DOCTYPE", "HTML Document", "html"),
        (b"<html", "HTML Document", "html"),
        (b"{", "JSON/Text", "json"),
    ];

    for (magic, name, ext) in magic_map {
        if data.starts_with(magic) {
            return (name.to_string(), ext.to_string());
        }
    }

    // Check if it's printable ASCII/UTF-8
    let printable = data[..data.len().min(512)]
        .iter()
        .filter(|&&b| b >= 0x20 && b <= 0x7e || b == b'\n' || b == b'\r' || b == b'\t')
        .count();

    if printable as f64 / data.len().min(512) as f64 > 0.85 {
        return ("Text/ASCII".to_string(), "txt".to_string());
    }

    ("Unknown Binary".to_string(), "bin".to_string())
}

fn human_size(size: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut s = size as f64;
    let mut i = 0;
    while s >= 1024.0 && i < UNITS.len() - 1 {
        s /= 1024.0;
        i += 1;
    }
    format!("{:.1} {}", s, UNITS[i])
}

// ─── Entropy Calculation ──────────────────────────────────────────────────────

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn interpret_entropy(e: f64) -> String {
    if e > 7.5 {
        "Very High — likely encrypted or compressed".to_string()
    } else if e > 6.5 {
        "High — possibly packed or obfuscated".to_string()
    } else if e > 5.0 {
        "Medium — mixed content".to_string()
    } else {
        "Low — likely plaintext or structured data".to_string()
    }
}

fn calculate_entropy(data: &[u8]) -> EntropyResult {
    let overall = shannon_entropy(data);
    let chunk_size = 256usize;
    let mut chunks = Vec::new();
    let mut high_count = 0;

    for (i, chunk) in data.chunks(chunk_size).enumerate() {
        let e = shannon_entropy(chunk);
        if e > 7.0 {
            high_count += 1;
        }
        if chunks.len() < 100 {
            chunks.push(EntropyChunk {
                offset: format!("0x{:08x}", i * chunk_size),
                entropy: (e * 10000.0).round() / 10000.0,
            });
        }
    }

    EntropyResult {
        overall: (overall * 10000.0).round() / 10000.0,
        interpretation: interpret_entropy(overall),
        high_entropy_regions: high_count,
        chunks,
    }
}

// ─── String Extraction ────────────────────────────────────────────────────────

fn extract_strings(data: &[u8], min_len: usize) -> StringsReport {
    let mut strings = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut current_offset = 0usize;

    // ASCII strings
    for (i, &byte) in data.iter().enumerate() {
        if byte >= 0x20 && byte <= 0x7e {
            if current.is_empty() {
                current_offset = i;
            }
            current.push(byte);
        } else {
            if current.len() >= min_len {
                if let Ok(s) = std::str::from_utf8(&current) {
                    strings.push(StringEntry {
                        offset: format!("0x{:08x}", current_offset),
                        value: s.to_string(),
                        length: s.len(),
                        encoding: "ascii".to_string(),
                    });
                }
            }
            current.clear();
        }
    }
    // Flush last
    if current.len() >= min_len {
        if let Ok(s) = std::str::from_utf8(&current) {
            strings.push(StringEntry {
                offset: format!("0x{:08x}", current_offset),
                value: s.to_string(),
                length: s.len(),
                encoding: "ascii".to_string(),
            });
        }
    }

    // Find interesting strings
    let interesting_patterns = [
        "flag{", "ctf{", "FLAG{", "CTF{", "HTB{", "THM{", "PCTF{",
        "password", "passwd", "secret", "key", "token", "api_key",
        "http://", "https://", "ftp://",
        "SELECT ", "INSERT ", "UPDATE ",
        "/etc/passwd", "/bin/sh", "/bin/bash",
        "eval(", "exec(", "system(",
    ];

    let interesting: Vec<StringEntry> = strings
        .iter()
        .filter(|s| {
            let lower = s.value.to_lowercase();
            interesting_patterns
                .iter()
                .any(|p| lower.contains(&p.to_lowercase()))
        })
        .map(|s| StringEntry {
            offset: s.offset.clone(),
            value: s.value.clone(),
            length: s.length,
            encoding: s.encoding.clone(),
        })
        .collect();

    let interesting_count = interesting.len();
    let total_count = strings.len();

    // Limit output
    let strings_limited: Vec<StringEntry> = strings.into_iter().take(200).collect();

    StringsReport {
        total_count,
        interesting_count,
        strings: strings_limited,
        interesting,
    }
}

// ─── ELF Parser ───────────────────────────────────────────────────────────────

fn parse_elf(data: &[u8]) -> Option<ElfInfo> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return None;
    }

    let bits = match data[4] {
        1 => 32u8,
        2 => 64u8,
        _ => return None,
    };

    let endianness = match data[5] {
        1 => "little-endian".to_string(),
        2 => "big-endian".to_string(),
        _ => "unknown".to_string(),
    };

    let read_u16 = |offset: usize| -> u16 {
        if data[5] == 1 {
            u16::from_le_bytes([data[offset], data[offset + 1]])
        } else {
            u16::from_be_bytes([data[offset], data[offset + 1]])
        }
    };

    let read_u64 = |offset: usize| -> u64 {
        if data[5] == 1 {
            u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap_or([0; 8]))
        } else {
            u64::from_be_bytes(data[offset..offset + 8].try_into().unwrap_or([0; 8]))
        }
    };

    let read_u32 = |offset: usize| -> u32 {
        if data[5] == 1 {
            u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap_or([0; 4]))
        } else {
            u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap_or([0; 4]))
        }
    };

    let elf_type = match read_u16(16) {
        1 => "Relocatable".to_string(),
        2 => "Executable".to_string(),
        3 => "Shared Library (DYN)".to_string(),
        4 => "Core Dump".to_string(),
        t => format!("Unknown (0x{:04x})", t),
    };

    let machine = match read_u16(18) {
        0x03 => "x86 (i386)".to_string(),
        0x3e => "x86-64".to_string(),
        0x28 => "ARM (32-bit)".to_string(),
        0xb7 => "AArch64 (ARM64)".to_string(),
        0xf3 => "RISC-V".to_string(),
        0x08 => "MIPS".to_string(),
        0x14 => "PowerPC".to_string(),
        0x16 => "PowerPC64".to_string(),
        0x02 => "SPARC".to_string(),
        m => format!("Unknown (0x{:04x})", m),
    };

    let os_abi = match data[7] {
        0 => "System V / Linux".to_string(),
        3 => "Linux".to_string(),
        6 => "Solaris".to_string(),
        9 => "FreeBSD".to_string(),
        a => format!("Unknown (0x{:02x})", a),
    };

    let entry = if bits == 64 {
        read_u64(24)
    } else {
        read_u32(24) as u64
    };

    Some(ElfInfo {
        bits,
        endianness,
        elf_type,
        machine,
        entry_point: format!("0x{:016x}", entry),
        os_abi,
    })
}

// ─── PE Parser ────────────────────────────────────────────────────────────────

fn parse_pe(data: &[u8]) -> Option<PeInfo> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return None;
    }

    let pe_offset = u32::from_le_bytes(data[0x3c..0x40].try_into().ok()?) as usize;
    if pe_offset + 24 > data.len() {
        return None;
    }

    if &data[pe_offset..pe_offset + 4] != b"PE\x00\x00" {
        return None;
    }

    let machine = u16::from_le_bytes(data[pe_offset + 4..pe_offset + 6].try_into().ok()?);
    let machine_str = match machine {
        0x014c => "x86 (i386)".to_string(),
        0x8664 => "x86-64 (AMD64)".to_string(),
        0xaa64 => "AArch64 (ARM64)".to_string(),
        0x01c0 => "ARM".to_string(),
        0x0200 => "Itanium (IA-64)".to_string(),
        m => format!("Unknown (0x{:04x})", m),
    };

    let timestamp = u32::from_le_bytes(data[pe_offset + 8..pe_offset + 12].try_into().ok()?);
    let characteristics = u16::from_le_bytes(data[pe_offset + 22..pe_offset + 24].try_into().ok()?);
    let num_sections = u16::from_le_bytes(data[pe_offset + 6..pe_offset + 8].try_into().ok()?);

    let mut sections = Vec::new();
    // Section headers start after PE header + optional header
    let optional_size = u16::from_le_bytes(data[pe_offset + 20..pe_offset + 22].try_into().ok()?) as usize;
    let section_offset = pe_offset + 24 + optional_size;

    for i in 0..num_sections.min(16) as usize {
        let s = section_offset + i * 40;
        if s + 8 > data.len() {
            break;
        }
        if let Ok(name) = std::str::from_utf8(&data[s..s + 8]) {
            sections.push(name.trim_end_matches('\0').to_string());
        }
    }

    Some(PeInfo {
        machine: machine_str,
        characteristics,
        timestamp,
        sections,
    })
}

// ─── Interesting Findings ─────────────────────────────────────────────────────

fn find_interesting(data: &[u8], strings: &StringsReport) -> Vec<String> {
    let mut findings = Vec::new();

    // Flag patterns
    let flag_re = regex::Regex::new(r"[A-Za-z0-9_]{1,10}\{[A-Za-z0-9_!@#$%^&*.\-]+\}").ok();
    for s in &strings.interesting {
        if let Some(re) = &flag_re {
            if re.is_match(&s.value) {
                findings.push(format!("🚩 Possible flag at {}: {}", s.offset, s.value));
            }
        }
        let lower = s.value.to_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            findings.push(format!("🌐 URL at {}: {}", s.offset, s.value));
        }
        if lower.contains("password") || lower.contains("passwd") || lower.contains("secret") {
            findings.push(format!("🔑 Credential hint at {}: {}", s.offset, s.value));
        }
        if lower.contains("/bin/sh") || lower.contains("/bin/bash") {
            findings.push(format!("💀 Shell reference at {}: {}", s.offset, s.value));
        }
    }

    // Check for common packer signatures
    let packer_sigs: &[(&[u8], &str)] = &[
        (b"UPX!", "UPX packer detected"),
        (b"MPRESS", "MPRESS packer detected"),
        (b"This program cannot be run in DOS mode", "DOS stub present (PE)"),
    ];
    for (sig, name) in packer_sigs {
        if data.windows(sig.len()).any(|w| w == *sig) {
            findings.push(format!("📦 {}", name));
        }
    }

    findings
}

// ─── Print Helpers ────────────────────────────────────────────────────────────

const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RESET: &str = "\x1b[0m";

fn print_report(report: &AnalysisReport) {
    println!("\n{}{}[RAVEN Forensic Analysis]{}", BOLD, CYAN, RESET);
    println!("{}─────────────────────────────────────────{}", DIM, RESET);

    // File info
    let fi = &report.file_info;
    println!("\n{}File:{}     {}", BOLD, RESET, fi.name);
    println!("{}Size:{}     {}", BOLD, RESET, fi.size_human);
    println!("{}Type:{}     {}", BOLD, RESET, fi.file_type);
    println!("{}Magic:{}    {}", BOLD, RESET, fi.magic_bytes);

    // ELF info
    if let Some(elf) = &report.elf_info {
        println!("\n{}[ELF Headers]{}", YELLOW, RESET);
        println!("  Bits:         {}", elf.bits);
        println!("  Endianness:   {}", elf.endianness);
        println!("  Type:         {}", elf.elf_type);
        println!("  Machine:      {}", elf.machine);
        println!("  Entry Point:  {}", elf.entry_point);
        println!("  OS/ABI:       {}", elf.os_abi);
    }

    // PE info
    if let Some(pe) = &report.pe_info {
        println!("\n{}[PE Headers]{}", YELLOW, RESET);
        println!("  Machine:  {}", pe.machine);
        println!("  Sections: {}", pe.sections.join(", "));
    }

    // Entropy
    if let Some(ent) = &report.entropy {
        let color = if ent.overall > 7.0 {
            RED
        } else if ent.overall > 5.5 {
            YELLOW
        } else {
            GREEN
        };
        println!("\n{}[Entropy]{}", YELLOW, RESET);
        println!("  Overall:  {}{:.4}{} — {}", color, ent.overall, RESET, ent.interpretation);
        println!("  High-entropy regions: {}", ent.high_entropy_regions);
    }

    // Strings
    if let Some(strs) = &report.strings {
        println!("\n{}[Strings]{}", YELLOW, RESET);
        println!("  Total: {}  |  Interesting: {}", strs.total_count, strs.interesting_count);

        if !strs.interesting.is_empty() {
            println!("\n  {}Interesting Strings:{}", BOLD, RESET);
            for s in strs.interesting.iter().take(20) {
                println!("  {}{}{}  {}", DIM, s.offset, RESET, s.value);
            }
        }

        if !strs.strings.is_empty() {
            println!("\n  {}All Strings (first 30):{}", BOLD, RESET);
            for s in strs.strings.iter().take(30) {
                println!("  {}{}{}  {}", DIM, s.offset, RESET, &s.value[..s.value.len().min(80)]);
            }
        }
    }

    // Interesting findings
    if !report.interesting_findings.is_empty() {
        println!("\n{}[Key Findings]{}", BOLD, RESET);
        for f in &report.interesting_findings {
            println!("  {}→{} {}", GREEN, RESET, f);
        }
    }
}

// ─── CLI ─────────────────────────────────────────────────────────────────────

fn main() {
    let args: Vec<String> = std::env::args().collect();
    
    let mut file_path = String::new();
    let mut output_json = false;
    let mut min_len = 4usize;
    let mut do_strings = true;
    let mut do_entropy = true;
    let mut do_headers = true;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--analyze" | "-f" => {
                i += 1;
                if i < args.len() {
                    file_path = args[i].clone();
                }
            }
            "--json" => output_json = true,
            "--min-len" => {
                i += 1;
                if i < args.len() {
                    min_len = args[i].parse().unwrap_or(4);
                }
            }
            "--no-strings" => do_strings = false,
            "--no-entropy" => do_entropy = false,
            "--no-headers" => do_headers = false,
            "--help" | "-h" => {
                eprintln!("Usage: raven-forensic --analyze <file> [--json] [--min-len N]");
                std::process::exit(0);
            }
            _ => {
                if !args[i].starts_with('-') && file_path.is_empty() {
                    file_path = args[i].clone();
                }
            }
        }
        i += 1;
    }

    if file_path.is_empty() {
        eprintln!("Error: provide a file path (--analyze <file>)");
        std::process::exit(1);
    }

    let path = Path::new(&file_path);
    if !path.exists() {
        eprintln!("Error: file not found: {}", file_path);
        std::process::exit(1);
    }

    // Read file
    let mut file = match File::open(path) {
        Ok(f) => BufReader::new(f),
        Err(e) => {
            eprintln!("Error reading file: {}", e);
            std::process::exit(1);
        }
    };

    let mut data = Vec::new();
    if let Err(e) = file.read_to_end(&mut data) {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }

    // Detect type
    let (file_type, ext) = detect_filetype(&data);
    let magic_bytes = format!("{:02x?}", &data[..data.len().min(16)]);
    let file_size = data.len() as u64;

    let file_info = FileInfo {
        name: path.file_name().unwrap_or_default().to_string_lossy().to_string(),
        size: file_size,
        size_human: human_size(file_size),
        file_type,
        extension: ext.clone(),
        magic_bytes,
    };

    // Analysis
    let entropy = if do_entropy {
        Some(calculate_entropy(&data))
    } else {
        None
    };

    let strings = if do_strings {
        Some(extract_strings(&data, min_len))
    } else {
        None
    };

    let elf_info = if do_headers && ext == "elf" {
        parse_elf(&data)
    } else {
        None
    };

    let pe_info = if do_headers && ext == "pe" {
        parse_pe(&data)
    } else {
        None
    };

    let interesting_findings = if let Some(strs) = &strings {
        find_interesting(&data, strs)
    } else {
        Vec::new()
    };

    let report = AnalysisReport {
        file_info,
        entropy,
        strings,
        elf_info,
        pe_info,
        interesting_findings,
    };

    if output_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        print_report(&report);
    }
}
