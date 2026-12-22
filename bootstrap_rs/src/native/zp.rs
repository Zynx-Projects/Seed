//! `.zp` Zynx native package format (`ZPX1`, ABI v1).
//!
//! Layout (all integers little-endian):
//! - `magic`: `[u8; 4]` = `b"ZPX1"`
//! - `abi_version`: `u32` = `1`
//! - `target_id`: `u32` (`1=windows-x64`, `2=linux-x64`, `3=macos-arm64`)
//! - `pkg_name_len`: `u32`, followed by UTF-8 `pkg_name`
//! - `compiler_ver_len`: `u32`, followed by UTF-8 `compiler_ver`
//! - `interface_sha256`: `[u8; 32]` (SHA-256 of ABI + target + canonical source)
//! - `source_len`: `u32`, followed by UTF-8 Zynx module source
//! - `obj_len`: `u32`, followed by precompiled target object (`.o` / `.obj`)
//! - `payload_sha256`: `[u8; 32]` (SHA-256 of `source_bytes || obj_bytes`)

use crate::native::sha256::sha256;

pub const ZP_MAGIC: &[u8; 4] = b"ZPX1";
pub const ZP_ABI_VERSION: u32 = 1;
pub const ZP_COMPILER_VER: &str = "zynxc-0.4.0";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZpPackage {
    pub abi_version: u32,
    pub target_id: u32,
    pub pkg_name: String,
    pub compiler_ver: String,
    pub interface_sha256: [u8; 32],
    pub source: String,
    pub obj_bytes: Vec<u8>,
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    if off + 4 > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
    ]))
}

pub fn emit_zp(pkg_name: &str, target_id: u32, source: &str, obj_bytes: &[u8]) -> Vec<u8> {
    let mut iface_input = Vec::with_capacity(8 + source.len());
    iface_input.extend_from_slice(&ZP_ABI_VERSION.to_le_bytes());
    iface_input.extend_from_slice(&target_id.to_le_bytes());
    iface_input.extend_from_slice(source.as_bytes());
    let interface_hash = sha256(&iface_input);

    let mut payload_input = Vec::with_capacity(source.len() + obj_bytes.len());
    payload_input.extend_from_slice(source.as_bytes());
    payload_input.extend_from_slice(obj_bytes);
    let payload_hash = sha256(&payload_input);

    let mut out = Vec::with_capacity(96 + pkg_name.len() + source.len() + obj_bytes.len());
    out.extend_from_slice(ZP_MAGIC);
    out.extend_from_slice(&ZP_ABI_VERSION.to_le_bytes());
    out.extend_from_slice(&target_id.to_le_bytes());
    out.extend_from_slice(&(pkg_name.len() as u32).to_le_bytes());
    out.extend_from_slice(pkg_name.as_bytes());
    out.extend_from_slice(&(ZP_COMPILER_VER.len() as u32).to_le_bytes());
    out.extend_from_slice(ZP_COMPILER_VER.as_bytes());
    out.extend_from_slice(&interface_hash);
    out.extend_from_slice(&(source.len() as u32).to_le_bytes());
    out.extend_from_slice(source.as_bytes());
    out.extend_from_slice(&(obj_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(obj_bytes);
    out.extend_from_slice(&payload_hash);
    out
}

pub fn read_zp(bytes: &[u8]) -> Result<ZpPackage, String> {
    if bytes.len() < 12 || &bytes[0..4] != ZP_MAGIC {
        return Err("invalid .zp package: bad magic header (expected ZPX1)".to_string());
    }
    let abi_version = read_u32(bytes, 4).ok_or("truncated .zp header")?;
    if abi_version != ZP_ABI_VERSION {
        return Err(format!(
            "unsupported .zp ABI version {abi_version} (expected {ZP_ABI_VERSION})"
        ));
    }
    let target_id = read_u32(bytes, 8).ok_or("truncated .zp header")?;
    let mut pos = 12usize;

    let pkg_len = read_u32(bytes, pos).ok_or("truncated .zp pkg_name_len")? as usize;
    pos += 4;
    if pos + pkg_len > bytes.len() {
        return Err("truncated .zp pkg_name".to_string());
    }
    let pkg_name = String::from_utf8(bytes[pos..pos + pkg_len].to_vec())
        .map_err(|_| "invalid UTF-8 in .zp pkg_name")?;
    pos += pkg_len;

    let ver_len = read_u32(bytes, pos).ok_or("truncated .zp compiler_ver_len")? as usize;
    pos += 4;
    if pos + ver_len > bytes.len() {
        return Err("truncated .zp compiler_ver".to_string());
    }
    let compiler_ver = String::from_utf8(bytes[pos..pos + ver_len].to_vec())
        .map_err(|_| "invalid UTF-8 in .zp compiler_ver")?;
    pos += ver_len;

    if pos + 32 > bytes.len() {
        return Err("truncated .zp interface_sha256".to_string());
    }
    let mut interface_sha256 = [0u8; 32];
    interface_sha256.copy_from_slice(&bytes[pos..pos + 32]);
    pos += 32;

    let src_len = read_u32(bytes, pos).ok_or("truncated .zp source_len")? as usize;
    pos += 4;
    if pos + src_len > bytes.len() {
        return Err("truncated .zp source payload".to_string());
    }
    let src_bytes = &bytes[pos..pos + src_len];
    let source =
        String::from_utf8(src_bytes.to_vec()).map_err(|_| "invalid UTF-8 in .zp source payload")?;
    pos += src_len;

    let obj_len = read_u32(bytes, pos).ok_or("truncated .zp obj_len")? as usize;
    pos += 4;
    if pos + obj_len + 32 > bytes.len() {
        return Err("truncated .zp object or integrity hash".to_string());
    }
    let obj_bytes = bytes[pos..pos + obj_len].to_vec();
    pos += obj_len;

    let expected_hash = &bytes[pos..pos + 32];
    let mut payload_input = Vec::with_capacity(src_bytes.len() + obj_bytes.len());
    payload_input.extend_from_slice(src_bytes);
    payload_input.extend_from_slice(&obj_bytes);
    let actual_hash = sha256(&payload_input);
    if actual_hash != expected_hash {
        return Err("corrupted .zp package: SHA-256 integrity check failed".to_string());
    }

    Ok(ZpPackage {
        abi_version,
        target_id,
        pkg_name,
        compiler_ver,
        interface_sha256,
        source,
        obj_bytes,
    })
}
