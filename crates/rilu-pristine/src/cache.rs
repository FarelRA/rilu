//! Dyld shared cache header/mapping/image parsing (pure).
//!
//! Layout measured from a guest dump of the Tahoe
//! `dyld_shared_cache_x86_64` cryptex file (key field offsets
//! cross-checked against dyld's `dyld_cache_format.h`): magic
//! `dyld_v1` at 0, `mappingOffset`/`mappingCount` at 0x10,
//! `codeSignatureOffset`/`Size` at 0x28/0x30, cache `uuid` at
//! 0x58, `dyldInCacheMH` at 0x78, `imagesTextOffset`/`Count` at
//! 0x88/0x90. Mapping entries are 32 bytes
//! (`address,size,fileOffset,maxProt,initProt`); image-text
//! entries are 32 bytes (`uuid[16],loadAddress,textSegmentSize,
//! pathOffset`). All parsing is bounds-checked; counts are
//! capped by the supplied slice length, never trusted.

/// Maximum mappings accepted from one header (guest: 4).
pub const MAX_CACHE_MAPPINGS: u32 = 64;
/// Maximum image-text entries accepted (guest: 719).
pub const MAX_CACHE_IMAGES: u32 = 4096;
/// Bytes needed to read every header field used here.
pub const HEADER_MIN_LEN: usize = 0x98;
const MAPPING_ENTRY_LEN: usize = 32;
const IMAGE_TEXT_ENTRY_LEN: usize = 32;

/// Parsed subset of `dyld_cache_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheHeader {
    /// File offset of the first mapping entry.
    pub mapping_offset: u32,
    /// Number of mapping entries.
    pub mapping_count: u32,
    /// File offset of the code-signature blob.
    pub code_signature_offset: u64,
    /// Size of the code-signature blob.
    pub code_signature_size: u64,
    /// Cache file UUID.
    pub uuid: [u8; 16],
    /// Unslid address of dyld's mach header in cache.
    pub dyld_in_cache_mh: u64,
    /// File offset of the first image-text entry.
    pub images_text_offset: u64,
    /// Number of image-text entries.
    pub images_text_count: u64,
}

/// One `dyld_cache_mapping_info` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheMapping {
    /// Unslid VM address.
    pub address: u64,
    /// VM size.
    pub size: u64,
    /// File offset.
    pub file_offset: u64,
    /// Maximum protection (`VM_PROT_*` bits).
    pub max_prot: u32,
    /// Initial protection.
    pub init_prot: u32,
}

/// One `dyld_cache_image_text_info` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheImageText {
    /// Image UUID.
    pub uuid: [u8; 16],
    /// Unslid load address of `__TEXT`.
    pub load_address: u64,
    /// `__TEXT` segment size.
    pub text_segment_size: u32,
    /// File offset of the NUL-terminated install path.
    pub path_offset: u32,
}

fn u32_at(bytes: &[u8], off: usize) -> Option<u32> {
    let raw = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

fn u64_at(bytes: &[u8], off: usize) -> Option<u64> {
    let raw = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

/// Parse the header subset from the start of a cache file.
/// Returns `None` on short input, bad magic, or implausible
/// counts (the fields at 0x18/0x1C are the legacy unused pair
/// and are ignored, matching dyld's current format).
#[must_use]
pub fn parse_header(bytes: &[u8]) -> Option<CacheHeader> {
    if bytes.len() < HEADER_MIN_LEN {
        return None;
    }
    if bytes.get(..7)? != b"dyld_v1" {
        return None;
    }
    let mapping_count = u32_at(bytes, 0x14)?;
    let images_text_count = u64_at(bytes, 0x90)?;
    if mapping_count == 0 || mapping_count > MAX_CACHE_MAPPINGS {
        return None;
    }
    if images_text_count == 0 || images_text_count > u64::from(MAX_CACHE_IMAGES) {
        return None;
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(bytes.get(0x58..0x68)?);
    Some(CacheHeader {
        mapping_offset: u32_at(bytes, 0x10)?,
        mapping_count,
        code_signature_offset: u64_at(bytes, 0x28)?,
        code_signature_size: u64_at(bytes, 0x30)?,
        uuid,
        dyld_in_cache_mh: u64_at(bytes, 0x78)?,
        images_text_offset: u64_at(bytes, 0x88)?,
        images_text_count,
    })
}

/// Parse mapping entries from a buffer starting at the first
/// entry. Returns `None` if the buffer cannot hold the full
/// claimed array (never a partial parse).
#[must_use]
pub fn parse_mappings(bytes: &[u8], count: u32) -> Option<alloc::vec::Vec<CacheMapping>> {
    let need = usize::try_from(count)
        .ok()?
        .checked_mul(MAPPING_ENTRY_LEN)?;
    if bytes.len() < need {
        return None;
    }
    let mut out = alloc::vec::Vec::with_capacity(usize::try_from(count).ok()?);
    for i in 0..usize::try_from(count).ok()? {
        let off = i.checked_mul(MAPPING_ENTRY_LEN)?;
        out.push(CacheMapping {
            address: u64_at(bytes, off)?,
            size: u64_at(bytes, off.checked_add(8)?)?,
            file_offset: u64_at(bytes, off.checked_add(16)?)?,
            max_prot: u32_at(bytes, off.checked_add(24)?)?,
            init_prot: u32_at(bytes, off.checked_add(28)?)?,
        });
    }
    Some(out)
}

/// Parse image-text entries from a buffer starting at the first
/// entry. Returns `None` on a short buffer (never partial).
#[must_use]
pub fn parse_images_text(bytes: &[u8], count: u32) -> Option<alloc::vec::Vec<CacheImageText>> {
    let need = usize::try_from(count)
        .ok()?
        .checked_mul(IMAGE_TEXT_ENTRY_LEN)?;
    if bytes.len() < need {
        return None;
    }
    let mut out = alloc::vec::Vec::with_capacity(usize::try_from(count).ok()?);
    for i in 0..usize::try_from(count).ok()? {
        let off = i.checked_mul(IMAGE_TEXT_ENTRY_LEN)?;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(bytes.get(off..off.checked_add(16)?)?);
        out.push(CacheImageText {
            uuid,
            load_address: u64_at(bytes, off.checked_add(16)?)?,
            text_segment_size: u32_at(bytes, off.checked_add(24)?)?,
            path_offset: u32_at(bytes, off.checked_add(28)?)?,
        });
    }
    Some(out)
}

/// Translate an unslid VM address to a cache-file offset via
/// the covering mapping. `None` when no mapping covers it.
#[must_use]
pub fn to_file_offset(mappings: &[CacheMapping], addr: u64) -> Option<u64> {
    let m = mapping_covering(mappings, addr)?;
    addr.checked_sub(m.address)?.checked_add(m.file_offset)
}

/// Find the VM range covering `addr` among parsed mappings
/// (unslid addresses). Pure range lookup for later module
/// resolution; `None` when no mapping covers it.
#[must_use]
pub fn mapping_covering(mappings: &[CacheMapping], addr: u64) -> Option<&CacheMapping> {
    mappings
        .iter()
        .find(|m| addr >= m.address && addr < m.address.saturating_add(m.size))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    #![allow(clippy::panic)]
    use super::*;

    fn synthetic() -> alloc::vec::Vec<u8> {
        // Layout-mimicking fixture: values are the guest-measured
        // Tahoe x86_64 cache constants (mappingOffset 0x228,
        // count 4, codeSignature 0x2CFE_C000/0x5A0000,
        // imagesText 0x5DC8/719), written fresh — no guest bytes.
        let mut b = alloc::vec![0u8; 0x228 + 4 * 32];
        b[..7].copy_from_slice(b"dyld_v1");
        b[0x10..0x14].copy_from_slice(&0x228u32.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&4u32.to_le_bytes());
        b[0x28..0x30].copy_from_slice(&0x2CFE_C000_u64.to_le_bytes());
        b[0x30..0x38].copy_from_slice(&0x005A_0000_u64.to_le_bytes());
        b[0x58..0x68].copy_from_slice(&[7u8; 16]);
        b[0x78..0x80].copy_from_slice(&0x7FF8_0038_5000_u64.to_le_bytes());
        b[0x88..0x90].copy_from_slice(&0x5DC8u64.to_le_bytes());
        b[0x90..0x98].copy_from_slice(&719u64.to_le_bytes());
        // mapping 0: __TEXT r-x
        let o = 0x228;
        b[o..o + 8].copy_from_slice(&0x7FF8_0000_0000_u64.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&0x206F_C000_u64.to_le_bytes());
        b[o + 24..o + 28].copy_from_slice(&5u32.to_le_bytes());
        b[o + 28..o + 32].copy_from_slice(&5u32.to_le_bytes());
        b
    }

    #[test]
    fn header_fields() {
        let b = synthetic();
        let h = parse_header(&b).unwrap_or_else(|| panic!("header"));
        assert_eq!(h.mapping_offset, 0x228);
        assert_eq!(h.mapping_count, 4);
        assert_eq!(h.code_signature_offset, 0x2CFE_C000);
        assert_eq!(h.images_text_offset, 0x5DC8);
        assert_eq!(h.images_text_count, 719);
        assert_eq!(h.dyld_in_cache_mh, 0x7FF8_0038_5000);
        assert_eq!(h.uuid, [7u8; 16]);
    }

    #[test]
    fn header_rejects() {
        let mut b = synthetic();
        assert!(parse_header(&b[..0x40]).is_none());
        b[0] = b'X';
        assert!(parse_header(&b).is_none());
        let mut b = synthetic();
        b[0x14..0x18].copy_from_slice(&9999u32.to_le_bytes());
        assert!(parse_header(&b).is_none());
        let mut b = synthetic();
        b[0x90..0x98].copy_from_slice(&0u64.to_le_bytes());
        assert!(parse_header(&b).is_none());
    }

    #[test]
    fn mappings_parse_and_cover() {
        let b = synthetic();
        let h = parse_header(&b).unwrap_or_else(|| panic!("header"));
        let maps =
            parse_mappings(&b[0x228..], h.mapping_count).unwrap_or_else(|| panic!("mappings"));
        assert_eq!(maps.len(), 4);
        let first = maps.first().unwrap_or_else(|| panic!("first"));
        assert_eq!(first.address, 0x7FF8_0000_0000);
        assert_eq!(first.max_prot, 5);
        assert!(mapping_covering(&maps, 0x7FF8_0038_5000).is_some());
        assert!(mapping_covering(&maps, 0x1000).is_none());
        assert_eq!(to_file_offset(&maps, 0x7FF8_0000_0000), Some(0));
        assert_eq!(to_file_offset(&maps, 0x7FF8_0038_5000), Some(0x38_5000));
        assert_eq!(to_file_offset(&maps, 0x7FF8_4000_0000), None);
        assert!(parse_mappings(&b[0x228..0x240], 4).is_none());
    }

    #[test]
    fn images_parse() {
        let mut b = alloc::vec![0u8; 64];
        b[16..24].copy_from_slice(&0x7FF8_0010_0000_u64.to_le_bytes());
        b[24..28].copy_from_slice(&0x12345u32.to_le_bytes());
        b[28..32].copy_from_slice(&0x9000u32.to_le_bytes());
        let imgs = parse_images_text(&b, 2).unwrap_or_else(|| panic!("images"));
        let first = imgs.first().unwrap_or_else(|| panic!("first"));
        assert_eq!(first.load_address, 0x7FF8_0010_0000);
        assert_eq!(first.text_segment_size, 0x12345);
        assert_eq!(first.path_offset, 0x9000);
        assert!(parse_images_text(&b[..40], 2).is_none());
    }
}
