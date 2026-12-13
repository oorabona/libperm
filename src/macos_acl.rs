use std::io;

use crate::{MacosAce, MacosAceKind, MacosAcl, MacosExtendedAcl};

// Darwin's attr.h and kauth.h define the attrreference and kauth_filesec wire
// layout returned by fgetattrlist. Their integer fields are in host byte order.
const RETURNED_ATTRS: u32 = 0x8000_0000;
const EXTENDED_SECURITY: u32 = 0x0040_0000;
const ATTR_REFERENCE: usize = 24;
const ATTR_REFERENCE_SIZE: usize = 8;
const FILESEC_MAGIC: u32 = 0x012c_c16d;
const FILESEC_HEADER_SIZE: usize = 44;
const ACE_SIZE: usize = 24;
const ACE_KIND_MASK: u32 = 0x0f;
const NO_ACL: u32 = u32::MAX;

/// Decode a response requesting only the returned-attributes and security bits.
/// An omitted attribute needs separate evidence of ACL support.
pub(super) fn decode_attributes(buffer: &[u8]) -> io::Result<Option<MacosAcl>> {
    let length = word_at(buffer, 0)? as usize;
    let bytes = buffer.get(..length).ok_or_else(invalid_attributes)?;
    let common = word_at(bytes, 4)?;
    if length < ATTR_REFERENCE || common & RETURNED_ATTRS == 0 {
        return Err(invalid_attributes());
    }
    if common & EXTENDED_SECURITY == 0 {
        return Ok(None);
    }

    let offset = word_at(bytes, ATTR_REFERENCE)? as i32;
    let offset = usize::try_from(offset).map_err(|_| invalid_attributes())?;
    if offset < ATTR_REFERENCE_SIZE {
        return Err(invalid_attributes());
    }
    let size = word_at(bytes, ATTR_REFERENCE + 4)? as usize;
    let start = ATTR_REFERENCE
        .checked_add(offset)
        .ok_or_else(invalid_attributes)?;
    let payload = bytes
        .get(start..)
        .and_then(|bytes| bytes.get(..size))
        .ok_or_else(invalid_attributes)?;
    decode_filesec(payload).map(Some)
}

fn decode_filesec(bytes: &[u8]) -> io::Result<MacosAcl> {
    if word_at(bytes, 0)? != FILESEC_MAGIC {
        return Err(invalid_attributes());
    }
    // The magic is followed by two 16-byte UUIDs, then the ACL header.
    let count = word_at(bytes, 36)?;
    let flags = word_at(bytes, 40)?;
    let entries = bytes
        .get(FILESEC_HEADER_SIZE..)
        .ok_or_else(invalid_attributes)?;
    if count == NO_ACL && entries.is_empty() {
        return Ok(MacosAcl::Absent);
    }

    let (entries, remainder) = entries.as_chunks::<ACE_SIZE>();
    if !remainder.is_empty() || entries.len() != count as usize {
        return Err(invalid_attributes());
    }
    let entries = entries
        .iter()
        .map(|entry| {
            let flags = word_at(entry, 16)?;
            let kind = match flags & ACE_KIND_MASK {
                1 => MacosAceKind::Allow,
                2 => MacosAceKind::Deny,
                kind => MacosAceKind::Other(kind),
            };
            Ok(MacosAce {
                principal: *entry.first_chunk::<16>().ok_or_else(invalid_attributes)?,
                kind,
                flags: flags & !ACE_KIND_MASK,
                mask: word_at(entry, 20)?,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    Ok(MacosAcl::Present(MacosExtendedAcl { flags, entries }))
}

fn word_at(bytes: &[u8], offset: usize) -> io::Result<u32> {
    bytes
        .get(offset..)
        .and_then(|bytes| bytes.first_chunk::<4>())
        .map(|word| u32::from_ne_bytes(*word))
        .ok_or_else(invalid_attributes)
}

fn invalid_attributes() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid macOS extended security attributes",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(filesec: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = vec![0; 24];
        let common = 0x8000_0000u32 | if filesec.is_some() { 0x0040_0000 } else { 0 };
        bytes[4..8].copy_from_slice(&common.to_ne_bytes());
        if let Some(filesec) = filesec {
            bytes.extend_from_slice(&8i32.to_ne_bytes());
            bytes.extend_from_slice(&(filesec.len() as u32).to_ne_bytes());
            bytes.extend_from_slice(filesec);
        }
        let length = bytes.len() as u32;
        bytes[..4].copy_from_slice(&length.to_ne_bytes());
        bytes
    }

    fn header(count: u32, flags: u32) -> Vec<u8> {
        let mut bytes = vec![0; 36];
        bytes[..4].copy_from_slice(&0x012c_c16du32.to_ne_bytes());
        bytes.extend_from_slice(&count.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes
    }

    #[test]
    fn preserves_ace_order_uuids_masks_and_native_flags() {
        let mut filesec = header(3, 0x0002_8001);
        filesec.extend_from_slice(&[0x57; 16]);
        filesec.extend_from_slice(&0x8000_0062u32.to_ne_bytes());
        filesec.extend_from_slice(&0x0200_0004u32.to_ne_bytes());
        filesec.extend_from_slice(&[0xa6; 16]);
        filesec.extend_from_slice(&0x11u32.to_ne_bytes());
        filesec.extend_from_slice(&0x0000_0002u32.to_ne_bytes());
        filesec.extend_from_slice(&[0x38; 16]);
        filesec.extend_from_slice(&0x49u32.to_ne_bytes());
        filesec.extend_from_slice(&0x0000_0040u32.to_ne_bytes());

        assert_eq!(
            decode_attributes(&response(Some(&filesec))).unwrap(),
            Some(MacosAcl::Present(MacosExtendedAcl {
                flags: 0x0002_8001,
                entries: vec![
                    MacosAce {
                        principal: [0x57; 16],
                        kind: MacosAceKind::Deny,
                        flags: 0x8000_0060,
                        mask: 0x0200_0004,
                    },
                    MacosAce {
                        principal: [0xa6; 16],
                        kind: MacosAceKind::Allow,
                        flags: 0x10,
                        mask: 2,
                    },
                    MacosAce {
                        principal: [0x38; 16],
                        kind: MacosAceKind::Other(9),
                        flags: 0x40,
                        mask: 0x40,
                    },
                ],
            }))
        );
    }

    #[test]
    fn distinguishes_omitted_absent_and_empty_acl_records() {
        assert_eq!(decode_attributes(&response(None)).unwrap(), None);
        assert_eq!(
            decode_attributes(&response(Some(&header(u32::MAX, 0)))).unwrap(),
            Some(MacosAcl::Absent)
        );
        assert_eq!(
            decode_attributes(&response(Some(&header(0, 0)))).unwrap(),
            Some(MacosAcl::Present(MacosExtendedAcl {
                flags: 0,
                entries: vec![],
            }))
        );
    }

    #[test]
    fn rejects_bad_references_truncation_and_mismatched_entry_counts() {
        let acl = response(Some(&header(0, 0)));
        let mut bad_reference = acl.clone();
        bad_reference[24..28].copy_from_slice(&(-4i32).to_ne_bytes());
        let mut overlapping_reference = acl.clone();
        overlapping_reference[24..28].copy_from_slice(&4i32.to_ne_bytes());
        let mut missing_bitmap = response(None);
        missing_bitmap[4..8].fill(0);
        let mut bad_magic = header(0, 0);
        bad_magic[..4].fill(0);
        let bad_magic = response(Some(&bad_magic));
        let count_without_entries = response(Some(&header(1, 0)));
        for bytes in [
            bad_reference.as_slice(),
            &overlapping_reference,
            &missing_bitmap,
            &bad_magic,
            &acl[..acl.len() - 1],
            count_without_entries.as_slice(),
        ] {
            assert_eq!(
                decode_attributes(bytes).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
