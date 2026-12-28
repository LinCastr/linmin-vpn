//! What a read from a BPF device returns: several captured frames, each behind a
//! `bpf_hdr` and padded to four bytes.

/// Offsets in the kernel's `bpf_hdr`: after a time stamp of eight bytes come how
/// much was captured, how long the frame was, and how long this header is.
const CAPTURED: usize = 8;
const ORIGINAL: usize = 12;
const HEADER: usize = 16;

/// The whole frames in `read`. One that was cut short is left out.
pub fn frames(read: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = read;
    std::iter::from_fn(move || {
        loop {
            let word = |at: usize| Some(u32::from_ne_bytes(rest.get(at..at + 4)?.try_into().ok()?) as usize);
            let (captured, original) = (word(CAPTURED)?, word(ORIGINAL)?);
            let header = u16::from_ne_bytes(rest.get(HEADER..HEADER + 2)?.try_into().ok()?) as usize;
            // Never stand still, whatever the bytes say.
            if header < HEADER + 2 {
                return None;
            }
            let end = header.checked_add(captured)?;
            let frame = rest.get(header..end)?;
            // The last one may lack its padding.
            rest = rest.get(end.next_multiple_of(4)..).unwrap_or_default();
            if captured == original {
                return Some(frame);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(frame: &[u8], original: usize) -> Vec<u8> {
        let mut out = vec![0; 8];
        out.extend((frame.len() as u32).to_ne_bytes());
        out.extend((original as u32).to_ne_bytes());
        out.extend(18u16.to_ne_bytes());
        out.extend(frame);
        out
    }

    #[test]
    fn splits_a_read_into_frames() {
        let mut read = record(&[1; 61], 61);
        read.resize(read.len().next_multiple_of(4), 0);
        read.extend(record(&[2; 62], 9000));
        read.extend(record(&[3; 60], 60));
        let found: Vec<&[u8]> = frames(&read).collect();
        assert_eq!(found, [&[1; 61][..], &[3; 60][..]]);
    }

    #[test]
    fn damaged_reads_end_the_list() {
        assert_eq!(frames(&[]).count(), 0);
        assert_eq!(frames(&[0; 17]).count(), 0);
        assert_eq!(frames(&[0; 400]).count(), 0);
        let whole = record(&[1; 60], 60);
        assert_eq!(frames(&whole[..40]).count(), 0);
        let mut huge = whole;
        huge[CAPTURED..CAPTURED + 4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(frames(&huge).count(), 0);
    }
}
