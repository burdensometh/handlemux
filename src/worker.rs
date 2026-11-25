//! Worker-side framing and claim handling.

pub mod session;

use crate::handoff::HandoffEnvelope;
use crate::{digest64, Error, Result};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{FromRawFd, RawFd};

pub const MAX_FRAME: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub sequence: u64,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.payload.len() > MAX_FRAME {
            return Err(Error::Invariant(format!(
                "frame exceeds {MAX_FRAME} bytes"
            )));
        }
        let mut output = Vec::with_capacity(20 + self.payload.len());
        output.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        output.extend_from_slice(&self.sequence.to_be_bytes());
        output.extend_from_slice(&digest64(&self.payload).to_be_bytes());
        output.extend_from_slice(&self.payload);
        Ok(output)
    }

    pub fn read_from(reader: &mut impl Read) -> Result<Option<Self>> {
        let mut header = [0u8; 20];
        let mut filled = 0;
        while filled < header.len() {
            match reader.read(&mut header[filled..]) {
                Ok(0) if filled == 0 => return Ok(None),
                Ok(0) => {
                    return Err(Error::Invariant(
                        "stream ended in the middle of a frame header".into(),
                    ))
                }
                Ok(count) => filled += count,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
        let mut len_raw = [0u8; 4];
        len_raw.copy_from_slice(&header[..4]);
        let length = u32::from_be_bytes(len_raw) as usize;
        if length > MAX_FRAME {
            return Err(Error::Invariant(format!(
                "declared frame length {length} exceeds {MAX_FRAME}"
            )));
        }
        let mut sequence_raw = [0u8; 8];
        sequence_raw.copy_from_slice(&header[4..12]);
        let sequence = u64::from_be_bytes(sequence_raw);
        let mut digest_raw = [0u8; 8];
        digest_raw.copy_from_slice(&header[12..20]);
        let expected_digest = u64::from_be_bytes(digest_raw);
        let mut payload = vec![0u8; length];
        reader.read_exact(&mut payload)?;
        if digest64(&payload) != expected_digest {
            return Err(Error::Invariant("frame digest mismatch".into()));
        }
        Ok(Some(Self { sequence, payload }))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryReport {
    pub worker: String,
    pub connection: String,
    pub lease_epoch: u64,
    pub frames: u64,
    pub delivered_bytes: u64,
    pub final_digest: u64,
}

impl DeliveryReport {
    pub fn line(&self) -> String {
        format!(
            "DELIVERED\t{}\t{}\t{}\t{}\t{}\t{:016x}",
            self.worker,
            self.connection,
            self.lease_epoch,
            self.frames,
            self.delivered_bytes,
            self.final_digest
        )
    }
}

/// Echo length-prefixed frames on a descriptor that was received through a
/// validated handoff envelope.
pub fn serve_descriptor(
    worker: &str,
    descriptor: RawFd,
    envelope: &HandoffEnvelope,
) -> Result<DeliveryReport> {
    if envelope.worker != worker {
        return Err(Error::WrongWorker {
            expected: envelope.worker.clone(),
            actual: worker.to_owned(),
        });
    }
    let mut stream = unsafe { TcpStream::from_raw_fd(descriptor) };
    let mut frames = 0u64;
    let mut delivered = envelope.delivered_watermark;
    let mut aggregate = Vec::new();
    loop {
        let Some(frame) = Frame::read_from(&mut stream)? else {
            break;
        };
        let encoded = frame.encode()?;
        stream.write_all(&encoded)?;
        frames = frames.saturating_add(1);
        delivered = delivered.saturating_add(frame.payload.len() as u64);
        aggregate.extend_from_slice(&frame.payload);
    }
    stream.flush()?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(DeliveryReport {
        worker: worker.to_owned(),
        connection: envelope.connection.to_string(),
        lease_epoch: envelope.lease_epoch,
        frames,
        delivered_bytes: delivered,
        final_digest: digest64(&aggregate),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn fragmented_frame_round_trip() {
        let frame = Frame {
            sequence: 9,
            payload: b"hello\0world".to_vec(),
        };
        let encoded = frame.encode().unwrap();
        let mut cursor = Cursor::new(encoded);
        assert_eq!(Frame::read_from(&mut cursor).unwrap(), Some(frame));
        assert_eq!(Frame::read_from(&mut cursor).unwrap(), None);
    }
}
