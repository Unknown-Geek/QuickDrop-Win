//! `PayloadTransferFrame` dispatch and bounded `BYTES` payload reassembly.

use std::collections::HashMap;

use crate::error::{CancellationReason, NearbyError, Result};
use crate::frame::MAX_FRAME_LEN;
use crate::proto::nearby_connections::payload_transfer_frame::{
    control_message::EventType as ControlEventType, payload_chunk::Flags as ChunkFlags,
    payload_header::PayloadType, PacketType,
};
use crate::proto::nearby_connections::PayloadTransferFrame;

use super::SessionEvent;

/// Maximum concurrent in-flight `BYTES` payload buffers per connection.
const MAX_PENDING_BYTES_PAYLOADS: usize = 16;

#[derive(Default)]
pub struct PayloadAssembler {
    buffers: HashMap<i64, Vec<u8>>,
}

impl PayloadAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn handle_transfer(
        &mut self,
        transfer: PayloadTransferFrame,
    ) -> Result<Option<SessionEvent>> {
        let header = transfer
            .payload_header
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing("payloadHeader"))?;
        let (Some(raw_type), Some(payload_id)) = (header.r#type, header.id) else {
            return Err(NearbyError::RequiredFieldMissing("payloadHeader.type|id"));
        };

        if let Some(chunk) = transfer.payload_chunk.as_ref() {
            let (Some(offset), Some(flags)) = (chunk.offset, chunk.flags) else {
                return Err(NearbyError::RequiredFieldMissing(
                    "payloadChunk.offset|flags",
                ));
            };

            match PayloadType::try_from(raw_type) {
                Ok(PayloadType::Bytes) => {
                    let total_size = header.total_size.unwrap_or(0);
                    if total_size < 0 || total_size as usize > MAX_FRAME_LEN {
                        self.buffers.remove(&payload_id);
                        return Err(NearbyError::protocol(format!(
                            "Payload too large ({total_size} bytes)"
                        )));
                    }
                    if !self.buffers.contains_key(&payload_id)
                        && self.buffers.len() >= MAX_PENDING_BYTES_PAYLOADS
                    {
                        return Err(NearbyError::protocol("too many concurrent byte payloads"));
                    }
                    let buffer = self
                        .buffers
                        .entry(payload_id)
                        .or_insert_with(|| Vec::with_capacity(total_size as usize));
                    if offset < 0 || offset as usize != buffer.len() {
                        let expected = buffer.len();
                        self.buffers.remove(&payload_id);
                        return Err(NearbyError::protocol(format!(
                            "Unexpected chunk offset {offset}, expected {expected}"
                        )));
                    }
                    if let Some(body) = chunk.body.as_deref() {
                        let new_len = buffer.len().checked_add(body.len());
                        if new_len.is_none_or(|len| len > MAX_FRAME_LEN) {
                            self.buffers.remove(&payload_id);
                            return Err(NearbyError::protocol("Payload exceeds frame limit"));
                        }
                        buffer.extend_from_slice(body);
                    }
                    if (flags & ChunkFlags::LastChunk as i32) != 0 {
                        let data = self.buffers.remove(&payload_id).unwrap_or_default();
                        return Ok(Some(SessionEvent::BytesPayload {
                            id: payload_id,
                            data,
                        }));
                    }
                    Ok(None)
                }
                Ok(PayloadType::File) => Ok(Some(SessionEvent::FileChunk(transfer))),
                _ => Ok(None),
            }
        } else if transfer.control_message.is_some()
            || transfer.packet_type == Some(PacketType::Control as i32)
        {
            let event = transfer
                .control_message
                .and_then(|c| c.event)
                .and_then(|e| ControlEventType::try_from(e).ok())
                .unwrap_or(ControlEventType::UnknownEventType);
            match event {
                ControlEventType::PayloadCanceled => {
                    Err(NearbyError::Canceled(CancellationReason::UserCanceled))
                }
                ControlEventType::PayloadError => {
                    Err(NearbyError::protocol("Peer reported payload error"))
                }
                ControlEventType::PayloadReceivedAck | ControlEventType::UnknownEventType => {
                    Ok(None)
                }
            }
        } else if transfer.packet_type == Some(PacketType::PayloadAck as i32) {
            Ok(None)
        } else {
            Err(NearbyError::RequiredFieldMissing(
                "payloadChunk.offset|flags",
            ))
        }
    }
}
