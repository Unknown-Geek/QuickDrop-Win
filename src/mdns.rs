//! Quick Share LAN discovery over mDNS.
//!
//! Advertises this Windows PC on the Google Quick Share service type and
//! reports discovered peers (macOS / Android / other Windows devices) to the
//! coordinator. The `n` TXT record carries a base64-encoded `EndpointInfo`
//! protobuf; the placeholder must be replaced with the real encoding ported
//! from `leonboe1/QuickDrop`.

use anyhow::Result;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::sync::mpsc::Sender;

/// Google Quick Share mDNS service type.
pub const SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

#[derive(Debug, Clone)]
pub struct PeerDevice {
    pub name: String,
    pub addr: SocketAddr,
}

/// Starts advertising and browsing for Quick Share peers.
///
/// `endpoint_info_b64` should be the base64 `EndpointInfo` protobuf expected
/// in the `n` TXT record. The returned [`ServiceDaemon`] must be kept alive for
/// as long as discovery should run.
pub fn start_mdns(
    instance_name: &str,
    port: u16,
    endpoint_info_b64: &str,
    peer_tx: Sender<PeerDevice>,
) -> Result<ServiceDaemon> {
    let mdns = ServiceDaemon::new()?;

    let mut properties = HashMap::new();
    properties.insert("n".to_string(), endpoint_info_b64.to_string());

    let host_name = format!("{instance_name}.local.");
    let service_info = ServiceInfo::new(
        SERVICE_TYPE,
        instance_name,
        &host_name,
        "",
        port,
        Some(properties),
    )?
    .enable_addr_auto();

    let own_fullname = service_info.get_fullname().to_string();
    mdns.register(service_info)?;

    let receiver = mdns.browse(SERVICE_TYPE)?;
    std::thread::spawn(move || {
        while let Ok(event) = receiver.recv() {
            match event {
                ServiceEvent::ServiceResolved(info) => {
                    if info.get_fullname() == own_fullname {
                        continue; // Never report ourselves as a peer.
                    }

                    let Some(ip) = info.get_addresses().iter().next() else {
                        tracing::debug!(
                            "peer {} resolved without an address, skipping",
                            info.get_fullname()
                        );
                        continue;
                    };

                    let peer = PeerDevice {
                        name: info.get_fullname().to_string(),
                        addr: SocketAddr::new(*ip, info.get_port()),
                    };
                    tracing::info!("discovered peer: {} at {}", peer.name, peer.addr);
                    if peer_tx.blocking_send(peer).is_err() {
                        tracing::warn!("peer channel closed, mDNS browse stopping");
                        return;
                    }
                }
                ServiceEvent::ServiceRemoved(_, fullname) => {
                    tracing::info!("peer went away: {fullname}");
                    // Removal events carry no address; the coordinator keys
                    // peers by full name and can prune on this signal once
                    // a dedicated event type is added.
                }
                _ => {}
            }
        }
    });

    Ok(mdns)
}
