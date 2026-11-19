// Copyright 2023 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::ffi;
use crate::llcp::iso;
use crate::packets::{hci, llcp};
use pdl_runtime::Packet;
use std::collections::HashMap;
use std::convert::{TryFrom, TryInto};
use thiserror::Error;

const MIN_DATA_OCTETS: u16 = 27;
const MIN_DATA_TIME: u16 = 328;

/// Connection parameters maintained for an LE-ACL link (Rust counterpart of
/// `LeAclConnectionParameters` in C++; currently tracks data length parameters
/// from Vol 6, Part B § 4.5.10).
#[derive(Clone, Copy)]
struct ConnectionParameters {
    /// The maximum number of octets in the Payload field that the local device
    /// will send to the remote device.
    conn_max_tx_octets: u16,
    /// The maximum number of octets in the Payload field that the local device
    /// is able to receive from the remote device.
    conn_max_rx_octets: u16,
    /// The maximum number of octets in the Payload field that the remote device
    /// will send to the local device.
    conn_remote_max_tx_octets: u16,
    /// The maximum number of octets in the Payload field that the remote device
    /// is able to receive from the local device.
    conn_remote_max_rx_octets: u16,
    /// The maximum number of microseconds that the local device will take to
    /// transmit a packet to the remote device.
    conn_max_tx_time: u16,
    /// The maximum number of microseconds that the local device can take to
    /// receive a packet from the remote device.
    conn_max_rx_time: u16,
    /// The maximum number of microseconds that the remote device will take to
    /// transmit a packet to the local device.
    conn_remote_max_tx_time: u16,
    /// The maximum number of microseconds that the remote device can take to
    /// receive a packet from the local device.
    conn_remote_max_rx_time: u16,
    /// The lesser of connMaxTxOctets and connRemoteMaxRxOctets.
    conn_effective_max_tx_octets: u16,
    /// The lesser of connMaxTxTime and connRemoteMaxRxTime (uncoded).
    conn_effective_max_tx_time: u16,
    /// The lesser of connMaxRxOctets and connRemoteMaxTxOctets.
    conn_effective_max_rx_octets: u16,
    /// The lesser of connMaxRxTime and connRemoteMaxTxTime (uncoded).
    conn_effective_max_rx_time: u16,
}

impl ConnectionParameters {
    fn new(
        conn_max_tx_octets: u16,
        conn_max_tx_time: u16,
        conn_max_rx_octets: u16,
        conn_max_rx_time: u16,
    ) -> Self {
        ConnectionParameters {
            conn_max_tx_octets,
            conn_max_rx_octets,
            conn_remote_max_tx_octets: MIN_DATA_OCTETS,
            conn_remote_max_rx_octets: MIN_DATA_OCTETS,
            conn_max_tx_time,
            conn_max_rx_time,
            conn_remote_max_tx_time: MIN_DATA_TIME,
            conn_remote_max_rx_time: MIN_DATA_TIME,
            conn_effective_max_tx_octets: MIN_DATA_OCTETS,
            conn_effective_max_tx_time: MIN_DATA_TIME,
            conn_effective_max_rx_octets: MIN_DATA_OCTETS,
            conn_effective_max_rx_time: MIN_DATA_TIME,
        }
    }

    // "The Controller shall notify its Host if any of the parameters
    // connEffectiveMaxTxOctets, connEffectiveMaxRxOctets, connEffectiveMaxTxTime,
    // or connEffectiveMaxRxTime have changed." (Vol 6, Part B § 4.5.10)
    //
    // Defensive clamp: out-of-spec peer values below 27 octets / 328 us are
    // clamped to the § 4.5.10 minimum. Effective times currently model
    // uncoded PHYs only (the LE Coded PHY 2704 us floor is not modeled yet).
    fn update_effective_data_length(
        &mut self,
        remote_max_rx_octets: u16,
        remote_max_rx_time: u16,
        remote_max_tx_octets: u16,
        remote_max_tx_time: u16,
    ) -> bool {
        self.conn_remote_max_rx_octets = remote_max_rx_octets;
        self.conn_remote_max_rx_time = remote_max_rx_time;
        self.conn_remote_max_tx_octets = remote_max_tx_octets;
        self.conn_remote_max_tx_time = remote_max_tx_time;

        let new_tx_octets = self
            .conn_max_tx_octets
            .min(self.conn_remote_max_rx_octets)
            .max(MIN_DATA_OCTETS);
        let new_tx_time = self
            .conn_max_tx_time
            .min(self.conn_remote_max_rx_time)
            .max(MIN_DATA_TIME);
        let new_rx_octets = self
            .conn_max_rx_octets
            .min(self.conn_remote_max_tx_octets)
            .max(MIN_DATA_OCTETS);
        let new_rx_time = self
            .conn_max_rx_time
            .min(self.conn_remote_max_tx_time)
            .max(MIN_DATA_TIME);

        let changed = (new_tx_octets, new_tx_time, new_rx_octets, new_rx_time)
            != (
                self.conn_effective_max_tx_octets,
                self.conn_effective_max_tx_time,
                self.conn_effective_max_rx_octets,
                self.conn_effective_max_rx_time,
            );
        self.conn_effective_max_tx_octets = new_tx_octets;
        self.conn_effective_max_tx_time = new_tx_time;
        self.conn_effective_max_rx_octets = new_rx_octets;
        self.conn_effective_max_rx_time = new_rx_time;
        changed
    }
}

struct Link {
    acl_connection_handle: u16,
    role: hci::Role,
    parameters: ConnectionParameters,
}

pub struct LinkLayer {
    ops: ffi::ControllerOps,
    links: HashMap<u16, Link>,
    iso: iso::IsoManager,
    // Default values for connMaxTxOctets and connMaxTxTime on new connections
    // (Vol 6, Part B § 4.5.10).
    conn_initial_max_tx_octets: u16,
    conn_initial_max_tx_time: u16,
}

#[derive(Error, Debug)]
pub enum LinkLayerError {
    #[error("Unknown peer")]
    UnknownPeer,
    #[error("Unknown BIG")]
    UnknownBig,
    #[error("Link already exists")]
    LinkAlreadyExists,
    #[error("Unhandled HCI packet")]
    UnhandledHciPacket,
    #[error("Invalid HCI packet")]
    InvalidHciPacket,
    #[error("Invalid LLCP packet")]
    InvalidLlcpPacket,
}

impl LinkLayer {
    pub fn new(ops: ffi::ControllerOps) -> LinkLayer {
        let iso = iso::IsoManager::new(ops.clone());
        LinkLayer {
            ops,
            links: HashMap::new(),
            iso,
            conn_initial_max_tx_octets: MIN_DATA_OCTETS,
            conn_initial_max_tx_time: MIN_DATA_TIME,
        }
    }

    // Vol 6, Part B § 4.5.10: valid ranges for data PDU length parameters.
    fn supported_max_octets(&self) -> u16 {
        let le_features = self.ops.get_le_features();
        if (le_features & hci::LLFeaturesBits::LeDataPacketLengthExtension as u64) != 0 {
            251
        } else {
            MIN_DATA_OCTETS
        }
    }

    // Vol 6, Part B § 4.5.10: valid ranges for data PDU length parameters.
    // Peer non-Coded-PHY 2128 us cap (Vol 6, Part B § 5.1.9) is not modeled.
    fn supported_max_time(&self) -> u16 {
        let le_features = self.ops.get_le_features();
        let coded_phy = (le_features & hci::LLFeaturesBits::LeCodedPhy as u64) != 0;
        if (le_features & hci::LLFeaturesBits::LeDataPacketLengthExtension as u64) != 0 {
            if coded_phy {
                17040
            } else {
                2120
            }
        } else if coded_phy {
            2704
        } else {
            MIN_DATA_TIME
        }
    }

    fn send_hci_event<E: TryInto<hci::Event> + Packet>(&self, event: E) {
        self.ops.send_hci_event(&event.encode_to_vec().unwrap());
    }

    fn send_llcp_packet<P: TryInto<llcp::LlcpPacket> + Packet>(
        &self,
        acl_connection_handle: u16,
        pdu: P,
    ) {
        self.ops
            .send_llcp_packet(acl_connection_handle, &pdu.encode_to_vec().unwrap());
    }

    fn is_le_event_unmasked(&self, subevent_code: hci::SubeventCode) -> bool {
        // Only checks the LE Event Mask; the LE Meta bit of Set Event Mask is
        // not checked (LE ControllerOps only wires get_le_event_mask).
        let bit = u8::from(subevent_code) - 1;
        (self.ops.get_le_event_mask() & (1 << bit)) != 0
    }

    fn send_le_data_length_change_event(
        &self,
        acl_connection_handle: u16,
        parameters: &ConnectionParameters,
    ) {
        // Vol 4, Part E § 7.7.65.7: notify Host only if the subevent is unmasked.
        if self.is_le_event_unmasked(hci::SubeventCode::LeDataLengthChange) {
            self.send_hci_event(hci::LeDataLengthChange {
                connection_handle: acl_connection_handle,
                max_tx_octets: parameters.conn_effective_max_tx_octets,
                max_tx_time: parameters.conn_effective_max_tx_time,
                max_rx_octets: parameters.conn_effective_max_rx_octets,
                max_rx_time: parameters.conn_effective_max_rx_time,
            });
        }
    }

    pub fn add_link(
        &mut self,
        acl_connection_handle: u16,
        _peer_address: hci::Address,
        role: hci::Role,
    ) -> Result<(), LinkLayerError> {
        if self.links.contains_key(&acl_connection_handle) {
            return Err(LinkLayerError::LinkAlreadyExists);
        }

        // Vol 6, Part B § 4.5.10:
        // "connMaxTxOctets shall be set to connInitialMaxTxOctets and connMaxRxOctets shall
        // be chosen by the Controller. If either value is not 27 then the Controller should
        // initiate the Data Length Update procedure (Section 5.1.9) at the earliest
        // practical opportunity."
        // "The Controller may use smaller or larger values for connInitialMaxTxOctets and
        // connInitialMaxTxTime based on local information." (Vol 4, Part E § 7.8.35)
        // Auto-initiating DLU on connect ("should"), Coded-PHY 2704 us floor, and
        // PHY-update recalculation are not modeled; effective limits start at 27 / 328 us.
        let supported_max_octets = self.supported_max_octets();
        let supported_max_time = self.supported_max_time();
        self.links.insert(
            acl_connection_handle,
            Link {
                acl_connection_handle,
                role,
                parameters: ConnectionParameters::new(
                    self.conn_initial_max_tx_octets.min(supported_max_octets),
                    self.conn_initial_max_tx_time.min(supported_max_time),
                    supported_max_octets,
                    supported_max_time,
                ),
            },
        );
        self.iso.add_acl_connection(acl_connection_handle, role);
        Ok(())
    }

    pub fn remove_link(
        &mut self,
        acl_connection_handle: u16,
        reason: u8,
    ) -> Result<(), LinkLayerError> {
        if self.links.remove(&acl_connection_handle).is_none() {
            return Err(LinkLayerError::UnknownPeer);
        }

        let reason = hci::ErrorCode::try_from(reason)
            .unwrap_or(hci::ErrorCode::RemoteUserTerminatedConnection);
        self.iso
            .remove_acl_connection(acl_connection_handle, reason);
        Ok(())
    }

    pub fn big_sync_lost(
        &mut self,
        advertiser_address: hci::Address,
        advertising_sid: u8,
        reason: hci::ErrorCode,
    ) -> Result<(), LinkLayerError> {
        self.iso
            .big_sync_lost(advertiser_address, advertising_sid, reason)
            .ok_or(LinkLayerError::UnknownBig)
    }

    pub fn tick(&mut self) {}

    // HCI LE Read Suggested Default Data Length (Vol 4, Part E § 7.8.34).
    fn hci_le_read_suggested_default_data_length(
        &self,
        _packet: hci::LeReadSuggestedDefaultDataLength,
    ) {
        self.send_hci_event(hci::LeReadSuggestedDefaultDataLengthComplete {
            num_hci_command_packets: 1,
            status: hci::ErrorCode::Success,
            tx_octets: self.conn_initial_max_tx_octets,
            tx_time: self.conn_initial_max_tx_time,
        });
    }

    // HCI LE Write Suggested Default Data Length (Vol 4, Part E § 7.8.35).
    fn hci_le_write_suggested_default_data_length(
        &mut self,
        packet: hci::LeWriteSuggestedDefaultDataLength,
    ) {
        let tx_octets = packet.tx_octets();
        let tx_time = packet.tx_time();
        let command_complete = |this: &Self, status: hci::ErrorCode| {
            this.send_hci_event(hci::LeWriteSuggestedDefaultDataLengthComplete {
                num_hci_command_packets: 1,
                status,
            });
        };

        // Note: no documented status code for this case.
        if !(0x001b..=0x00fb).contains(&tx_octets) {
            println!(
                "invalid Suggested_Max_TX_Octets parameter value: 0x{:x} \
                 is not in the range 0x001b .. 0x00fb",
                tx_octets
            );
            command_complete(self, hci::ErrorCode::InvalidHciCommandParameters);
            return;
        }

        // Note: no documented status code for this case.
        if !(0x0148..=0x4290).contains(&tx_time) {
            println!(
                "invalid Suggested_Max_TX_Time parameter value: 0x{:x} \
                 is not in the range 0x0148 .. 0x4290",
                tx_time
            );
            command_complete(self, hci::ErrorCode::InvalidHciCommandParameters);
            return;
        }

        self.conn_initial_max_tx_octets = tx_octets;
        self.conn_initial_max_tx_time = tx_time;
        command_complete(self, hci::ErrorCode::Success);
    }

    // HCI LE Read Maximum Data Length (Vol 4, Part E § 7.8.46).
    fn hci_le_read_maximum_data_length(&self, _packet: hci::LeReadMaximumDataLength) {
        let supported_max_octets = self.supported_max_octets();
        let supported_max_time = self.supported_max_time();
        self.send_hci_event(hci::LeReadMaximumDataLengthComplete {
            num_hci_command_packets: 1,
            status: hci::ErrorCode::Success,
            le_maximum_data_length: hci::LeMaximumDataLength {
                supported_max_tx_octets: supported_max_octets,
                supported_max_tx_time: supported_max_time,
                supported_max_rx_octets: supported_max_octets,
                supported_max_rx_time: supported_max_time,
            },
        });
    }

    // HCI LE Set Data Length (Vol 4, Part E § 7.8.33).
    fn hci_le_set_data_length(&mut self, packet: hci::LeSetDataLength) {
        let connection_handle = packet.connection_handle();
        let tx_octets = packet.tx_octets();
        let tx_time = packet.tx_time();
        let supported_max_octets = self.supported_max_octets();
        let supported_max_time = self.supported_max_time();

        let command_complete = |this: &Self, status: hci::ErrorCode| {
            this.send_hci_event(hci::LeSetDataLengthComplete {
                num_hci_command_packets: 1,
                status,
                connection_handle,
            });
        };

        // Note: no documented status code for this case.
        if !self.links.contains_key(&connection_handle) {
            println!("unknown or invalid connection handle 0x{:x}", connection_handle);
            command_complete(self, hci::ErrorCode::UnknownConnection);
            return;
        }

        // Note: no documented status code for this case.
        if !(0x001b..=0x00fb).contains(&tx_octets) {
            println!(
                "invalid TX_Octets parameter value: 0x{:x} is not in the range 0x001b .. 0x00fb",
                tx_octets
            );
            command_complete(self, hci::ErrorCode::InvalidHciCommandParameters);
            return;
        }

        // Note: no documented status code for this case.
        if !(0x0148..=0x4290).contains(&tx_time) {
            println!(
                "invalid TX_Time parameter value: 0x{:x} is not in the range 0x0148 .. 0x4290",
                tx_time
            );
            command_complete(self, hci::ErrorCode::InvalidHciCommandParameters);
            return;
        }

        let link = self.links.get_mut(&connection_handle).unwrap();

        // "The Controller may use smaller or larger values based on local
        // information." (Vol 4, Part E § 7.8.33)
        link.parameters.conn_max_tx_octets = tx_octets.min(supported_max_octets);
        link.parameters.conn_max_tx_time = tx_time.min(supported_max_time);
        let parameters = link.parameters;

        command_complete(self, hci::ErrorCode::Success);

        self.send_llcp_packet(
            connection_handle,
            llcp::LengthReq {
                max_rx_octets: parameters.conn_max_rx_octets,
                max_rx_time: parameters.conn_max_rx_time,
                max_tx_octets: parameters.conn_max_tx_octets,
                max_tx_time: parameters.conn_max_tx_time,
            },
        );
    }

    // Respond to peer-initiated LL_LENGTH_REQ with LL_LENGTH_RSP (Vol 6, Part B § 5.1.9).
    fn ll_length_req(&mut self, acl_connection_handle: u16, packet: llcp::LengthReq) {
        let Some(link) = self.links.get_mut(&acl_connection_handle) else {
            println!("unknown or invalid connection handle 0x{:x}", acl_connection_handle);
            return;
        };

        let changed = link.parameters.update_effective_data_length(
            packet.max_rx_octets(),
            packet.max_rx_time(),
            packet.max_tx_octets(),
            packet.max_tx_time(),
        );
        let parameters = link.parameters;

        self.send_llcp_packet(
            acl_connection_handle,
            llcp::LengthRsp {
                max_rx_octets: parameters.conn_max_rx_octets,
                max_rx_time: parameters.conn_max_rx_time,
                max_tx_octets: parameters.conn_max_tx_octets,
                max_tx_time: parameters.conn_max_tx_time,
            },
        );

        if changed {
            self.send_le_data_length_change_event(acl_connection_handle, &parameters);
        }
    }

    // Handle peer's LL_LENGTH_RSP completing local Data Length Update (Vol 6, Part B § 5.1.9).
    fn ll_length_rsp(&mut self, acl_connection_handle: u16, packet: llcp::LengthRsp) {
        let Some(link) = self.links.get_mut(&acl_connection_handle) else {
            println!("unknown or invalid connection handle 0x{:x}", acl_connection_handle);
            return;
        };

        if link.parameters.update_effective_data_length(
            packet.max_rx_octets(),
            packet.max_rx_time(),
            packet.max_tx_octets(),
            packet.max_tx_time(),
        ) {
            let parameters = link.parameters;
            self.send_le_data_length_change_event(acl_connection_handle, &parameters);
        }
    }

    pub fn ingest_hci(&mut self, packet: hci::Command) -> Result<(), LinkLayerError> {
        use hci::CommandChild::*;
        match packet.specialize() {
            Ok(Disconnect(packet)) => self.iso.hci_disconnect(packet),
            Ok(LeReadSuggestedDefaultDataLength(packet)) => {
                self.hci_le_read_suggested_default_data_length(packet)
            }
            Ok(LeWriteSuggestedDefaultDataLength(packet)) => {
                self.hci_le_write_suggested_default_data_length(packet)
            }
            Ok(LeSetDataLength(packet)) => self.hci_le_set_data_length(packet),
            Ok(LeReadMaximumDataLength(packet)) => self.hci_le_read_maximum_data_length(packet),
            Ok(LeSetCigParameters(packet)) => self.iso.hci_le_set_cig_parameters(packet),
            Ok(LeSetCigParametersTest(packet)) => self.iso.hci_le_set_cig_parameters_test(packet),
            Ok(LeCreateCis(packet)) => self.iso.hci_le_create_cis(packet),
            Ok(LeRemoveCig(packet)) => self.iso.hci_le_remove_cig(packet),
            Ok(LeAcceptCisRequest(packet)) => self.iso.hci_le_accept_cis_request(packet),
            Ok(LeRejectCisRequest(packet)) => self.iso.hci_le_reject_cis_request(packet),
            Ok(LeSetupIsoDataPath(packet)) => self.iso.hci_le_setup_iso_data_path(packet),
            Ok(LeRemoveIsoDataPath(packet)) => self.iso.hci_le_remove_iso_data_path(packet),
            Ok(LeCreateBig(packet)) => self.iso.hci_le_create_big(packet),
            Ok(LeCreateBigTest(packet)) => self.iso.hci_le_create_big_test(packet),
            Ok(LeTerminateBig(packet)) => self.iso.hci_le_terminate_big(packet),
            Ok(LeBigCreateSync(packet)) => self.iso.hci_le_big_create_sync(packet),
            Ok(LeBigTerminateSync(packet)) => self.iso.hci_le_big_terminate_sync(packet),
            _ => {
                println!("Unhandled LL HCI command {:?}", packet.op_code);
                Err(LinkLayerError::UnhandledHciPacket)?
            }
        };
        Ok(())
    }

    pub fn ingest_llcp(
        &mut self,
        acl_connection_handle: u16,
        packet: llcp::LlcpPacket,
    ) -> Result<(), LinkLayerError> {
        use llcp::LlcpPacketChild::*;
        match packet.specialize() {
            Ok(RejectExtInd(packet)) => match llcp::Opcode::try_from(packet.reject_opcode()) {
                Ok(llcp::Opcode::LlCisReq) => {
                    self.iso.ll_reject_ext_ind(acl_connection_handle, packet)
                }
                _ => unreachable!(),
            },
            Ok(LengthReq(packet)) => self.ll_length_req(acl_connection_handle, packet),
            Ok(LengthRsp(packet)) => self.ll_length_rsp(acl_connection_handle, packet),
            Ok(CisReq(packet)) => self.iso.ll_cis_req(acl_connection_handle, packet),
            Ok(CisRsp(packet)) => self.iso.ll_cis_rsp(acl_connection_handle, packet),
            Ok(CisInd(packet)) => self.iso.ll_cis_ind(acl_connection_handle, packet),
            Ok(CisTerminateInd(packet)) => {
                self.iso.ll_cis_terminate_ind(acl_connection_handle, packet)
            }
            _ => unimplemented!(),
        }
        Ok(())
    }

    pub fn get_cis_connection_handle(&self, cig_id: u8, cis_id: u8) -> Option<u16> {
        self.iso
            .get_cis_connection_handle(|cis| cis.cig_id == cig_id && cis.cis_id == cis_id)
    }

    pub fn get_bis_connection_handle(
        &self,
        advertiser_address: hci::Address,
        advertising_sid: u8,
        bis_id: u8,
    ) -> Option<u16> {
        self.iso
            .get_synchronized_bis_connection_handle(advertiser_address, advertising_sid, bis_id)
    }

    pub fn get_cis(&self, cis_connection_handle: u16) -> Option<&iso::Cis> {
        self.iso.get_cis(cis_connection_handle)
    }

    pub fn get_bis(&self, bis_connection_handle: u16) -> Option<&iso::Bis> {
        self.iso.get_bis(bis_connection_handle)
    }

    pub fn get_big_info(&self, advertising_handle: u8) -> Option<&iso::BigConfig> {
        self.iso.get_big_info(advertising_handle)
    }
}
