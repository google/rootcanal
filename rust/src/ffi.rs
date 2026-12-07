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

// TODO(b/290018030): Remove this and add proper safety comments.
#![allow(clippy::undocumented_unsafe_blocks)]

use pdl_runtime::Packet;
use std::convert::TryFrom;
use std::mem::ManuallyDrop;
use std::rc::Rc;
use std::slice;

use crate::llcp::manager::LinkLayer;
use crate::lmp::manager::LinkManager;
use crate::packets::{hci, llcp, lmp};

/// Link Manager callbacks
#[repr(C)]
#[derive(Clone)]
pub struct ControllerOps {
    user_pointer: *mut (),
    get_handle: unsafe extern "C" fn(user: *mut (), address: *const [u8; 6]) -> u16,
    get_address: unsafe extern "C" fn(user: *mut (), handle: u16, result: *mut [u8; 6]),
    get_extended_features: unsafe extern "C" fn(user: *mut (), features_page: u8) -> u64,
    get_event_mask: unsafe extern "C" fn(user: *mut ()) -> u64,
    get_event_mask_page_2: unsafe extern "C" fn(user: *mut ()) -> u64,
    get_le_features: unsafe extern "C" fn(user: *mut ()) -> u64,
    get_le_event_mask: unsafe extern "C" fn(user: *mut ()) -> u64,
    send_hci_event: unsafe extern "C" fn(user: *mut (), data: *const u8, len: usize),
    send_lmp_packet:
        unsafe extern "C" fn(user: *mut (), to: *const [u8; 6], data: *const u8, len: usize),
    send_llcp_packet: unsafe extern "C" fn(user: *mut (), handle: u16, data: *const u8, len: usize),
    // SAFETY:
    // - `user` must be exactly the value `ControllerOps::user_pointer`.
    // - `periodic_enabled` must be a valid non-null pointer to a `bool` value.
    get_advertiser_info: unsafe extern "C" fn(
        user: *mut (),
        advertising_handle: u8,
        periodic_enabled: *mut bool,
    ) -> bool,
    // SAFETY:
    // - `user` must be exactly the value `ControllerOps::user_pointer`.
    // - `num_bis`, `nse`, `iso_interval`, `bn`, `pto`, `irc`, `max_pdu`,
    //   `sdu_interval`, `max_sdu`, `phy`, `framing`, `encryption` must be
    //   valid non-null pointers for writes.
    get_sync_big_info: unsafe extern "C" fn(
        user: *mut (),
        sync_handle: u16,
        num_bis: *mut u8,
        nse: *mut u8,
        iso_interval: *mut u16,
        bn: *mut u8,
        pto: *mut u8,
        irc: *mut u8,
        max_pdu: *mut u16,
        sdu_interval: *mut u32,
        max_sdu: *mut u16,
        phy: *mut u8,
        framing: *mut u8,
        encryption: *mut u8,
    ) -> bool,
    // SAFETY:
    // - `user` must be exactly the value `ControllerOps::user_pointer`.
    // - `advertiser_address` and `advertising_sid` must be non-null, properly
    //   aligned, non-overlapping pointers valid for writes of `[u8; 6]` and
    //   `u8` respectively for the duration of the call.
    get_sync_advertiser: unsafe extern "C" fn(
        user: *mut (),
        sync_handle: u16,
        advertiser_address: *mut [u8; 6],
        advertising_sid: *mut u8,
    ) -> bool,
    // SAFETY:
    // - `user` must be exactly the value `ControllerOps::user_pointer`.
    send_big_terminate_ind: unsafe extern "C" fn(user: *mut (), advertising_handle: u8, reason: u8),
}

impl ControllerOps {
    pub(crate) fn send_big_terminate_ind(&self, advertising_handle: u8, reason: u8) {
        // SAFETY:
        // - `self.user_pointer` is the value provided when the callbacks are registered.
        //    The value is not manipulated in the rust module.
        // - `self.send_big_terminate_ind` is a valid function pointer
        //    enforced by requirements on ControllerOps.
        unsafe { (self.send_big_terminate_ind)(self.user_pointer, advertising_handle, reason) }
    }

    pub(crate) fn get_address(&self, handle: u16) -> Option<hci::Address> {
        let mut result = [0; 6];
        unsafe { (self.get_address)(self.user_pointer, handle, &mut result as *mut _) };
        let addr = hci::Address::from(&result);
        (addr != hci::EMPTY_ADDRESS).then_some(addr)
    }

    pub(crate) fn get_handle(&self, addr: hci::Address) -> u16 {
        let addr_bytes: [u8; 6] = addr.into();
        unsafe { (self.get_handle)(self.user_pointer, &addr_bytes as *const _) }
    }

    pub(crate) fn get_extended_features(&self, features_page: u8) -> u64 {
        unsafe { (self.get_extended_features)(self.user_pointer, features_page) }
    }

    pub(crate) fn get_event_mask(&self) -> u64 {
        // SAFETY: `self.user_pointer` is the value provided when the
        // callbacks are registered. The value is not manipulated in
        // the rust module. `self.get_event_mask` is a valid
        // function pointer enforced by requirements on ControllerOps.
        unsafe { (self.get_event_mask)(self.user_pointer) }
    }

    pub(crate) fn get_event_mask_page_2(&self) -> u64 {
        // SAFETY: `self.user_pointer` is the value provided when the
        // callbacks are registered. The value is not manipulated in
        // the rust module. `self.get_event_mask_page_2` is a valid
        // function pointer enforced by requirements on ControllerOps.
        unsafe { (self.get_event_mask_page_2)(self.user_pointer) }
    }

    pub(crate) fn get_le_features(&self) -> u64 {
        unsafe { (self.get_le_features)(self.user_pointer) }
    }

    #[allow(dead_code)]
    pub(crate) fn get_le_event_mask(&self) -> u64 {
        unsafe { (self.get_le_event_mask)(self.user_pointer) }
    }

    pub(crate) fn send_hci_event(&self, packet: &[u8]) {
        unsafe { (self.send_hci_event)(self.user_pointer, packet.as_ptr(), packet.len()) }
    }

    pub(crate) fn send_lmp_packet(&self, to: hci::Address, packet: &[u8]) {
        let to_bytes: [u8; 6] = to.into();
        unsafe {
            (self.send_lmp_packet)(
                self.user_pointer,
                &to_bytes as *const _,
                packet.as_ptr(),
                packet.len(),
            )
        }
    }

    pub(crate) fn send_llcp_packet(&self, handle: u16, packet: &[u8]) {
        unsafe { (self.send_llcp_packet)(self.user_pointer, handle, packet.as_ptr(), packet.len()) }
    }

    #[allow(dead_code)]
    pub(crate) fn get_advertiser_info(
        &self,
        advertising_handle: u8,
        periodic_enabled: &mut bool,
    ) -> bool {
        // # SAFETY
        // - `self.user_pointer` is the value provided when the callbacks are registered.
        //    The value is not manipulated in the rust module.
        // - `periodic_enabled` is a non null pointer valid for the scope of the function call.
        // - `self.get_advertiser_info` is a valid function pointer
        //    enforced by requirements on ControllerOps.
        unsafe {
            (self.get_advertiser_info)(self.user_pointer, advertising_handle, periodic_enabled)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn get_sync_big_info(
        &self,
        sync_handle: u16,
        num_bis: &mut u8,
        nse: &mut u8,
        iso_interval: &mut u16,
        bn: &mut u8,
        pto: &mut u8,
        irc: &mut u8,
        max_pdu: &mut u16,
        sdu_interval: &mut u32,
        max_sdu: &mut u16,
        phy: &mut u8,
        framing: &mut u8,
        encryption: &mut u8,
    ) -> bool {
        // SAFETY:
        // - `self.user_pointer` is the value provided when the callbacks are registered.
        //    The value is not manipulated in the rust module.
        // - `num_bis`, `nse`, `iso_interval`, `bn`, `pto`, `irc`, `max_pdu`,
        //   `sdu_interval`, `max_sdu`, `phy`, `framing`, `encryption` are
        //   valid references.
        // - `self.get_sync_big_info` is a valid function pointer
        //    enforced by requirements on ControllerOps.
        unsafe {
            (self.get_sync_big_info)(
                self.user_pointer,
                sync_handle,
                num_bis,
                nse,
                iso_interval,
                bn,
                pto,
                irc,
                max_pdu,
                sdu_interval,
                max_sdu,
                phy,
                framing,
                encryption,
            )
        }
    }

    /// Returns the advertising address and the advertising SID of
    /// the periodic advertising train `sync_handle`.
    pub(crate) fn get_sync_advertiser(&self, sync_handle: u16) -> Option<(hci::Address, u8)> {
        let mut advertiser_address = [0; 6];
        let mut advertising_sid = 0;
        // SAFETY:
        // - `self.user_pointer` is the unmodified `ControllerOps::user_pointer`
        //   provided when `ControllerOps` was constructed.
        // - `&mut advertiser_address` and `&mut advertising_sid` coerce to
        //   non-null, properly aligned, distinct stack pointers valid for
        //   writes for the duration of the call.
        // - `self.get_sync_advertiser` is a valid C callback pointer enforced
        //   by requirements on `ControllerOps`.
        let found = unsafe {
            (self.get_sync_advertiser)(
                self.user_pointer,
                sync_handle,
                &mut advertiser_address,
                &mut advertising_sid,
            )
        };
        found.then_some((hci::Address::from(&advertiser_address), advertising_sid))
    }
}

/// Create a new link manager instance
/// # Arguments
/// * `ops` - Function callbacks required by the link manager
#[unsafe(no_mangle)]
pub extern "C" fn link_manager_create(ops: ControllerOps) -> *const LinkManager {
    Rc::into_raw(Rc::new(LinkManager::new(ops)))
}

/// Register a new link with a peer inside the link manager
/// # Arguments
/// * `lm` - link manager pointer
/// * `peer` - peer address as array of 6 bytes
/// # Safety
/// - This should be called from the thread of creation
/// - `lm` must be a valid pointer
/// - `peer` must be valid for reads for 6 bytes
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_manager_add_link(
    lm: *const LinkManager,
    peer: *const [u8; 6],
) -> bool {
    let lm = ManuallyDrop::new(unsafe { Rc::from_raw(lm) });
    unsafe { lm.add_link(hci::Address::from(&*peer)).is_ok() }
}

/// Unregister a link with a peer inside the link manager
/// Returns true if successful
/// # Arguments
/// * `lm` - link manager pointer
/// * `peer` - peer address as array of 6 bytes
/// # Safety
/// - This should be called from the thread of creation
/// - `lm` must be a valid pointer
/// - `peer` must be valid for reads for 6 bytes
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_manager_remove_link(
    lm: *const LinkManager,
    peer: *const [u8; 6],
) -> bool {
    let lm = ManuallyDrop::new(unsafe { Rc::from_raw(lm) });
    unsafe { lm.remove_link(hci::Address::from(&*peer)).is_ok() }
}

/// Run the Link Manager procedures
/// # Arguments
/// * `lm` - link manager pointer
/// # Safety
/// - This should be called from the thread of creation
/// - `lm` must be a valid pointer
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_manager_tick(lm: *const LinkManager) {
    let lm = ManuallyDrop::new(unsafe { Rc::from_raw(lm) });
    lm.as_ref().tick();
}

/// Process an HCI packet with the link manager
/// Returns true if successful
/// # Arguments
/// * `lm` - link manager pointer
/// * `data` - HCI packet data
/// * `len` - HCI packet len
/// # Safety
/// - This should be called from the thread of creation
/// - `lm` must be a valid pointer
/// - `data` must be valid for reads of len `len`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_manager_ingest_hci(
    lm: *const LinkManager,
    data: *const u8,
    len: usize,
) -> bool {
    let lm = ManuallyDrop::new(unsafe { Rc::from_raw(lm) });
    let data = unsafe { slice::from_raw_parts(data, len) };

    if let Ok(packet) = hci::Command::decode_full(data) {
        lm.ingest_hci(packet).is_ok()
    } else {
        false
    }
}

/// Process an LMP packet from a peer with the link manager
/// Returns true if successful
/// # Arguments
/// * `lm` - link manager pointer
/// * `from` - Address of peer as array of 6 bytes
/// * `data` - HCI packet data
/// * `len` - HCI packet len
/// # Safety
/// - This should be called from the thread of creation
/// - `lm` must be a valid pointers
/// - `from` must be valid pointer for reads for 6 bytes
/// - `data` must be valid for reads of len `len`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_manager_ingest_lmp(
    lm: *const LinkManager,
    from: *const [u8; 6],
    data: *const u8,
    len: usize,
) -> bool {
    let lm = ManuallyDrop::new(unsafe { Rc::from_raw(lm) });
    let data = unsafe { slice::from_raw_parts(data, len) };

    if let Ok(packet) = lmp::LmpPacket::decode_full(data) {
        unsafe { lm.ingest_lmp(hci::Address::from(&*from), packet).is_ok() }
    } else {
        false
    }
}

/// Deallocate the link manager instance
/// # Arguments
/// * `lm` - link manager pointer
/// # Safety
/// - This should be called from the thread of creation
/// - `lm` must be a valid pointers and must not be reused afterwards
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_manager_destroy(lm: *const LinkManager) {
    unsafe {
        let _ = Rc::from_raw(lm);
    }
}

/// Create a new link manager instance
/// # Arguments
/// * `ops` - Function callbacks required by the link manager
#[unsafe(no_mangle)]
pub extern "C" fn link_layer_create(ops: ControllerOps) -> *const LinkLayer {
    Rc::into_raw(Rc::new(LinkLayer::new(ops)))
}

/// Register a new link with a peer inside the link layer
/// # Arguments
/// * `ll` - link layer pointer
/// * `handle` - connection handle for the link
/// * `peer_address` - peer address as array of 6 bytes
/// * `role` - connection role (peripheral or centrl) for the link
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointer
/// - `peer` must be valid for reads for 6 bytes
/// - `role` must be 0 (central) or 1 (peripheral)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_layer_add_link(
    ll: *const LinkLayer,
    handle: u16,
    peer_address: *const [u8; 6],
    role: u8,
) -> bool {
    let mut ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    let ll = Rc::get_mut(&mut ll).unwrap();
    let role = hci::Role::try_from(role).unwrap_or(hci::Role::Peripheral);
    unsafe {
        ll.add_link(handle, hci::Address::from(&*peer_address), role)
            .is_ok()
    }
}

/// Unregister a link with a peer inside the link layer
/// Returns true if successful
/// # Arguments
/// * `ll` - link layer pointer
/// * `peer` - peer address as array of 6 bytes
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointer
/// - `peer` must be valid for reads for 6 bytes
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_layer_remove_link(
    ll: *const LinkLayer,
    handle: u16,
    reason: u8,
) -> bool {
    let mut ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    let ll = Rc::get_mut(&mut ll).unwrap();
    ll.remove_link(handle, reason).is_ok()
}

/// Notify the link layer that a synchronized BIG has been lost
/// Returns true if successful
/// # Arguments
/// * `ll` - link layer pointer
/// * `advertiser_address` - Advertising address of the BIG as array of 6 bytes
/// * `advertising_sid` - Advertising SID of the BIG
/// * `reason` - disconnect/termination reason code
/// # Safety
/// The caller must ensure that:
/// - This function is called on the thread where `ll` was created, with no
///   concurrent or re-entrant borrows of `ll`.
/// - `ll` is a live pointer previously returned by `link_layer_create` and not
///   yet passed to `link_layer_destroy`.
/// - `advertiser_address` is non-null, valid for reads of 6 initialized bytes
///   for the duration of this call, and not concurrently mutated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_layer_big_sync_lost(
    ll: *const LinkLayer,
    advertiser_address: *const [u8; 6],
    advertising_sid: u8,
    reason: u8,
) -> bool {
    let mut ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    let ll = Rc::get_mut(&mut ll).unwrap();
    // SAFETY: By the caller `# Safety` contract, `advertiser_address` is
    // non-null, aligned (alignment of `[u8; 6]` is 1), initialized, and valid
    // for shared reads for the duration of this call.
    let advertiser_address = hci::Address::from(unsafe { &*advertiser_address });
    let error_code = hci::ErrorCode::try_from(reason).unwrap_or(hci::ErrorCode::ConnectionTimeout);
    ll.big_sync_lost(advertiser_address, advertising_sid, error_code)
        .is_ok()
}

/// Run the Link Manager procedures
/// # Arguments
/// * `ll` - link layer pointer
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointer
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_layer_tick(ll: *const LinkLayer) {
    let mut ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    let ll = Rc::get_mut(&mut ll).unwrap();
    ll.tick();
}

/// Process an HCI packet with the link layer
/// Returns true if successful
/// # Arguments
/// * `ll` - link layer pointer
/// * `data` - HCI packet data
/// * `len` - HCI packet len
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointer
/// - `data` must be valid for reads of len `len`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_layer_ingest_hci(
    ll: *const LinkLayer,
    data: *const u8,
    len: usize,
) -> bool {
    let mut ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    let ll = Rc::get_mut(&mut ll).unwrap();
    let data = unsafe { slice::from_raw_parts(data, len) };

    match hci::Command::decode_full(data) {
        Ok(packet) => ll.ingest_hci(packet).is_ok(),
        Err(err) => {
            println!("failed to decode LL HCI command: {}", err);
            false
        }
    }
}

/// Process an LLCP packet from a peer with the link layer
/// Returns true if successful
/// # Arguments
/// * `ll` - link layer pointer
/// * `handle` - ACL handle of the connection
/// * `data` - HCI packet data
/// * `len` - HCI packet len
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointers
/// - `data` must be valid for reads of len `len`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_layer_ingest_llcp(
    ll: *const LinkLayer,
    handle: u16,
    data: *const u8,
    len: usize,
) -> bool {
    let mut ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    let ll = Rc::get_mut(&mut ll).unwrap();
    let data = unsafe { slice::from_raw_parts(data, len) };

    if let Ok(packet) = llcp::LlcpPacket::decode_full(data) {
        ll.ingest_llcp(handle, packet).is_ok()
    } else {
        false
    }
}

/// Query the connection handle for a CIS established with
/// the input CIS and CIG identifiers.
/// Returns true if successful
/// # Arguments
/// * `ll` - link layer pointer
/// * `cig_id` - Identifier of the established Cig
/// * `cis_id` - Identifier of the established Cis
/// * `cis_connection_handle` - Returns the handle of the CIS if connected
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointers
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_layer_get_cis_connection_handle(
    ll: *const LinkLayer,
    cig_id: u8,
    cis_id: u8,
    cis_connection_handle: *mut u16,
) -> bool {
    let mut ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    let ll = Rc::get_mut(&mut ll).unwrap();
    ll.get_cis_connection_handle(cig_id, cis_id)
        .map(|handle| unsafe {
            *cis_connection_handle = handle;
        })
        .is_some()
}

/// Query the connection handle for a BIS of the synchronized BIG
/// identified by the input advertising address and advertising SID.
/// Returns true if successful
/// # Arguments
/// * `ll` - link layer pointer
/// * `advertiser_address` - Advertising address of the BIG as array of 6 bytes
/// * `advertising_sid` - Advertising SID of the BIG
/// * `bis_id` - Identifier of the synchronized BIS
/// * `bis_connection_handle` - Returns the handle of the BIS if synchronized
/// # Safety
/// The caller must ensure that:
/// - This function is called on the thread where `ll` was created, with no
///   concurrent or re-entrant borrows of `ll`.
/// - `ll` is a live pointer previously returned by `link_layer_create` and not
///   yet passed to `link_layer_destroy`.
/// - `advertiser_address` is non-null, valid for reads of 6 initialized bytes
///   for the duration of this call, and not concurrently mutated.
/// - `bis_connection_handle` is non-null, properly aligned for `u16`, does not
///   alias `ll` or `advertiser_address`, and is valid for writes for the
///   duration of this call.
#[no_mangle]
pub unsafe extern "C" fn link_layer_get_bis_connection_handle(
    ll: *const LinkLayer,
    advertiser_address: *const [u8; 6],
    advertising_sid: u8,
    bis_id: u8,
    bis_connection_handle: *mut u16,
) -> bool {
    let mut ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    let ll = Rc::get_mut(&mut ll).unwrap();
    // SAFETY: By the caller `# Safety` contract, `advertiser_address` is
    // non-null, aligned (alignment of `[u8; 6]` is 1), initialized, and valid
    // for shared reads for the duration of this call.
    let advertiser_address = hci::Address::from(unsafe { &*advertiser_address });
    ll.get_bis_connection_handle(advertiser_address, advertising_sid, bis_id)
        // SAFETY: By the caller `# Safety` contract, `bis_connection_handle`
        // is non-null, aligned for `u16`, non-aliasing, and valid for writes
        // for the duration of this call.
        .map(|handle| unsafe {
            *bis_connection_handle = handle;
        })
        .is_some()
}

/// Query the BIG configuration for a BIG established with
/// the input advertising handle.
/// Returns true if successful
/// # Arguments
/// * `ll` - link layer pointer
/// * `advertising_handle` - Advertising handle
/// * `num_bis` - Returns the number of BIS
/// * `nse` - Returns the number of subevents
/// * `iso_interval` - Returns the ISO interval
/// * `bn` - Returns the burst number
/// * `pto` - Returns the pre-transmission offset
/// * `irc` - Returns the immediate repetition count
/// * `max_pdu` - Returns the maximum PDU size
/// * `sdu_interval` - Returns the SDU interval
/// * `max_sdu` - Returns the maximum SDU size
/// * `phy` - Returns the PHY
/// * `framing` - Returns the framing
/// * `encryption` - Returns the encryption
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointer
#[no_mangle]
pub unsafe extern "C" fn link_layer_get_big_info(
    ll: *const LinkLayer,
    advertising_handle: u8,
    num_bis: *mut u8,
    nse: *mut u8,
    iso_interval: *mut u16,
    bn: *mut u8,
    pto: *mut u8,
    irc: *mut u8,
    max_pdu: *mut u16,
    sdu_interval: *mut u32,
    max_sdu: *mut u16,
    phy: *mut u8,
    framing: *mut u8,
    encryption: *mut u8,
) -> bool {
    let ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    ll.get_big_info(advertising_handle)
        .map(|big| unsafe {
            *num_bis = big.num_bis;
            *nse = big.nse;
            *iso_interval = big.iso_interval;
            *bn = big.bn;
            *pto = big.pto;
            *irc = big.irc;
            *max_pdu = big.max_pdu;
            *sdu_interval = big.sdu_interval;
            *max_sdu = big.max_sdu;
            *phy = big.phy;
            *framing = big.framing;
            *encryption = big.encryption as u8;
        })
        .is_some()
}

/// Query the CIS and CIG identifiers for a CIS established with
/// the input CIS connection handle.
/// Returns true if successful
/// # Arguments
/// * `ll` - link layer pointer
/// * `cis_connection_handle` - CIS connection handle
/// * `cig_id` - Returns the CIG identifier
/// * `cis_id` - Returns the CIS identifier
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointers
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_layer_get_cis_information(
    ll: *const LinkLayer,
    cis_connection_handle: u16,
    acl_connection_handle: *mut u16,
    cig_id: *mut u8,
    cis_id: *mut u8,
    max_sdu_tx: *mut u16,
) -> bool {
    let mut ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    let ll = Rc::get_mut(&mut ll).unwrap();
    ll.get_cis(cis_connection_handle)
        .map(|cis| {
            if let Some(handle) = cis.acl_connection_handle {
                unsafe {
                    *acl_connection_handle = handle;
                }
            }
            unsafe {
                *cig_id = cis.cig_id;
                *cis_id = cis.cis_id;
                *max_sdu_tx = cis.max_sdu_tx().unwrap_or(0);
            }
        })
        .is_some()
}

/// Query the BIS and BIG identifiers for a BIS established with
/// the input BIS connection handle.
/// Returns true if successful
/// # Arguments
/// * `ll` - link layer pointer
/// * `bis_connection_handle` - BIS connection handle
/// * `big_id` - Returns the BIG identifier
/// * `bis_id` - Returns the BIS identifier
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointer
/// - `big_id` must be a valid pointer
/// - `bis_id` must be a valid pointer
/// - `advertising_handle` must be a valid pointer
/// - `max_sdu_tx` must be a valid pointer
#[no_mangle]
pub unsafe extern "C" fn link_layer_get_bis_information(
    ll: *const LinkLayer,
    bis_connection_handle: u16,
    big_id: *mut u8,
    bis_id: *mut u8,
    advertising_handle: *mut u8,
    max_sdu_tx: *mut u16,
) -> bool {
    let ll = ManuallyDrop::new(unsafe { Rc::from_raw(ll) });
    ll.get_bis(bis_connection_handle)
        .map(|bis| unsafe {
            *big_id = bis.big_handle;
            *bis_id = bis.bis_id;
            *advertising_handle = bis.advertising_handle;
            *max_sdu_tx = bis.max_sdu;
        })
        .is_some()
}

/// Deallocate the link layer instance
/// # Arguments
/// * `ll` - link layer pointer
/// # Safety
/// - This should be called from the thread of creation
/// - `ll` must be a valid pointers and must not be reused afterwards
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link_layer_destroy(ll: *const LinkLayer) {
    unsafe {
        let _ = Rc::from_raw(ll);
    }
}
