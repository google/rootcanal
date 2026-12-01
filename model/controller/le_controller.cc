/*
 * Copyright 2017 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "model/controller/le_controller.h"

#include <packet_runtime.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <numbers>
#include <optional>
#include <utility>
#include <vector>

#include "crypto/crypto.h"
#include "hci/address.h"
#include "hci/address_with_type.h"
#include "log.h"
#include "model/controller/acl_connection.h"
#include "model/controller/acl_connection_handler.h"
#include "model/controller/controller_properties.h"
#include "model/controller/le_acl_connection.h"
#include "model/controller/le_advertiser.h"
#include "model/controller/sco_connection.h"
#include "packets/hci_packets.h"
#include "packets/link_layer_packets.h"
#include "phy.h"
#include "rust/include/rootcanal_rs.h"

using namespace std::chrono;
using bluetooth::hci::Address;
using bluetooth::hci::AddressType;
using bluetooth::hci::AddressWithType;
using bluetooth::hci::LLFeaturesBits;
using bluetooth::hci::SubeventCode;

using namespace model::packets;
using namespace std::literals;

using TaskId = rootcanal::LeController::TaskId;

namespace rootcanal {

constexpr milliseconds kScanRequestTimeout(200);
constexpr milliseconds kNoDelayMs(0);

const Address& LeController::GetAddress() const { return address_; }

namespace {
// Maximum length of the advertising data or scan response data
// of legacy advertising PDUs (Vol 6, Part B § 2.3.1).
constexpr size_t kMaxLegacyAdvertisingDataLength = 31;

model::packets::LlCsCapabilitiesReqBuilder CreateCsCapabilitiesRequest(
        const ControllerProperties& properties, const LeAclConnection& connection) {
  return model::packets::LlCsCapabilitiesReqBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          properties.cs_local_supported_capabilities.modes_supported,
          properties.cs_local_supported_capabilities.rtt_capability,
          properties.cs_local_supported_capabilities.rtt_aa_only_n,
          properties.cs_local_supported_capabilities.rtt_sounding_n,
          properties.cs_local_supported_capabilities.rtt_random_sequence_n,
          properties.cs_local_supported_capabilities.nadm_sounding_capability,
          properties.cs_local_supported_capabilities.nadm_random_capability,
          properties.cs_local_supported_capabilities.cs_sync_phys_supported,
          properties.cs_local_supported_capabilities.num_antennae_supported,
          properties.cs_local_supported_capabilities.max_antenna_paths_supported,
          properties.cs_local_supported_capabilities.roles_supported, 0 /* no fae */,
          0 /* channel_selection_3c */, 0 /* sounding_pct_estimate */,
          properties.cs_local_supported_capabilities.num_config_supported,
          properties.cs_local_supported_capabilities.max_consecutive_procedures_supported,
          properties.cs_local_supported_capabilities.t_sw_time_supported,
          properties.cs_local_supported_capabilities.t_ip1_times_supported,
          properties.cs_local_supported_capabilities.t_ip2_times_supported,
          properties.cs_local_supported_capabilities.t_fcs_times_supported,
          properties.cs_local_supported_capabilities.t_pm_times_supported,
          properties.cs_local_supported_capabilities.tx_snr_capability);
}

model::packets::LlCsCapabilitiesRspBuilder CreateCsCapabilitiesResponse(
        const ControllerProperties& properties, const LeAclConnection& connection,
        ErrorCode status) {
  return model::packets::LlCsCapabilitiesRspBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          static_cast<uint8_t>(status), properties.cs_local_supported_capabilities.modes_supported,
          properties.cs_local_supported_capabilities.rtt_capability,
          properties.cs_local_supported_capabilities.rtt_aa_only_n,
          properties.cs_local_supported_capabilities.rtt_sounding_n,
          properties.cs_local_supported_capabilities.rtt_random_sequence_n,
          properties.cs_local_supported_capabilities.nadm_sounding_capability,
          properties.cs_local_supported_capabilities.nadm_random_capability,
          properties.cs_local_supported_capabilities.cs_sync_phys_supported,
          properties.cs_local_supported_capabilities.num_antennae_supported,
          properties.cs_local_supported_capabilities.max_antenna_paths_supported,
          properties.cs_local_supported_capabilities.roles_supported, 0 /* no fae */,
          0 /* channel_selection_3c */, 0 /* sounding_pct_estimate */,
          properties.cs_local_supported_capabilities.num_config_supported,
          properties.cs_local_supported_capabilities.max_consecutive_procedures_supported,
          properties.cs_local_supported_capabilities.t_sw_time_supported,
          properties.cs_local_supported_capabilities.t_ip1_times_supported,
          properties.cs_local_supported_capabilities.t_ip2_times_supported,
          properties.cs_local_supported_capabilities.t_fcs_times_supported,
          properties.cs_local_supported_capabilities.t_pm_times_supported,
          properties.cs_local_supported_capabilities.tx_snr_capability);
}
}  // namespace

AddressWithType PeerDeviceAddress(Address address, PeerAddressType peer_address_type) {
  switch (peer_address_type) {
    case PeerAddressType::PUBLIC_DEVICE_OR_IDENTITY_ADDRESS:
      return AddressWithType(address, AddressType::PUBLIC_DEVICE_ADDRESS);
    case PeerAddressType::RANDOM_DEVICE_OR_IDENTITY_ADDRESS:
      return AddressWithType(address, AddressType::RANDOM_DEVICE_ADDRESS);
  }
}

AddressWithType PeerIdentityAddress(Address address, PeerAddressType peer_address_type) {
  switch (peer_address_type) {
    case PeerAddressType::PUBLIC_DEVICE_OR_IDENTITY_ADDRESS:
      return AddressWithType(address, AddressType::PUBLIC_IDENTITY_ADDRESS);
    case PeerAddressType::RANDOM_DEVICE_OR_IDENTITY_ADDRESS:
      return AddressWithType(address, AddressType::RANDOM_IDENTITY_ADDRESS);
  }
}

bool LeController::IsEventUnmasked(EventCode event) const {
  uint8_t evt = static_cast<uint8_t>(event);

  if (evt <= 64) {
    uint64_t bit = UINT64_C(1) << (evt - 1);
    return (event_mask_ & bit) != 0;
  } else {
    evt -= 64;
    uint64_t bit = UINT64_C(1) << (evt - 1);
    return (event_mask_page_2_ & bit) != 0;
  }
}

bool LeController::IsLeEventUnmasked(SubeventCode subevent) const {
  uint64_t bit = UINT64_C(1) << (static_cast<uint8_t>(subevent) - 1);
  return IsEventUnmasked(EventCode::LE_META_EVENT) && (le_event_mask_ & bit) != 0;
}

bool LeController::FilterAcceptListBusy() {
  // Filter Accept List cannot be modified when
  //  • any advertising filter policy uses the Filter Accept List and
  //    advertising is enabled,
  if (legacy_advertiser_.IsEnabled() &&
      legacy_advertiser_.advertising_filter_policy !=
              bluetooth::hci::AdvertisingFilterPolicy::ALL_DEVICES) {
    return true;
  }

  for (auto const& [_, advertiser] : extended_advertisers_) {
    if (advertiser.IsEnabled() && advertiser.advertising_filter_policy !=
                                          bluetooth::hci::AdvertisingFilterPolicy::ALL_DEVICES) {
      return true;
    }
  }

  //  • the scanning filter policy uses the Filter Accept List and scanning
  //    is enabled,
  if (scanner_.IsEnabled() &&
      (scanner_.scan_filter_policy ==
               bluetooth::hci::LeScanningFilterPolicy::FILTER_ACCEPT_LIST_ONLY ||
       scanner_.scan_filter_policy == bluetooth::hci::LeScanningFilterPolicy::
                                              FILTER_ACCEPT_LIST_AND_INITIATORS_IDENTITY)) {
    return true;
  }

  //  • the initiator filter policy uses the Filter Accept List and an
  //    HCI_LE_Create_Connection or HCI_LE_Extended_Create_Connection
  //    command is pending.
  if (initiator_.IsEnabled() &&
      initiator_.initiator_filter_policy ==
              bluetooth::hci::InitiatorFilterPolicy::USE_FILTER_ACCEPT_LIST_WITH_PEER_ADDRESS) {
    return true;
  }

  return false;
}

bool LeController::LeFilterAcceptListContainsDevice(FilterAcceptListAddressType address_type,
                                                    Address address) {
  for (auto const& entry : le_filter_accept_list_) {
    if (entry.address_type == address_type &&
        (address_type == FilterAcceptListAddressType::ANONYMOUS_ADVERTISERS ||
         entry.address == address)) {
      return true;
    }
  }

  return false;
}

bool LeController::LePeriodicAdvertiserListContainsDevice(
        bluetooth::hci::AdvertiserAddressType advertiser_address_type, Address advertiser_address,
        uint8_t advertising_sid) {
  for (auto const& entry : le_periodic_advertiser_list_) {
    if (entry.advertiser_address_type == advertiser_address_type &&
        entry.advertiser_address == advertiser_address &&
        entry.advertising_sid == advertising_sid) {
      return true;
    }
  }

  return false;
}

bool LeController::LeFilterAcceptListContainsDevice(AddressWithType address) {
  FilterAcceptListAddressType address_type;
  switch (address.GetAddressType()) {
    case AddressType::PUBLIC_DEVICE_ADDRESS:
    case AddressType::PUBLIC_IDENTITY_ADDRESS:
      address_type = FilterAcceptListAddressType::PUBLIC;
      break;
    case AddressType::RANDOM_DEVICE_ADDRESS:
    case AddressType::RANDOM_IDENTITY_ADDRESS:
      address_type = FilterAcceptListAddressType::RANDOM;
      break;
  }

  return LeFilterAcceptListContainsDevice(address_type, address.GetAddress());
}

static std::optional<int8_t> ExtractTxPowerFromAdvData(const std::vector<uint8_t>& data) {
  size_t i = 0;
  while (i < data.size()) {
    uint8_t length = data[i];
    if (length == 0 || i + length >= data.size()) {
      break;
    }
    uint8_t type = data[i + 1];
    if (type == 0x0A && length >= 2) {
      return static_cast<int8_t>(data[i + 2]);
    }
    i += length + 1;
  }
  return std::nullopt;
}

bool LeController::LeFilterAcceptListContainsDeviceWithThreshold(
        AddressWithType address, int8_t rssi, const std::vector<uint8_t>& adv_data,
        int8_t pdu_tx_power) {
  FilterAcceptListAddressType address_type;
  switch (address.GetAddressType()) {
    case AddressType::PUBLIC_DEVICE_ADDRESS:
    case AddressType::PUBLIC_IDENTITY_ADDRESS:
      address_type = FilterAcceptListAddressType::PUBLIC;
      break;
    case AddressType::RANDOM_DEVICE_ADDRESS:
    case AddressType::RANDOM_IDENTITY_ADDRESS:
      address_type = FilterAcceptListAddressType::RANDOM;
      break;
  }

  std::optional<int8_t> tx_power = std::nullopt;
  if (pdu_tx_power != 127) {
    tx_power = pdu_tx_power;
  } else {
    // TxPower not available in PDU header
    tx_power = ExtractTxPowerFromAdvData(adv_data);
  }

  for (auto const& entry : le_filter_accept_list_) {
    if (entry.address_type == address_type && entry.address == address.GetAddress()) {
      if (entry.path_loss_threshold != FilterAcceptListEntry::kPathLossThresholdNoFiltering) {
        if (tx_power.has_value()) {
          int16_t path_loss = static_cast<int16_t>(tx_power.value()) - static_cast<int16_t>(rssi);
          return path_loss <= entry.path_loss_threshold;
        }
      }
      if (entry.rssi_threshold != FilterAcceptListEntry::kRssiThresholdNoFiltering) {
        return rssi >= entry.rssi_threshold;
      }
      return true;
    }
  }
  return false;
}

bool LeController::ResolvingListBusy() {
  // The resolving list cannot be modified when
  //  • Advertising (other than periodic advertising) is enabled,
  if (legacy_advertiser_.IsEnabled()) {
    return true;
  }

  for (auto const& [_, advertiser] : extended_advertisers_) {
    if (advertiser.IsEnabled()) {
      return true;
    }
  }

  //  • Scanning is enabled,
  if (scanner_.IsEnabled()) {
    return true;
  }

  //  • an HCI_LE_Create_Connection, HCI_LE_Extended_Create_Connection, or
  //    HCI_LE_Periodic_Advertising_Create_Sync command is pending.
  if (initiator_.IsEnabled()) {
    return true;
  }

  return false;
}

std::optional<AddressWithType> LeController::ResolvePrivateAddress(AddressWithType address) {
  if (!address.IsRpa()) {
    return address;
  }

  if (!le_resolving_list_enabled_) {
    return {};
  }

  for (auto& entry : le_resolving_list_) {
    if (address.IsRpaThatMatchesIrk(entry.peer_irk)) {
      // Update the peer resolvable address used for the peer
      // with the returned identity address.
      entry.peer_resolvable_address = address.GetAddress();

      return PeerDeviceAddress(entry.peer_identity_address, entry.peer_identity_address_type);
    }
  }

  return {};
}

bool LeController::ResolveTargetA(AddressWithType target_a, AddressWithType adv_a) {
  if (!le_resolving_list_enabled_) {
    return false;
  }

  for (auto const& entry : le_resolving_list_) {
    if (adv_a == PeerDeviceAddress(entry.peer_identity_address, entry.peer_identity_address_type) &&
        target_a.IsRpaThatMatchesIrk(entry.local_irk)) {
      return true;
    }
  }

  return false;
}

bool LeController::ValidateTargetA(AddressWithType target_a, AddressWithType adv_a) {
  if (IsLocalPublicOrRandomAddress(target_a)) {
    return true;
  }
  if (target_a.IsRpa()) {
    return ResolveTargetA(target_a, adv_a);
  }
  return false;
}

std::optional<AddressWithType> LeController::GenerateResolvablePrivateAddress(
        AddressWithType address, IrkSelection irk) {
  for (auto& entry : le_resolving_list_) {
    if (address.GetAddress() == entry.peer_identity_address &&
        address.ToPeerAddressType() == entry.peer_identity_address_type) {
      std::array<uint8_t, LeController::kIrkSize> const& used_irk =
              irk == IrkSelection::Local ? entry.local_irk : entry.peer_irk;
      Address local_resolvable_address = generate_rpa(used_irk);

      // Update the local resolvable address used for the peer
      // with the returned identity address.
      if (irk == IrkSelection::Local) {
        entry.local_resolvable_address = local_resolvable_address;
      }

      return AddressWithType{local_resolvable_address, AddressType::RANDOM_DEVICE_ADDRESS};
    }
  }

  return {};
}

// =============================================================================
//  BR/EDR Commands
// =============================================================================

// HCI Read Rssi command (Vol 4, Part E § 7.5.4).
ErrorCode LeController::ReadRssi(uint16_t connection_handle, int8_t* rssi) {
  if (connections_.HasLeAclHandle(connection_handle)) {
    *rssi = connections_.GetLeAclConnection(connection_handle).GetRssi();
    return ErrorCode::SUCCESS;
  }

  // Not documented: If the connection handle is not found, the Controller
  // shall return the error code Unknown Connection Identifier (0x02).
  INFO(id_, "unknown connection identifier");
  return ErrorCode::UNKNOWN_CONNECTION;
}

// =============================================================================
//  General LE Commands
// =============================================================================

// HCI LE Set Random Address command (Vol 4, Part E § 7.8.4).
ErrorCode LeController::LeSetRandomAddress(Address random_address) {
  // If the Host issues this command when any of advertising (created using
  // legacy advertising commands), scanning, or initiating are enabled,
  // the Controller shall return the error code Command Disallowed (0x0C).
  if (legacy_advertiser_.IsEnabled() || scanner_.IsEnabled() || initiator_.IsEnabled()) {
    INFO(id_, "advertising, scanning or initiating are currently active");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  if (random_address == Address::kEmpty) {
    INFO(id_, "the random address may not be set to 00:00:00:00:00:00");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  random_address_ = random_address;
  return ErrorCode::SUCCESS;
}

// HCI LE Set Host Feature command (Vol 4, Part E § 7.8.45).
ErrorCode LeController::LeSetResolvablePrivateAddressTimeout(uint16_t rpa_timeout) {
  // Note: no documented status code for this case.
  if (rpa_timeout < 0x1 || rpa_timeout > 0x0e10) {
    INFO(id_,
         "rpa_timeout (0x{:04x}) is outside the range of supported values "
         " 0x1 - 0x0e10",
         rpa_timeout);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  resolvable_private_address_timeout_ = seconds(rpa_timeout);
  return ErrorCode::SUCCESS;
}

// HCI LE Read Phy command (Vol 4, Part E § 7.8.47).
ErrorCode LeController::LeReadPhy(uint16_t connection_handle, bluetooth::hci::PhyType* tx_phy,
                                  bluetooth::hci::PhyType* rx_phy) {
  // Note: no documented status code for this case.
  if (!connections_.HasLeAclHandle(connection_handle)) {
    INFO(id_, "unknown or invalid connection handle");
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  LeAclConnection const& connection = connections_.GetLeAclConnection(connection_handle);
  *tx_phy = connection.GetTxPhy();
  *rx_phy = connection.GetRxPhy();
  return ErrorCode::SUCCESS;
}

// HCI LE Set Default Phy command (Vol 4, Part E § 7.8.48).
ErrorCode LeController::LeSetDefaultPhy(bool all_phys_no_transmit_preference,
                                        bool all_phys_no_receive_preference, uint8_t tx_phys,
                                        uint8_t rx_phys) {
  uint8_t supported_phys = properties_.LeSupportedPhys();

  // If the All_PHYs parameter specifies that the Host has no preference,
  // the TX_PHYs parameter shall be ignored; otherwise at least one bit shall
  // be set to 1.
  if (all_phys_no_transmit_preference) {
    tx_phys = supported_phys;
  }
  if (tx_phys == 0) {
    INFO(id_, "TX_Phys does not configure any bit");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the All_PHYs parameter specifies that the Host has no preference,
  // the RX_PHYs parameter shall be ignored; otherwise at least one bit shall
  // be set to 1.
  if (all_phys_no_receive_preference) {
    rx_phys = supported_phys;
  }
  if (rx_phys == 0) {
    INFO(id_, "RX_Phys does not configure any bit");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the Host sets, in the TX_PHYs or RX_PHYs parameter, a bit for a PHY that
  // the Controller does not support, including a bit that is reserved for
  // future use, the Controller shall return the error code Unsupported Feature
  // or Parameter Value (0x11).
  if ((tx_phys & ~supported_phys) != 0) {
    INFO(id_, "TX_PhyS {:x} configures unsupported or reserved bits", tx_phys);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }
  if ((rx_phys & ~supported_phys) != 0) {
    INFO(id_, "RX_PhyS {:x} configures unsupported or reserved bits", rx_phys);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  default_tx_phys_ = tx_phys;
  default_rx_phys_ = rx_phys;
  return ErrorCode::SUCCESS;
}

// HCI LE Set Phy command (Vol 4, Part E § 7.8.49).
ErrorCode LeController::LeSetPhy(uint16_t connection_handle, bool all_phys_no_transmit_preference,
                                 bool all_phys_no_receive_preference, uint8_t tx_phys,
                                 uint8_t rx_phys, bluetooth::hci::PhyOptions /*phy_options*/) {
  uint8_t supported_phys = properties_.LeSupportedPhys();

  // Note: no documented status code for this case.
  if (!connections_.HasLeAclHandle(connection_handle)) {
    INFO(id_, "unknown or invalid connection handle");
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // If the All_PHYs parameter specifies that the Host has no preference,
  // the TX_PHYs parameter shall be ignored; otherwise at least one bit shall
  // be set to 1.
  if (all_phys_no_transmit_preference) {
    tx_phys = supported_phys;
  }
  if (tx_phys == 0) {
    INFO(id_, "TX_Phys does not configure any bit");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the All_PHYs parameter specifies that the Host has no preference,
  // the RX_PHYs parameter shall be ignored; otherwise at least one bit shall
  // be set to 1.
  if (all_phys_no_receive_preference) {
    rx_phys = supported_phys;
  }
  if (rx_phys == 0) {
    INFO(id_, "RX_Phys does not configure any bit");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the Host sets, in the TX_PHYs or RX_PHYs parameter, a bit for a PHY that
  // the Controller does not support, including a bit that is reserved for
  // future use, the Controller shall return the error code Unsupported Feature
  // or Parameter Value (0x11).
  if ((tx_phys & ~supported_phys) != 0) {
    INFO(id_, "TX_PhyS ({:x}) configures unsupported or reserved bits", tx_phys);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }
  if ((rx_phys & ~supported_phys) != 0) {
    INFO(id_, "RX_PhyS ({:x}) configures unsupported or reserved bits", rx_phys);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // The HCI_LE_PHY_Update_Complete event shall be generated either when one
  // or both PHY changes or when the Controller determines that neither PHY
  // will change immediately.
  SendLeLinkLayerPacket(model::packets::LlPhyReqBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(), tx_phys, rx_phys));

  connection.InitiatePhyUpdate();
  requested_tx_phys_ = tx_phys;
  requested_rx_phys_ = rx_phys;
  return ErrorCode::SUCCESS;
}

// Helper to pick one phy in enabled phys.
static bluetooth::hci::PhyType select_phy(uint8_t phys, bluetooth::hci::PhyType current) {
  return (phys & 0x4)   ? bluetooth::hci::PhyType::LE_CODED
         : (phys & 0x2) ? bluetooth::hci::PhyType::LE_2M
         : (phys & 0x1) ? bluetooth::hci::PhyType::LE_1M
                        : current;
}

// Helper to generate the LL_PHY_UPDATE_IND mask for the selected phy.
// The mask is non zero only if the phy has changed.
static uint8_t indicate_phy(bluetooth::hci::PhyType selected, bluetooth::hci::PhyType current) {
  return selected == current                             ? 0x0
         : selected == bluetooth::hci::PhyType::LE_CODED ? 0x4
         : selected == bluetooth::hci::PhyType::LE_2M    ? 0x2
                                                         : 0x1;
}

void LeController::IncomingLlPhyReq(LeAclConnection& connection,
                                    model::packets::LinkLayerPacketView incoming) {
  auto phy_req = model::packets::LlPhyReqView::Decode(incoming);
  ASSERT(phy_req.has_value());

  if (connection.role == bluetooth::hci::Role::PERIPHERAL) {
    // Peripheral receives the request: respond with local phy preferences
    // in LL_PHY_RSP pdu.
    SendLeLinkLayerPacket(model::packets::LlPhyRspBuilder(incoming.GetDestinationAddress(),
                                                          incoming.GetSourceAddress(),
                                                          default_tx_phys_, default_rx_phys_));
  } else {
    // Central receives the request: respond with LL_PHY_UPDATE_IND and
    // the selected phys.

    // Intersect phy preferences with local preferences.
    uint8_t tx_phys = phy_req->GetRxPhys() & default_tx_phys_;
    uint8_t rx_phys = phy_req->GetTxPhys() & default_rx_phys_;

    // Select valid TX and RX phys from preferences.
    bluetooth::hci::PhyType phy_c_to_p = select_phy(tx_phys, connection.GetTxPhy());
    bluetooth::hci::PhyType phy_p_to_c = select_phy(rx_phys, connection.GetRxPhy());

    // Send LL_PHY_UPDATE_IND to notify selected phys.
    //
    // PHY_C_TO_P shall be set to indicate the PHY that shall be used for
    // packets sent from the Central to the Peripheral. These fields each
    // consist of 8 bits. If a PHY is changing, the bit corresponding to the new
    // PHY shall be set to 1 and the remaining bits to 0; if a PHY is remaining
    // unchanged, then the corresponding field shall be set to the value 0.
    SendLeLinkLayerPacket(model::packets::LlPhyUpdateIndBuilder(
            incoming.GetDestinationAddress(), incoming.GetSourceAddress(),
            indicate_phy(phy_c_to_p, connection.GetTxPhy()),
            indicate_phy(phy_p_to_c, connection.GetRxPhy()), 0));

    // Notify the host when the phy selection has changed
    // (responder in this case).
    if ((phy_c_to_p != connection.GetTxPhy() || phy_p_to_c != connection.GetRxPhy()) &&
        IsLeEventUnmasked(SubeventCode::LE_PHY_UPDATE_COMPLETE)) {
      send_event_(bluetooth::hci::LePhyUpdateCompleteBuilder(ErrorCode::SUCCESS, connection.handle,
                                                             phy_c_to_p, phy_p_to_c));
    }

    // Update local state.
    connection.SetTxPhy(phy_c_to_p);
    connection.SetRxPhy(phy_p_to_c);
  }
}

void LeController::IncomingLlPhyRsp(LeAclConnection& connection,
                                    model::packets::LinkLayerPacketView incoming) {
  auto phy_rsp = model::packets::LlPhyRspView::Decode(incoming);
  ASSERT(phy_rsp.has_value());
  ASSERT(connection.role == bluetooth::hci::Role::CENTRAL);

  // Intersect phy preferences with local preferences.
  uint8_t tx_phys = phy_rsp->GetRxPhys() & requested_tx_phys_;
  uint8_t rx_phys = phy_rsp->GetTxPhys() & requested_rx_phys_;

  // Select valid TX and RX phys from preferences.
  bluetooth::hci::PhyType phy_c_to_p = select_phy(tx_phys, connection.GetTxPhy());
  bluetooth::hci::PhyType phy_p_to_c = select_phy(rx_phys, connection.GetRxPhy());

  // Send LL_PHY_UPDATE_IND to notify selected phys.
  //
  // PHY_C_TO_P shall be set to indicate the PHY that shall be used for
  // packets sent from the Central to the Peripheral. These fields each
  // consist of 8 bits. If a PHY is changing, the bit corresponding to the new
  // PHY shall be set to 1 and the remaining bits to 0; if a PHY is remaining
  // unchanged, then the corresponding field shall be set to the value 0.
  SendLeLinkLayerPacket(model::packets::LlPhyUpdateIndBuilder(
          incoming.GetDestinationAddress(), incoming.GetSourceAddress(),
          indicate_phy(phy_c_to_p, connection.GetTxPhy()),
          indicate_phy(phy_p_to_c, connection.GetRxPhy()), 0));

  // Always notify the host, even if the phy selection has not changed
  // (initiator in this case).
  if (IsLeEventUnmasked(SubeventCode::LE_PHY_UPDATE_COMPLETE)) {
    send_event_(bluetooth::hci::LePhyUpdateCompleteBuilder(ErrorCode::SUCCESS, connection.handle,
                                                           phy_c_to_p, phy_p_to_c));
  }

  // Update local state.
  connection.PhyUpdateComplete();
  connection.SetTxPhy(phy_c_to_p);
  connection.SetRxPhy(phy_p_to_c);
}

void LeController::IncomingLlPhyUpdateInd(LeAclConnection& connection,
                                          model::packets::LinkLayerPacketView incoming) {
  auto phy_update_ind = model::packets::LlPhyUpdateIndView::Decode(incoming);
  ASSERT(phy_update_ind.has_value());
  ASSERT(connection.role == bluetooth::hci::Role::PERIPHERAL);

  bluetooth::hci::PhyType tx_phy = select_phy(phy_update_ind->GetPhyPToC(), connection.GetTxPhy());
  bluetooth::hci::PhyType rx_phy = select_phy(phy_update_ind->GetPhyCToP(), connection.GetRxPhy());

  // Update local state, and notify the host.
  // The notification is sent only when the local host is initiator
  // of the Phy update procedure or the phy selection has changed.
  if (IsLeEventUnmasked(SubeventCode::LE_PHY_UPDATE_COMPLETE) &&
      (tx_phy != connection.GetTxPhy() || rx_phy != connection.GetRxPhy() ||
       connection.InitiatedPhyUpdate())) {
    send_event_(bluetooth::hci::LePhyUpdateCompleteBuilder(ErrorCode::SUCCESS, connection.handle,
                                                           tx_phy, rx_phy));
  }

  connection.PhyUpdateComplete();
  connection.SetTxPhy(tx_phy);
  connection.SetRxPhy(rx_phy);
}

// HCI LE Set Data Length (Vol 4, Part E § 7.8.33).
ErrorCode LeController::LeSetDataLength(uint16_t connection_handle, uint16_t tx_octets,
                                        uint16_t tx_time) {
  // Note: no documented status code for this case.
  if (!connections_.HasLeAclHandle(connection_handle)) {
    INFO(id_, "unknown or invalid connection handle");
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  // Note: no documented status code for this case.
  if (tx_octets < 0x001B || tx_octets > 0x00FB) {
    INFO(id_, "invalid TX_Octets parameter value: 0x{:x} is not in the range 0x1B .. 0xFB",
         tx_octets);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // Note: no documented status code for this case.
  if (tx_time < 0x0148 || tx_time > 0x4290) {
    INFO(id_, "invalid TX_Time parameter value: 0x{:x} is not in the range 0x0148 .. 0x4290",
         tx_time);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // As mentioned in the Core specification: the Controller may use smaller or
  // larger values based on local information.
  // For now the change is ignored and the LE Data Length Change event will
  // not be generated.

  return ErrorCode::SUCCESS;
}

// HCI LE Set Host Feature command (Vol 4, Part E § 7.8.115).
ErrorCode LeController::LeSetHostFeature(uint8_t bit_number, uint8_t bit_value) {
  if (bit_number >= 64 || bit_value > 1) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If Bit_Value is set to 0x01 and Bit_Number specifies a feature bit that
  // requires support of a feature that the Controller does not support,
  // the Controller shall return the error code Unsupported Feature or
  // Parameter Value (0x11).
  // TODO

  // If the Host issues this command while the Controller has a connection to
  // another device, the Controller shall return the error code
  // Command Disallowed (0x0C).
  if (!connections_.GetLeAclHandles().empty()) {
    return ErrorCode::COMMAND_DISALLOWED;
  }

  uint64_t bit_mask = UINT64_C(1) << bit_number;
  if (bit_mask ==
      static_cast<uint64_t>(LLFeaturesBits::CONNECTED_ISOCHRONOUS_STREAM_HOST_SUPPORT)) {
    connected_isochronous_stream_host_support_ = bit_value != 0;
  } else if (bit_mask == static_cast<uint64_t>(LLFeaturesBits::CONNECTION_SUBRATING_HOST_SUPPORT)) {
    connection_subrating_host_support_ = bit_value != 0;
  } else if (bit_mask == static_cast<uint64_t>(LLFeaturesBits::CHANNEL_SOUNDING_HOST_SUPPORT)) {
    channel_sounding_host_support_ = bit_value != 0;
  } else {
    // If Bit_Number specifies a feature bit that is not controlled by the Host,
    // the Controller shall return the error code Unsupported Feature or
    // Parameter Value (0x11).
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (bit_value != 0) {
    le_host_supported_features_ |= bit_mask;
  } else {
    le_host_supported_features_ &= ~bit_mask;
  }

  return ErrorCode::SUCCESS;
}

// =============================================================================
//  LE Resolving List
// =============================================================================

// HCI command LE_Add_Device_To_Resolving_List (Vol 4, Part E § 7.8.38).
ErrorCode LeController::LeAddDeviceToResolvingList(PeerAddressType peer_identity_address_type,
                                                   Address peer_identity_address,
                                                   std::array<uint8_t, kIrkSize> peer_irk,
                                                   std::array<uint8_t, kIrkSize> local_irk) {
  // This command shall not be used when address resolution is enabled in the
  // Controller and:
  //  • Advertising (other than periodic advertising) is enabled,
  //  • Scanning is enabled, or
  //  • an HCI_LE_Create_Connection, HCI_LE_Extended_Create_Connection, or
  //    HCI_LE_Periodic_Advertising_Create_Sync command is pending.
  if (le_resolving_list_enabled_ && ResolvingListBusy()) {
    INFO(id_,
         "device is currently advertising, scanning, or establishing an"
         " LE connection");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // When a Controller cannot add a device to the list because there is no space
  // available, it shall return the error code Memory Capacity Exceeded (0x07).
  if (le_resolving_list_.size() >= properties_.le_resolving_list_size) {
    INFO(id_, "resolving list is full");
    return ErrorCode::MEMORY_CAPACITY_EXCEEDED;
  }

  // If there is an existing entry in the resolving list with the same
  // Peer_Identity_Address and Peer_Identity_Address_Type, or with the same
  // Peer_IRK, the Controller should return the error code Invalid HCI Command
  // Parameters (0x12).
  for (auto const& entry : le_resolving_list_) {
    if ((entry.peer_identity_address_type == peer_identity_address_type &&
         entry.peer_identity_address == peer_identity_address) ||
        (entry.peer_irk == peer_irk && !irk_is_zero(peer_irk))) {
      INFO(id_, "device is already present in the resolving list");
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }
  }

  le_resolving_list_.emplace_back(ResolvingListEntry{peer_identity_address_type,
                                                     peer_identity_address,
                                                     peer_irk,
                                                     local_irk,
                                                     PrivacyMode::NETWORK,
                                                     {},
                                                     {}});
  return ErrorCode::SUCCESS;
}

// HCI command LE_Remove_Device_From_Resolving_List (Vol 4, Part E § 7.8.39).
ErrorCode LeController::LeRemoveDeviceFromResolvingList(PeerAddressType peer_identity_address_type,
                                                        Address peer_identity_address) {
  // This command shall not be used when address resolution is enabled in the
  // Controller and:
  //  • Advertising (other than periodic advertising) is enabled,
  //  • Scanning is enabled, or
  //  • an HCI_LE_Create_Connection, HCI_LE_Extended_Create_Connection, or
  //    HCI_LE_Periodic_Advertising_Create_Sync command is pending.
  if (le_resolving_list_enabled_ && ResolvingListBusy()) {
    INFO(id_,
         "device is currently advertising, scanning, or establishing an"
         " LE connection");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  for (auto it = le_resolving_list_.begin(); it != le_resolving_list_.end(); it++) {
    if (it->peer_identity_address_type == peer_identity_address_type &&
        it->peer_identity_address == peer_identity_address) {
      le_resolving_list_.erase(it);
      return ErrorCode::SUCCESS;
    }
  }

  // When a Controller cannot remove a device from the resolving list because
  // it is not found, it shall return the error code
  // Unknown Connection Identifier (0x02).
  INFO(id_, "peer address not found in the resolving list");
  return ErrorCode::UNKNOWN_CONNECTION;
}

// HCI command LE_Clear_Resolving_List (Vol 4, Part E § 7.8.40).
ErrorCode LeController::LeClearResolvingList() {
  // This command shall not be used when address resolution is enabled in the
  // Controller and:
  //  • Advertising (other than periodic advertising) is enabled,
  //  • Scanning is enabled, or
  //  • an HCI_LE_Create_Connection, HCI_LE_Extended_Create_Connection, or
  //    HCI_LE_Periodic_Advertising_Create_Sync command is pending.
  if (le_resolving_list_enabled_ && ResolvingListBusy()) {
    INFO(id_,
         "device is currently advertising, scanning,"
         " or establishing an LE connection");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  le_resolving_list_.clear();
  return ErrorCode::SUCCESS;
}

// HCI command LE_Read_Peer_Resolvable_Address (Vol 4, Part E § 7.8.42).
ErrorCode LeController::LeReadPeerResolvableAddress(PeerAddressType peer_identity_address_type,
                                                    Address peer_identity_address,
                                                    Address* peer_resolvable_address) {
  for (auto const& entry : le_resolving_list_) {
    if (entry.peer_identity_address_type == peer_identity_address_type &&
        entry.peer_identity_address == peer_identity_address &&
        entry.peer_resolvable_address.has_value()) {
      *peer_resolvable_address = entry.peer_resolvable_address.value();
      return ErrorCode::SUCCESS;
    }
  }

  // When a Controller cannot find a Resolvable Private Address associated with
  // the Peer Identity Address, or if the Peer Identity Address cannot be found
  // in the resolving list, it shall return the error code
  // Unknown Connection Identifier (0x02).
  INFO(id_,
       "peer identity address {}[{}] not found in the resolving list,"
       " or peer resolvable address unavailable",
       peer_identity_address, PeerAddressTypeToString(peer_identity_address_type));
  return ErrorCode::UNKNOWN_CONNECTION;
}

// HCI command LE_Read_Local_Resolvable_Address (Vol 4, Part E § 7.8.43).
ErrorCode LeController::LeReadLocalResolvableAddress(PeerAddressType peer_identity_address_type,
                                                     Address peer_identity_address,
                                                     Address* local_resolvable_address) {
  for (auto const& entry : le_resolving_list_) {
    if (entry.peer_identity_address_type == peer_identity_address_type &&
        entry.peer_identity_address == peer_identity_address &&
        entry.local_resolvable_address.has_value()) {
      *local_resolvable_address = entry.local_resolvable_address.value();
      return ErrorCode::SUCCESS;
    }
  }

  // When a Controller cannot find a Resolvable Private Address associated with
  // the Peer Identity Address, or if the Peer Identity Address cannot be found
  // in the resolving list, it shall return the error code
  // Unknown Connection Identifier (0x02).
  INFO(id_,
       "peer identity address {}[{}] not found in the resolving list,"
       " or peer resolvable address unavailable",
       peer_identity_address, PeerAddressTypeToString(peer_identity_address_type));
  return ErrorCode::UNKNOWN_CONNECTION;
}

// HCI command LE_Set_Address_Resolution_Enable (Vol 4, Part E § 7.8.44).
ErrorCode LeController::LeSetAddressResolutionEnable(bool enable) {
  // This command shall not be used when:
  //  • Advertising (other than periodic advertising) is enabled,
  //  • Scanning is enabled, or
  //  • an HCI_LE_Create_Connection, HCI_LE_Extended_Create_Connection, or
  //    HCI_LE_Periodic_Advertising_Create_Sync command is pending.
  if (ResolvingListBusy()) {
    INFO(id_,
         "device is currently advertising, scanning,"
         " or establishing an LE connection");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  le_resolving_list_enabled_ = enable;
  return ErrorCode::SUCCESS;
}

// HCI command LE_Set_Privacy_Mode (Vol 4, Part E § 7.8.77).
ErrorCode LeController::LeSetPrivacyMode(PeerAddressType peer_identity_address_type,
                                         Address peer_identity_address,
                                         bluetooth::hci::PrivacyMode privacy_mode) {
  // This command shall not be used when address resolution is enabled in the
  // Controller and:
  //  • Advertising (other than periodic advertising) is enabled,
  //  • Scanning is enabled, or
  //  • an HCI_LE_Create_Connection, HCI_LE_Extended_Create_Connection, or
  //    HCI_LE_Periodic_Advertising_Create_Sync command is pending.
  if (le_resolving_list_enabled_ && ResolvingListBusy()) {
    INFO(id_,
         "device is currently advertising, scanning,"
         " or establishing an LE connection");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  for (auto& entry : le_resolving_list_) {
    if (entry.peer_identity_address_type == peer_identity_address_type &&
        entry.peer_identity_address == peer_identity_address) {
      entry.privacy_mode = privacy_mode;
      return ErrorCode::SUCCESS;
    }
  }

  // If the device is not on the resolving list, the Controller shall return
  // the error code Unknown Connection Identifier (0x02).
  INFO(id_, "peer address not found in the resolving list");
  return ErrorCode::UNKNOWN_CONNECTION;
}

// =============================================================================
//  LE Filter Accept List
// =============================================================================

// HCI command LE_Clear_Filter_Accept_List (Vol 4, Part E § 7.8.15).
ErrorCode LeController::LeClearFilterAcceptList() {
  // This command shall not be used when:
  //  • any advertising filter policy uses the Filter Accept List and
  //    advertising is enabled,
  //  • the scanning filter policy uses the Filter Accept List and scanning
  //    is enabled, or
  //  • the initiator filter policy uses the Filter Accept List and an
  //    HCI_LE_Create_Connection or HCI_LE_Extended_Create_Connection
  //    command is pending.
  if (FilterAcceptListBusy()) {
    INFO(id_,
         "device is currently advertising, scanning,"
         " or establishing an LE connection using the filter accept list");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  le_filter_accept_list_.clear();
  return ErrorCode::SUCCESS;
}

// HCI command LE_Add_Device_To_Filter_Accept_List (Vol 4, Part E § 7.8.16).
ErrorCode LeController::LeAddDeviceToFilterAcceptList(FilterAcceptListAddressType address_type,
                                                      Address address) {
  // This command shall not be used when:
  //  • any advertising filter policy uses the Filter Accept List and
  //    advertising is enabled,
  //  • the scanning filter policy uses the Filter Accept List and scanning
  //    is enabled, or
  //  • the initiator filter policy uses the Filter Accept List and an
  //    HCI_LE_Create_Connection or HCI_LE_Extended_Create_Connection
  //    command is pending.
  if (FilterAcceptListBusy()) {
    INFO(id_,
         "device is currently advertising, scanning,"
         " or establishing an LE connection using the filter accept list");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // When a Controller cannot add a device to the Filter Accept List
  // because there is no space available, it shall return the error code
  // Memory Capacity Exceeded (0x07).
  if (le_filter_accept_list_.size() >= properties_.le_filter_accept_list_size) {
    INFO(id_, "filter accept list is full");
    return ErrorCode::MEMORY_CAPACITY_EXCEEDED;
  }

  le_filter_accept_list_.emplace_back(FilterAcceptListEntry{address_type, address});
  return ErrorCode::SUCCESS;
}

// HCI command LE_Remove_Device_From_Filter_Accept_List (Vol 4, Part E
// § 7.8.17).
ErrorCode LeController::LeRemoveDeviceFromFilterAcceptList(FilterAcceptListAddressType address_type,
                                                           Address address) {
  // This command shall not be used when:
  //  • any advertising filter policy uses the Filter Accept List and
  //    advertising is enabled,
  //  • the scanning filter policy uses the Filter Accept List and scanning
  //    is enabled, or
  //  • the initiator filter policy uses the Filter Accept List and an
  //    HCI_LE_Create_Connection or HCI_LE_Extended_Create_Connection
  //    command is pending.
  if (FilterAcceptListBusy()) {
    INFO(id_,
         "device is currently advertising, scanning,"
         " or establishing an LE connection using the filter accept list");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  for (auto it = le_filter_accept_list_.begin(); it != le_filter_accept_list_.end(); it++) {
    // Address shall be ignored when Address_Type is set to 0xFF.
    if (it->address_type == address_type &&
        (address_type == FilterAcceptListAddressType::ANONYMOUS_ADVERTISERS ||
         it->address == address)) {
      le_filter_accept_list_.erase(it);
      return ErrorCode::SUCCESS;
    }
  }

  // Note: this case is not documented.
  INFO(id_, "address not found in the filter accept list");
  return ErrorCode::SUCCESS;
}

// =============================================================================
//  LE Periodic Advertiser List
// =============================================================================

// HCI LE Add Device To Periodic Advertiser List command (Vol 4, Part E
// § 7.8.70).
ErrorCode LeController::LeAddDeviceToPeriodicAdvertiserList(
        bluetooth::hci::AdvertiserAddressType advertiser_address_type, Address advertiser_address,
        uint8_t advertising_sid) {
  // If the Host issues this command when an HCI_LE_Periodic_Advertising_-
  // Create_Sync command is pending, the Controller shall return the error code
  // Command Disallowed (0x0C).
  if (synchronizing_.has_value()) {
    INFO(id_, "LE Periodic Advertising Create Sync command is currently pending");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // When a Controller cannot add an entry to the Periodic Advertiser list
  // because the list is full, the Controller shall return the error code Memory
  // Capacity Exceeded (0x07).
  if (le_periodic_advertiser_list_.size() >= properties_.le_periodic_advertiser_list_size) {
    INFO(id_, "periodic advertiser list is full");
    return ErrorCode::MEMORY_CAPACITY_EXCEEDED;
  }

  // If the entry is already on the list, the Controller shall
  // return the error code Invalid HCI Command Parameters (0x12).
  for (auto& entry : le_periodic_advertiser_list_) {
    if (entry.advertiser_address_type == advertiser_address_type &&
        entry.advertiser_address == advertiser_address &&
        entry.advertising_sid == advertising_sid) {
      INFO(id_, "entry is already found in the periodic advertiser list");
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }
  }

  le_periodic_advertiser_list_.emplace_back(PeriodicAdvertiserListEntry{
          advertiser_address_type, advertiser_address, advertising_sid});
  return ErrorCode::SUCCESS;
}

// HCI LE Remove Device From Periodic Advertiser List command
// (Vol 4, Part E § 7.8.71).
ErrorCode LeController::LeRemoveDeviceFromPeriodicAdvertiserList(
        bluetooth::hci::AdvertiserAddressType advertiser_address_type, Address advertiser_address,
        uint8_t advertising_sid) {
  // If this command is used when an HCI_LE_Periodic_Advertising_Create_Sync
  // command is pending, the Controller shall return the error code Command
  // Disallowed (0x0C).
  if (synchronizing_.has_value()) {
    INFO(id_, "LE Periodic Advertising Create Sync command is currently pending");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  for (auto it = le_periodic_advertiser_list_.begin(); it != le_periodic_advertiser_list_.end();
       it++) {
    if (it->advertiser_address_type == advertiser_address_type &&
        it->advertiser_address == advertiser_address && it->advertising_sid == advertising_sid) {
      le_periodic_advertiser_list_.erase(it);
      return ErrorCode::SUCCESS;
    }
  }

  // When a Controller cannot remove an entry from the Periodic Advertiser list
  // because it is not found, the Controller shall return the error code Unknown
  // Advertising Identifier (0x42).
  INFO(id_, "entry not found in the periodic advertiser list");
  return ErrorCode::UNKNOWN_ADVERTISING_IDENTIFIER;
}

// HCI LE Clear Periodic Advertiser List command (Vol 4, Part E § 7.8.72).
ErrorCode LeController::LeClearPeriodicAdvertiserList() {
  // If this command is used when an HCI_LE_Periodic_Advertising_Create_Sync
  // command is pending, the Controller shall return the error code Command
  // Disallowed (0x0C).
  if (synchronizing_.has_value()) {
    INFO(id_, "LE Periodic Advertising Create Sync command is currently pending");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  le_periodic_advertiser_list_.clear();
  return ErrorCode::SUCCESS;
}

// =============================================================================
//  LE Periodic Sync
// =============================================================================

// HCI LE Periodic Advertising Create Sync command (Vol 4, Part E § 7.8.67).
ErrorCode LeController::LePeriodicAdvertisingCreateSync(
        bluetooth::hci::PeriodicAdvertisingOptions options, uint8_t advertising_sid,
        bluetooth::hci::AdvertiserAddressType advertiser_address_type, Address advertiser_address,
        uint16_t /*skip*/, uint16_t sync_timeout, uint8_t sync_cte_type) {
  // If the Host issues this command when another HCI_LE_Periodic_Advertising_-
  // Create_Sync command is pending, the Controller shall return the error code
  // Command Disallowed (0x0C).
  if (synchronizing_.has_value()) {
    INFO(id_, "LE Periodic Advertising Create Sync command is currently pending");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host sets all the non-reserved bits of the Sync_CTE_Type parameter
  // to 1, the Controller shall return the error code Command Disallowed (0x0C).
  uint8_t sync_cte_type_mask = 0x1f;
  if ((sync_cte_type & sync_cte_type_mask) == sync_cte_type_mask) {
    INFO(id_, "Sync_CTE_Type is configured to ignore all types of advertisement");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host issues this command with bit 0 of Options not set and with
  // Advertising_SID, Advertiser_Address_Type, and Advertiser_Address the same
  // as those of a periodic advertising train that the Controller is already
  // synchronized to, the Controller shall return the error code
  // Connection Already Exists (0x0B).
  bool has_synchronized_train = false;
  for (auto& [_, sync] : synchronized_) {
    has_synchronized_train |= sync.advertiser_address_type == advertiser_address_type &&
                              sync.advertiser_address == advertiser_address &&
                              sync.advertising_sid == advertising_sid;
  }
  if (!options.use_periodic_advertiser_list_ && has_synchronized_train) {
    INFO(id_,
         "the controller is already synchronized on the periodic advertising"
         " train from {}[{}] - SID=0x{:x}",
         advertiser_address, bluetooth::hci::AdvertiserAddressTypeToString(advertiser_address_type),
         advertising_sid);
    return ErrorCode::CONNECTION_ALREADY_EXISTS;
  }

  // If the Host issues this command and the Controller has insufficient
  // resources to handle any more periodic advertising trains, the Controller
  // shall return the error code Memory Capacity Exceeded (0x07)
  // TODO emulate LE state limits.

  // If bit 1 of Options is set to 0, bit 2 is set to 1, and the Controller does
  // not support the Periodic Advertising ADI Support feature, then the
  // Controller shall return an error which should use the error code
  // Unsupported Feature or Parameter Value (0x11).
  if (!options.disable_reporting_ && options.enable_duplicate_filtering_ &&
      !properties_.SupportsLLFeature(LLFeaturesBits::PERIODIC_ADVERTISING_ADI_SUPPORT)) {
    INFO(id_,
         "reporting and duplicate filtering are enabled in the options,"
         " but the controller does not support the Periodic Advertising ADI"
         " Support feature");
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // If bit 1 of the Options parameter is set to 1 and the Controller does not
  // support the HCI_LE_Set_Periodic_Advertising_Receive_Enable command, the
  // Controller shall return the error code Connection Failed to be Established
  // / Synchronization Timeout (0x3E).
  if (options.disable_reporting_ &&
      !properties_.SupportsCommand(
              bluetooth::hci::OpCodeIndex::LE_SET_PERIODIC_ADVERTISING_RECEIVE_ENABLE)) {
    INFO(id_,
         "reporting is disabled in the options, but the controller does not"
         " support the HCI_LE_Set_Periodic_Advertising_Receive_Enable command");
    return ErrorCode::CONNECTION_FAILED_ESTABLISHMENT;
  }

  synchronizing_ = Synchronizing{
          .options = options,
          .advertiser_address_type = advertiser_address_type,
          .advertiser_address = advertiser_address,
          .advertising_sid = advertising_sid,
          .sync_timeout = 10ms * sync_timeout,
  };
  return ErrorCode::SUCCESS;
}

// HCI LE Periodic Advertising Create Sync Cancel command (Vol 4, Part E
// § 7.8.68).
ErrorCode LeController::LePeriodicAdvertisingCreateSyncCancel() {
  // If the Host issues this command while no HCI_LE_Periodic_Advertising_-
  // Create_Sync command is pending, the Controller shall return the error code
  // Command Disallowed (0x0C).
  if (!synchronizing_.has_value()) {
    INFO(id_, "no LE Periodic Advertising Create Sync command is pending");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // After the HCI_Command_Complete is sent and if the cancellation was
  // successful, the Controller sends an HCI_LE_Periodic_Advertising_Sync_-
  // Established event to the Host with the error code Operation Cancelled
  // by Host (0x44).
  if (IsLeEventUnmasked(SubeventCode::LE_PERIODIC_ADVERTISING_SYNC_ESTABLISHED_V1)) {
    ScheduleTask(0ms, [this] {
      send_event_(bluetooth::hci::LePeriodicAdvertisingSyncEstablishedV1Builder(
              ErrorCode::OPERATION_CANCELLED_BY_HOST, 0, 0, AddressType::PUBLIC_DEVICE_ADDRESS,
              Address::kEmpty, bluetooth::hci::SecondaryPhyType::NO_PACKETS, 0,
              bluetooth::hci::ClockAccuracy::PPM_500));
    });
  }

  synchronizing_ = {};
  return ErrorCode::SUCCESS;
}

// HCI LE Periodic Advertising Terminate Sync command (Vol 4, Part E
// § 7.8.69).
ErrorCode LeController::LePeriodicAdvertisingTerminateSync(uint16_t sync_handle) {
  // If the periodic advertising train corresponding to the Sync_Handle
  // parameter does not exist, then the Controller shall return the error
  // code Unknown Advertising Identifier (0x42).
  if (synchronized_.count(sync_handle) == 0) {
    INFO(id_, "the Sync_Handle 0x{:x} does not exist", sync_handle);
    return ErrorCode::UNKNOWN_ADVERTISING_IDENTIFIER;
  }

  synchronized_.erase(sync_handle);
  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeSetDefaultPeriodicAdvertisingSyncTransferParameters(
        bluetooth::hci::SyncTransferMode mode, uint16_t skip, uint16_t sync_timeout,
        bluetooth::hci::CteType cte_type) {
  // Vol 4, Part E § 7.8.90:
  // If the Host sets all the non-reserved bits of CTE_Type to 1, then the
  // Controller should return an error using the error code Command Disallowed (0x0C).
  if ((static_cast<uint8_t>(cte_type) & 0x0F) == 0x0F) {
    return ErrorCode::COMMAND_DISALLOWED;
  }
  // If the Host sets Mode to 0x03 and the Controller does not support the
  // Periodic Advertising ADI Support feature, then the Controller shall return
  // an error which should use the error code Unsupported Feature or Parameter Value (0x11).
  if (mode == bluetooth::hci::SyncTransferMode::
                      SYNC_ENABLED_REPORTS_ENABLED_WITH_DUPLICATE_FILTERING &&
      !properties_.SupportsLLFeature(LLFeaturesBits::PERIODIC_ADVERTISING_ADI_SUPPORT)) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  default_periodic_advertising_sync_transfer_parameters_ = {
          .mode = mode,
          .skip = skip,
          .sync_timeout = sync_timeout,
          .cte_type = cte_type,
  };
  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeSetPeriodicAdvertisingSyncTransferParameters(
        uint16_t connection_handle, bluetooth::hci::SyncTransferMode mode, uint16_t skip,
        uint16_t sync_timeout, bluetooth::hci::CteType cte_type) {
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }
  // Vol 4, Part E § 7.8.89:
  // If the Host sets all the non-reserved bits of CTE_Type to 1, then the
  // Controller should return an error using the error code Command Disallowed (0x0C).
  if ((static_cast<uint8_t>(cte_type) & 0x0F) == 0x0F) {
    return ErrorCode::COMMAND_DISALLOWED;
  }
  // If the Host sets Mode to 0x03 and the Controller does not support the
  // Periodic Advertising ADI Support feature, then the Controller shall return
  // an error which should use the error code Unsupported Feature or Parameter Value (0x11).
  if (mode == bluetooth::hci::SyncTransferMode::
                      SYNC_ENABLED_REPORTS_ENABLED_WITH_DUPLICATE_FILTERING &&
      !properties_.SupportsLLFeature(LLFeaturesBits::PERIODIC_ADVERTISING_ADI_SUPPORT)) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);
  connection.periodic_advertising_sync_transfer_parameters = {
          .mode = mode,
          .skip = skip,
          .sync_timeout = sync_timeout,
          .cte_type = cte_type,
  };
  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LePeriodicAdvertisingSyncTransfer(uint16_t connection_handle,
                                                          uint16_t service_data,
                                                          uint16_t sync_handle) {
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }
  if (synchronized_.count(sync_handle) == 0) {
    return ErrorCode::UNKNOWN_ADVERTISING_IDENTIFIER;
  }
  auto const& sync = synchronized_.at(sync_handle);
  auto& connection = connections_.GetLeAclConnection(connection_handle);

  SendLeLinkLayerPacket(model::packets::LlPeriodicSyncIndBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          model::packets::PeriodicSyncType::SYNC_TRANSFER,
          static_cast<model::packets::AddressType>(sync.advertiser_address_type),
          sync.advertiser_address, sync.advertising_sid, sync.advertising_interval, service_data,
          sync.big_info.has_value(), sync.big_info.value_or(model::packets::BigInfo{}),
          static_cast<model::packets::PhyType>(sync.secondary_phy)));

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LePeriodicAdvertisingSetInfoTransfer(uint16_t connection_handle,
                                                             uint16_t service_data,
                                                             uint8_t advertising_handle) {
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }
  auto it = extended_advertisers_.find(advertising_handle);
  if (it == extended_advertisers_.end()) {
    return ErrorCode::UNKNOWN_ADVERTISING_IDENTIFIER;
  }
  auto const& advertiser = it->second;
  auto& connection = connections_.GetLeAclConnection(connection_handle);

  uint8_t num_bis = 0, nse = 0, bn = 0, pto = 0, irc = 0, phy = 0, framing = 0, encryption = 0;
  uint16_t iso_interval = 0, max_pdu = 0, max_sdu = 0;
  uint32_t sdu_interval = 0;
  bool has_big_info = link_layer_get_big_info(ll_.get(), advertiser.advertising_handle, &num_bis,
                                              &nse, &iso_interval, &bn, &pto, &irc, &max_pdu,
                                              &sdu_interval, &max_sdu, &phy, &framing, &encryption);

  model::packets::BigInfo big_info(num_bis, nse, iso_interval, bn, pto, irc, max_pdu, sdu_interval,
                                   max_sdu, phy, framing, encryption);

  SendLeLinkLayerPacket(model::packets::LlPeriodicSyncIndBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          model::packets::PeriodicSyncType::SET_INFO_TRANSFER,
          static_cast<model::packets::AddressType>(advertiser.advertising_address.GetAddressType()),
          advertiser.advertising_address.GetAddress(), advertiser.advertising_sid,
          advertiser.periodic_advertising_interval.count(), service_data, has_big_info ? 1 : 0,
          big_info, static_cast<model::packets::PhyType>(advertiser.secondary_advertising_phy)));

  return ErrorCode::SUCCESS;
}

// =============================================================================
//  LE Legacy Scanning
// =============================================================================

// HCI command LE_Set_Scan_Parameters (Vol 4, Part E § 7.8.10).
ErrorCode LeController::LeSetScanParameters(
        bluetooth::hci::LeScanType scan_type, uint16_t scan_interval, uint16_t scan_window,
        bluetooth::hci::OwnAddressType own_address_type,
        bluetooth::hci::LeScanningFilterPolicy scanning_filter_policy) {
  // Legacy advertising commands are disallowed when extended advertising
  // commands were used since the last reset.
  if (!SelectLegacyAdvertising()) {
    INFO(id_,
         "legacy advertising command rejected because extended advertising"
         " is being used");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // The Host shall not issue this command when scanning is enabled in the
  // Controller; if it is the Command Disallowed error code shall be used.
  if (scanner_.IsEnabled()) {
    INFO(id_, "scanning is currently enabled");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // Note: no explicit error code stated for invalid interval and window
  // values but assuming Unsupported Feature or Parameter Value (0x11)
  // error code based on similar advertising command.
  if (scan_interval < 0x4 || scan_interval > 0x4000 || scan_window < 0x4 || scan_window > 0x4000) {
    INFO(id_,
         "le_scan_interval (0x{:04x}) and/or"
         " le_scan_window (0x{:04x}) are outside the range"
         " of supported values (0x0004 - 0x4000)",
         scan_interval, scan_window);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // The LE_Scan_Window parameter shall always be set to a value smaller
  // or equal to the value set for the LE_Scan_Interval parameter.
  if (scan_window > scan_interval) {
    INFO(id_, "le_scan_window (0x{:04x}) is larger than le_scan_interval (0x{:04x})", scan_window,
         scan_interval);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  scanner_.le_1m_phy.enabled = true;
  scanner_.le_coded_phy.enabled = false;
  scanner_.le_1m_phy.scan_type = scan_type;
  scanner_.le_1m_phy.scan_interval = scan_interval;
  scanner_.le_1m_phy.scan_window = scan_window;
  scanner_.own_address_type = own_address_type;
  scanner_.scan_filter_policy = scanning_filter_policy;
  return ErrorCode::SUCCESS;
}

// HCI command LE_Set_Scan_Enable (Vol 4, Part E § 7.8.11).
ErrorCode LeController::LeSetScanEnable(bool enable, bool filter_duplicates) {
  // Legacy advertising commands are disallowed when extended advertising
  // commands were used since the last reset.
  if (!SelectLegacyAdvertising()) {
    INFO(id_,
         "legacy advertising command rejected because extended advertising"
         " is being used");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  if (!enable) {
    scanner_.scan_enable = false;
    scanner_.pending_scan_requests.clear();
    scanner_.history.clear();
    return ErrorCode::SUCCESS;
  }

  // TODO: additional checks would apply in the case of a LE only Controller
  // with no configured public device address.

  // If LE_Scan_Enable is set to 0x01, the scanning parameters' Own_Address_Type
  // parameter is set to 0x01 or 0x03, and the random address for the device
  // has not been initialized using the HCI_LE_Set_Random_Address command,
  // the Controller shall return the error code
  // Invalid HCI Command Parameters (0x12).
  if ((scanner_.own_address_type == bluetooth::hci::OwnAddressType::RANDOM_DEVICE_ADDRESS ||
       scanner_.own_address_type == bluetooth::hci::OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS) &&
      random_address_ == Address::kEmpty) {
    INFO(id_,
         "own_address_type is Random_Device_Address or"
         " Resolvable_or_Random_Address but the Random_Address"
         " has not been initialized");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  scanner_.scan_enable = true;
  scanner_.history.clear();
  scanner_.timeout = {};
  scanner_.periodical_timeout = {};
  scanner_.pending_scan_requests.clear();
  scanner_.filter_duplicates = filter_duplicates ? bluetooth::hci::FilterDuplicates::ENABLED
                                                 : bluetooth::hci::FilterDuplicates::DISABLED;
  return ErrorCode::SUCCESS;
}

// =============================================================================
//  LE Extended Scanning
// =============================================================================

// HCI command LE_Set_Extended_Scan_Parameters (Vol 4, Part E § 7.8.64).
ErrorCode LeController::LeSetExtendedScanParameters(
        bluetooth::hci::OwnAddressType own_address_type,
        bluetooth::hci::LeScanningFilterPolicy scanning_filter_policy, uint8_t scanning_phys,
        std::vector<bluetooth::hci::ScanningPhyParameters> scanning_phy_parameters) {
  uint8_t supported_phys = properties_.LeSupportedPhys();

  // Extended advertising commands are disallowed when legacy advertising
  // commands were used since the last reset.
  if (!SelectExtendedAdvertising()) {
    INFO(id_,
         "extended advertising command rejected because legacy advertising"
         " is being used");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host issues this command when scanning is enabled in the Controller,
  // the Controller shall return the error code Command Disallowed (0x0C).
  if (scanner_.IsEnabled()) {
    INFO(id_, "scanning is currently enabled");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host specifies a PHY that is not supported by the Controller,
  // including a bit that is reserved for future use, it should return the
  // error code Unsupported Feature or Parameter Value (0x11).
  if ((scanning_phys & ~supported_phys) != 0) {
    INFO(id_,
         "scanning_phys ({:02x}) enables PHYs that are not supported by"
         " the controller",
         scanning_phys);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // TODO(c++20) std::popcount
  if (__builtin_popcount(scanning_phys) != int(scanning_phy_parameters.size())) {
    INFO(id_,
         "scanning_phy_parameters ({})"
         " does not match scanning_phys ({:02x})",
         scanning_phy_parameters.size(), scanning_phys);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // Note: no explicit error code stated for empty scanning_phys
  // but assuming Unsupported Feature or Parameter Value (0x11)
  // error code based on HCI Extended LE Create Connecton command.
  if (scanning_phys == 0) {
    INFO(id_, "scanning_phys is empty");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  for (auto const& parameter : scanning_phy_parameters) {
    //  If the requested scan cannot be supported by the implementation,
    // the Controller shall return the error code
    // Invalid HCI Command Parameters (0x12).
    if (parameter.le_scan_interval_ < 0x4 || parameter.le_scan_window_ < 0x4) {
      INFO(id_,
           "le_scan_interval (0x{:04x}) and/or"
           " le_scan_window (0x{:04x}) are outside the range"
           " of supported values (0x0004 - 0xffff)",
           parameter.le_scan_interval_, parameter.le_scan_window_);
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }

    if (parameter.le_scan_window_ > parameter.le_scan_interval_) {
      INFO(id_,
           "le_scan_window (0x{:04x}) is larger than le_scan_interval "
           "(0x{:04x})",
           parameter.le_scan_window_, parameter.le_scan_interval_);
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }
  }

  scanner_.own_address_type = own_address_type;
  scanner_.scan_filter_policy = scanning_filter_policy;
  scanner_.le_1m_phy.enabled = false;
  scanner_.le_coded_phy.enabled = false;
  int offset = 0;

  if (scanning_phys & 0x1) {
    scanner_.le_1m_phy = Scanner::PhyParameters{
            .enabled = true,
            .scan_type = scanning_phy_parameters[offset].le_scan_type_,
            .scan_interval = scanning_phy_parameters[offset].le_scan_interval_,
            .scan_window = scanning_phy_parameters[offset].le_scan_window_,
    };
    offset++;
  }

  if (scanning_phys & 0x4) {
    scanner_.le_coded_phy = Scanner::PhyParameters{
            .enabled = true,
            .scan_type = scanning_phy_parameters[offset].le_scan_type_,
            .scan_interval = scanning_phy_parameters[offset].le_scan_interval_,
            .scan_window = scanning_phy_parameters[offset].le_scan_window_,
    };
    offset++;
  }

  return ErrorCode::SUCCESS;
}

// HCI command LE_Set_Extended_Scan_Enable (Vol 4, Part E § 7.8.65).
ErrorCode LeController::LeSetExtendedScanEnable(bool enable,
                                                bluetooth::hci::FilterDuplicates filter_duplicates,
                                                uint16_t duration, uint16_t period) {
  // Extended advertising commands are disallowed when legacy advertising
  // commands were used since the last reset.
  if (!SelectExtendedAdvertising()) {
    INFO(id_,
         "extended advertising command rejected because legacy advertising"
         " is being used");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  if (!enable) {
    scanner_.scan_enable = false;
    scanner_.pending_scan_requests.clear();
    scanner_.history.clear();
    return ErrorCode::SUCCESS;
  }

  // The Period parameter shall be ignored when the Duration parameter is zero.
  if (duration == 0) {
    period = 0;
  }

  // If Filter_Duplicates is set to 0x02 and either Period or Duration to zero,
  // the Controller shall return the error code
  // Invalid HCI Command Parameters (0x12).
  if (filter_duplicates == bluetooth::hci::FilterDuplicates::RESET_EACH_PERIOD &&
      (period == 0 || duration == 0)) {
    INFO(id_,
         "filter_duplicates is Reset_Each_Period but either"
         " the period or duration is 0");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  auto duration_ms = std::chrono::milliseconds(10 * duration);
  auto period_ms = std::chrono::milliseconds(1280 * period);

  // If both the Duration and Period parameters are non-zero and the Duration is
  // greater than or equal to the Period, the Controller shall return the
  // error code Invalid HCI Command Parameters (0x12).
  if (period != 0 && duration != 0 && duration_ms >= period_ms) {
    INFO(id_, "the period is greater than or equal to the duration");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // TODO: additional checks would apply in the case of a LE only Controller
  // with no configured public device address.

  // If LE_Scan_Enable is set to 0x01, the scanning parameters' Own_Address_Type
  // parameter is set to 0x01 or 0x03, and the random address for the device
  // has not been initialized using the HCI_LE_Set_Random_Address command,
  // the Controller shall return the error code
  // Invalid HCI Command Parameters (0x12).
  if ((scanner_.own_address_type == bluetooth::hci::OwnAddressType::RANDOM_DEVICE_ADDRESS ||
       scanner_.own_address_type == bluetooth::hci::OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS) &&
      random_address_ == Address::kEmpty) {
    INFO(id_,
         "own_address_type is Random_Device_Address or"
         " Resolvable_or_Random_Address but the Random_Address"
         " has not been initialized");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  scanner_.scan_enable = true;
  scanner_.history.clear();
  scanner_.timeout = {};
  scanner_.periodical_timeout = {};
  scanner_.pending_scan_requests.clear();
  scanner_.filter_duplicates = filter_duplicates;
  scanner_.duration = duration_ms;
  scanner_.period = period_ms;

  auto now = std::chrono::steady_clock::now();

  // At the end of a single scan (Duration non-zero but Period zero), an
  // HCI_LE_Scan_Timeout event shall be generated.
  if (duration != 0) {
    scanner_.timeout = now + scanner_.duration;
  }
  if (period != 0) {
    scanner_.periodical_timeout = now + scanner_.period;
  }

  return ErrorCode::SUCCESS;
}

// =============================================================================
//  LE Legacy Connection
// =============================================================================

// HCI LE Create Connection command (Vol 4, Part E § 7.8.12).
ErrorCode LeController::LeCreateConnection(
        uint16_t scan_interval, uint16_t scan_window,
        bluetooth::hci::InitiatorFilterPolicy initiator_filter_policy, AddressWithType peer_address,
        bluetooth::hci::OwnAddressType own_address_type, uint16_t connection_interval_min,
        uint16_t connection_interval_max, uint16_t max_latency, uint16_t supervision_timeout,
        uint16_t min_ce_length, uint16_t max_ce_length) {
  // Legacy advertising commands are disallowed when extended advertising
  // commands were used since the last reset.
  if (!SelectLegacyAdvertising()) {
    INFO(id_,
         "legacy advertising command rejected because extended advertising"
         " is being used");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host issues this command when another HCI_LE_Create_Connection
  // command is pending in the Controller, the Controller shall return the
  // error code Command Disallowed (0x0C).
  if (initiator_.IsEnabled()) {
    INFO(id_, "initiator is currently enabled");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // Note: no explicit error code stated for invalid interval and window
  // values but assuming Unsupported Feature or Parameter Value (0x11)
  // error code based on similar advertising command.
  if (scan_interval < 0x4 || scan_interval > 0x4000 || scan_window < 0x4 || scan_window > 0x4000) {
    INFO(id_,
         "scan_interval (0x{:04x}) and/or "
         "scan_window (0x{:04x}) are outside the range"
         " of supported values (0x4 - 0x4000)",
         scan_interval, scan_window);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // The LE_Scan_Window parameter shall be set to a value smaller or equal to
  // the value set for the LE_Scan_Interval parameter.
  if (scan_interval < scan_window) {
    INFO(id_, "scan_window (0x{:04x}) is larger than scan_interval (0x{:04x})", scan_window,
         scan_interval);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // Note: no explicit error code stated for invalid connection interval
  // values but assuming Unsupported Feature or Parameter Value (0x11)
  // error code based on similar advertising command.
  if (connection_interval_min < 0x6 || connection_interval_min > 0x0c80 ||
      connection_interval_max < 0x6 || connection_interval_max > 0x0c80) {
    INFO(id_,
         "connection_interval_min (0x{:04x}) and/or "
         "connection_interval_max (0x{:04x}) are outside the range"
         " of supported values (0x6 - 0x0c80)",
         connection_interval_min, connection_interval_max);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // The Connection_Interval_Min parameter shall not be greater than the
  // Connection_Interval_Max parameter.
  if (connection_interval_max < connection_interval_min) {
    INFO(id_,
         "connection_interval_min (0x{:04x}) is larger than"
         " connection_interval_max (0x{:04x})",
         connection_interval_min, connection_interval_max);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // Note: no explicit error code stated for invalid max_latency
  // values but assuming Unsupported Feature or Parameter Value (0x11)
  // error code based on similar advertising command.
  if (max_latency > 0x01f3) {
    INFO(id_,
         "max_latency (0x{:04x}) is outside the range"
         " of supported values (0x0 - 0x01f3)",
         max_latency);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // Note: no explicit error code stated for invalid supervision timeout
  // values but assuming Unsupported Feature or Parameter Value (0x11)
  // error code based on similar advertising command.
  if (supervision_timeout < 0xa || supervision_timeout > 0x0c80) {
    INFO(id_,
         "supervision_timeout (0x{:04x}) is outside the range"
         " of supported values (0xa - 0x0c80)",
         supervision_timeout);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // The Supervision_Timeout in milliseconds shall be larger than
  // (1 + Max_Latency) * Connection_Interval_Max * 2, where
  // Connection_Interval_Max is given in milliseconds.
  milliseconds min_supervision_timeout =
          duration_cast<milliseconds>((1 + max_latency) * slots(2 * connection_interval_max) * 2);
  if (supervision_timeout * 10ms < min_supervision_timeout) {
    INFO(id_,
         "supervision_timeout ({} ms) is smaller that the minimal supervision "
         "timeout allowed by connection_interval_max and max_latency ({} ms)",
         supervision_timeout * 10, static_cast<unsigned>(min_supervision_timeout / 1ms));
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // TODO: additional checks would apply in the case of a LE only Controller
  // with no configured public device address.

  // If the Own_Address_Type parameter is set to 0x01 and the random
  // address for the device has not been initialized using the
  // HCI_LE_Set_Random_Address command, the Controller shall return the
  // error code Invalid HCI Command Parameters (0x12).
  if (own_address_type == OwnAddressType::RANDOM_DEVICE_ADDRESS &&
      random_address_ == Address::kEmpty) {
    INFO(id_,
         "own_address_type is Random_Device_Address but the Random_Address"
         " has not been initialized");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the Own_Address_Type parameter is set to 0x03, the
  // Initiator_Filter_Policy parameter is set to 0x00, the controller's
  // resolving list did not contain matching entry, and the random address for
  // the device has not been initialized using the HCI_LE_Set_Random_Address
  // command, the Controller shall return the error code
  // Invalid HCI Command Parameters (0x12).
  if (own_address_type == OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS &&
      initiator_filter_policy == InitiatorFilterPolicy::USE_PEER_ADDRESS &&
      !GenerateResolvablePrivateAddress(peer_address, IrkSelection::Local) &&
      random_address_ == Address::kEmpty) {
    INFO(id_,
         "own_address_type is Resolvable_Or_Random_Address but the"
         " Resolving_List does not contain a matching entry and the"
         " Random_Address is not initialized");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  initiator_.connect_enable = true;
  initiator_.initiator_filter_policy = initiator_filter_policy;
  initiator_.peer_address = peer_address;
  initiator_.own_address_type = own_address_type;
  initiator_.le_1m_phy.enabled = true;
  initiator_.le_1m_phy.scan_interval = scan_interval;
  initiator_.le_1m_phy.scan_window = scan_window;
  initiator_.le_1m_phy.connection_interval_min = connection_interval_min;
  initiator_.le_1m_phy.connection_interval_max = connection_interval_max;
  initiator_.le_1m_phy.max_latency = max_latency;
  initiator_.le_1m_phy.supervision_timeout = supervision_timeout;
  initiator_.le_1m_phy.min_ce_length = min_ce_length;
  initiator_.le_1m_phy.max_ce_length = max_ce_length;
  initiator_.le_2m_phy.enabled = false;
  initiator_.le_coded_phy.enabled = false;
  initiator_.pending_connect_request = {};
  return ErrorCode::SUCCESS;
}

// HCI LE Create Connection Cancel command (Vol 4, Part E § 7.8.12).
ErrorCode LeController::LeCreateConnectionCancel() {
  // If no HCI_LE_Create_Connection or HCI_LE_Extended_Create_Connection
  // command is pending, then the Controller shall return the error code
  // Command Disallowed (0x0C).
  if (!initiator_.IsEnabled()) {
    INFO(id_, "initiator is currently disabled");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the cancellation was successful then, after the HCI_Command_Complete
  // event for the HCI_LE_Create_Connection_Cancel command, either an LE
  // Connection Complete or an HCI_LE_Enhanced_Connection_Complete event
  // shall be generated. In either case, the event shall be sent with the error
  // code Unknown Connection Identifier (0x02).
  if (IsLeEventUnmasked(SubeventCode::LE_ENHANCED_CONNECTION_COMPLETE_V1)) {
    ScheduleTask(0ms, [this] {
      send_event_(bluetooth::hci::LeEnhancedConnectionCompleteV1Builder(
              ErrorCode::UNKNOWN_CONNECTION, 0, Role::CENTRAL, AddressType::PUBLIC_DEVICE_ADDRESS,
              Address(), Address(), Address(), 0, 0, 0, bluetooth::hci::ClockAccuracy::PPM_500));
    });
  } else if (IsLeEventUnmasked(SubeventCode::LE_CONNECTION_COMPLETE)) {
    ScheduleTask(0ms, [this] {
      send_event_(bluetooth::hci::LeConnectionCompleteBuilder(
              ErrorCode::UNKNOWN_CONNECTION, 0, Role::CENTRAL, AddressType::PUBLIC_DEVICE_ADDRESS,
              Address(), 0, 0, 0, bluetooth::hci::ClockAccuracy::PPM_500));
    });
  }

  initiator_.Disable();
  return ErrorCode::SUCCESS;
}

// =============================================================================
//  LE Extended Connection
// =============================================================================

// HCI LE Extended Create Connection command (Vol 4, Part E § 7.8.66).
ErrorCode LeController::LeExtendedCreateConnection(
        bluetooth::hci::InitiatorFilterPolicy initiator_filter_policy,
        bluetooth::hci::OwnAddressType own_address_type, AddressWithType peer_address,
        uint8_t initiating_phys,
        std::vector<bluetooth::hci::InitiatingPhyParameters> initiating_phy_parameters) {
  // Extended advertising commands are disallowed when legacy advertising
  // commands were used since the last reset.
  if (!SelectExtendedAdvertising()) {
    INFO(id_,
         "extended advertising command rejected because legacy advertising"
         " is being used");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host issues this command when another
  // HCI_LE_Extended_Create_Connection command is pending in the Controller,
  // the Controller shall return the error code Command Disallowed (0x0C).
  if (initiator_.IsEnabled()) {
    INFO(id_, "initiator is currently enabled");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host specifies a PHY that is not supported by the Controller,
  // including a bit that is reserved for future use, the latter should return
  // the error code Unsupported Feature or Parameter Value (0x11).
  if ((initiating_phys & 0xf8) != 0) {
    INFO(id_,
         "initiating_phys ({:02x}) enables PHYs that are not supported by"
         " the controller",
         initiating_phys);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // TODO(c++20) std::popcount
  if (__builtin_popcount(initiating_phys) != int(initiating_phy_parameters.size())) {
    INFO(id_,
         "initiating_phy_parameters ({})"
         " does not match initiating_phys ({:02x})",
         initiating_phy_parameters.size(), initiating_phys);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the Initiating_PHYs parameter does not have at least one bit set for a
  // PHY allowed for scanning on the primary advertising physical channel, the
  // Controller shall return the error code
  // Invalid HCI Command Parameters (0x12).
  if (initiating_phys == 0) {
    INFO(id_, "initiating_phys is empty");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  for (auto const& parameter : initiating_phy_parameters) {
    // Note: no explicit error code stated for invalid interval and window
    // values but assuming Unsupported Feature or Parameter Value (0x11)
    // error code based on similar advertising command.
    if (parameter.scan_interval_ < 0x4 || parameter.scan_interval_ > 0x4000 ||
        parameter.scan_window_ < 0x4 || parameter.scan_window_ > 0x4000) {
      INFO(id_,
           "scan_interval (0x{:04x}) and/or "
           "scan_window (0x{:04x}) are outside the range"
           " of supported values (0x4 - 0x4000)",
           parameter.scan_interval_, parameter.scan_window_);
      return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
    }

    // The LE_Scan_Window parameter shall be set to a value smaller or equal to
    // the value set for the LE_Scan_Interval parameter.
    if (parameter.scan_interval_ < parameter.scan_window_) {
      INFO(id_, "scan_window (0x{:04x}) is larger than scan_interval (0x{:04x})",
           parameter.scan_window_, parameter.scan_interval_);
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }

    // Note: no explicit error code stated for invalid connection interval
    // values but assuming Unsupported Feature or Parameter Value (0x11)
    // error code based on similar advertising command.
    if (parameter.connection_interval_min_ < 0x6 || parameter.connection_interval_min_ > 0x0c80 ||
        parameter.connection_interval_max_ < 0x6 || parameter.connection_interval_max_ > 0x0c80) {
      INFO(id_,
           "connection_interval_min (0x{:04x}) and/or "
           "connection_interval_max (0x{:04x}) are outside the range"
           " of supported values (0x6 - 0x0c80)",
           parameter.connection_interval_min_, parameter.connection_interval_max_);
      return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
    }

    // The Connection_Interval_Min parameter shall not be greater than the
    // Connection_Interval_Max parameter.
    if (parameter.connection_interval_max_ < parameter.connection_interval_min_) {
      INFO(id_,
           "connection_interval_min (0x{:04x}) is larger than"
           " connection_interval_max (0x{:04x})",
           parameter.connection_interval_min_, parameter.connection_interval_max_);
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }

    // Note: no explicit error code stated for invalid max_latency
    // values but assuming Unsupported Feature or Parameter Value (0x11)
    // error code based on similar advertising command.
    if (parameter.max_latency_ > 0x01f3) {
      INFO(id_,
           "max_latency (0x{:04x}) is outside the range"
           " of supported values (0x0 - 0x01f3)",
           parameter.max_latency_);
      return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
    }

    // Note: no explicit error code stated for invalid supervision timeout
    // values but assuming Unsupported Feature or Parameter Value (0x11)
    // error code based on similar advertising command.
    if (parameter.supervision_timeout_ < 0xa || parameter.supervision_timeout_ > 0x0c80) {
      INFO(id_,
           "supervision_timeout (0x{:04x}) is outside the range"
           " of supported values (0xa - 0x0c80)",
           parameter.supervision_timeout_);
      return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
    }

    // The Supervision_Timeout in milliseconds shall be larger than
    // (1 + Max_Latency) * Connection_Interval_Max * 2, where
    // Connection_Interval_Max is given in milliseconds.
    milliseconds min_supervision_timeout = duration_cast<milliseconds>(
            (1 + parameter.max_latency_) * slots(2 * parameter.connection_interval_max_) * 2);
    if (parameter.supervision_timeout_ * 10ms < min_supervision_timeout) {
      INFO(id_,
           "supervision_timeout ({} ms) is smaller that the minimal supervision "
           "timeout allowed by connection_interval_max and max_latency ({} ms)",
           parameter.supervision_timeout_ * 10,
           static_cast<unsigned>(min_supervision_timeout / 1ms));
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }
  }

  // TODO: additional checks would apply in the case of a LE only Controller
  // with no configured public device address.

  // If the Own_Address_Type parameter is set to 0x01 and the random
  // address for the device has not been initialized using the
  // HCI_LE_Set_Random_Address command, the Controller shall return the
  // error code Invalid HCI Command Parameters (0x12).
  if (own_address_type == OwnAddressType::RANDOM_DEVICE_ADDRESS &&
      random_address_ == Address::kEmpty) {
    INFO(id_,
         "own_address_type is Random_Device_Address but the Random_Address"
         " has not been initialized");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the Own_Address_Type parameter is set to 0x03, the
  // Initiator_Filter_Policy parameter is set to 0x00, the controller's
  // resolving list did not contain matching entry, and the random address for
  // the device has not been initialized using the HCI_LE_Set_Random_Address
  // command, the Controller shall return the error code
  // Invalid HCI Command Parameters (0x12).
  if (own_address_type == OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS &&
      initiator_filter_policy == InitiatorFilterPolicy::USE_PEER_ADDRESS &&
      !GenerateResolvablePrivateAddress(peer_address, IrkSelection::Local) &&
      random_address_ == Address::kEmpty) {
    INFO(id_,
         "own_address_type is Resolvable_Or_Random_Address but the"
         " Resolving_List does not contain a matching entry and the"
         " Random_Address is not initialized");
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  initiator_.connect_enable = true;
  initiator_.initiator_filter_policy = initiator_filter_policy;
  initiator_.peer_address = peer_address;
  initiator_.own_address_type = own_address_type;
  initiator_.pending_connect_request = {};

  initiator_.le_1m_phy.enabled = false;
  initiator_.le_2m_phy.enabled = false;
  initiator_.le_coded_phy.enabled = false;
  int offset = 0;

  if (initiating_phys & 0x1) {
    initiator_.le_1m_phy = Initiator::PhyParameters{
            .enabled = true,
            .scan_interval = initiating_phy_parameters[offset].scan_interval_,
            .scan_window = initiating_phy_parameters[offset].scan_window_,
            .connection_interval_min = initiating_phy_parameters[offset].connection_interval_min_,
            .connection_interval_max = initiating_phy_parameters[offset].connection_interval_max_,
            .max_latency = initiating_phy_parameters[offset].max_latency_,
            .supervision_timeout = initiating_phy_parameters[offset].supervision_timeout_,
            .min_ce_length = initiating_phy_parameters[offset].min_ce_length_,
            .max_ce_length = initiating_phy_parameters[offset].max_ce_length_,
    };
    offset++;
  }

  if (initiating_phys & 0x2) {
    initiator_.le_2m_phy = Initiator::PhyParameters{
            .enabled = true,
            .scan_interval = initiating_phy_parameters[offset].scan_interval_,
            .scan_window = initiating_phy_parameters[offset].scan_window_,
            .connection_interval_min = initiating_phy_parameters[offset].connection_interval_min_,
            .connection_interval_max = initiating_phy_parameters[offset].connection_interval_max_,
            .max_latency = initiating_phy_parameters[offset].max_latency_,
            .supervision_timeout = initiating_phy_parameters[offset].supervision_timeout_,
            .min_ce_length = initiating_phy_parameters[offset].min_ce_length_,
            .max_ce_length = initiating_phy_parameters[offset].max_ce_length_,
    };
    offset++;
  }

  if (initiating_phys & 0x4) {
    initiator_.le_coded_phy = Initiator::PhyParameters{
            .enabled = true,
            .scan_interval = initiating_phy_parameters[offset].scan_interval_,
            .scan_window = initiating_phy_parameters[offset].scan_window_,
            .connection_interval_min = initiating_phy_parameters[offset].connection_interval_min_,
            .connection_interval_max = initiating_phy_parameters[offset].connection_interval_max_,
            .max_latency = initiating_phy_parameters[offset].max_latency_,
            .supervision_timeout = initiating_phy_parameters[offset].supervision_timeout_,
            .min_ce_length = initiating_phy_parameters[offset].min_ce_length_,
            .max_ce_length = initiating_phy_parameters[offset].max_ce_length_,
    };
    offset++;
  }

  return ErrorCode::SUCCESS;
}

// HCI LE Read Remote Transmit Power Level (Vol 4, Part E § 7.8.118).
ErrorCode LeController::LeReadRemoteTransmitPowerLevel(uint16_t connection_handle, uint8_t phy) {
  // If the Connection_Handle parameter does not identify a current ACL connection, the
  // Controller shall return the error code Unknown Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    INFO(id_, "unknown connection_handle (0x{:06x})", connection_handle);
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  // If the Host sets PHY to a value that the Controller does not support, including a value that
  // is reserved for future use, the Controller shall return the error code Unsupported Feature or
  // Parameter Value (0x11).
  // TODO

  // TODO: RootCanal does not emulate transmit power, there is no active reporting yet.
  ScheduleTask(kNoDelayMs, [=, this]() {
    send_event_(bluetooth::hci::LeTransmitPowerReportingBuilder(
            ErrorCode::SUCCESS, connection_handle,
            bluetooth::hci::ReportingReason::READ_COMMAND_COMPLETE, phy,
            /*transmit_power_level*/ 0,
            /*transmit_power_level_flag*/ 0,
            /*delta*/ 0x7f));
  });

  return ErrorCode::SUCCESS;
}

// HCI LE Set Transmit Power Reporting Enable command (Vol 4, Part E § 7.8.121).
ErrorCode LeController::LeSetTransmitPowerReportingEnable(uint16_t connection_handle,
                                                          uint8_t /*local_enable*/,
                                                          uint8_t /*remote_enable*/) {
  // If the Connection_Handle parameter does not identify a current ACL connection, the
  // Controller shall return the error code Unknown Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    INFO(id_, "unknown connection_handle (0x{:06x})", connection_handle);
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  // TODO: RootCanal does not emulate transmit power, there is no active reporting yet.
  return ErrorCode::SUCCESS;
}

// =============================================================================
//  LE Connection Subrating
// =============================================================================

// HCI LE Set Default Subrate command (Vol 4, Part E § 7.8.123).
ErrorCode LeController::LeSetDefaultSubrate(uint16_t subrate_min, uint16_t subrate_max,
                                            uint16_t max_latency, uint16_t continuation_number,
                                            uint16_t supervision_timeout) {
  // Note: no explicit error code stated for invalid values but assuming
  // Unsupported Feature or Parameter Value (0x11) error code based on similar commands.

  if (subrate_min < 0x0001 || subrate_min > 0x01f4) {
    INFO(id_,
         "subrate_min (0x{:04x}) is outside the range"
         " of supported values (0x0001 - 0x01f4)",
         subrate_min);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (subrate_max < 0x0001 || subrate_max > 0x01f4) {
    INFO(id_,
         "subrate_max (0x{:04x}) is outside the range"
         " of supported values (0x0001 - 0x01f4)",
         subrate_max);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (subrate_min > subrate_max) {
    INFO(id_, "subrate_min (0x{:04x}) is larger than subrate_max (0x{:04x})", subrate_min,
         subrate_max);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (max_latency > 0x01f3) {
    INFO(id_,
         "max_latency (0x{:04x}) is outside the range"
         " of supported values (0x0000 - 0x01f3)",
         max_latency);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (continuation_number > 0x01f3) {
    INFO(id_,
         "continuation_number (0x{:04x}) is outside the range"
         " of supported values (0x0000 - 0x01f3)",
         continuation_number);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (supervision_timeout < 0x000a || supervision_timeout > 0x0c80) {
    INFO(id_,
         "supervision_timeout (0x{:04x}) is outside the range"
         " of supported values (0x000a - 0x0c80)",
         supervision_timeout);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  default_subrate_parameters_ = LeAclSubrateParameters{
          .subrate_min = subrate_min,
          .subrate_max = subrate_max,
          .max_latency = max_latency,
          .continuation_number = continuation_number,
          .supervision_timeout = supervision_timeout,
  };

  return ErrorCode::SUCCESS;
}

// HCI LE Subrate Request command (Vol 4, Part E § 7.8.124).
ErrorCode LeController::LeSubrateRequest(uint16_t connection_handle, uint16_t subrate_min,
                                         uint16_t subrate_max, uint16_t max_latency,
                                         uint16_t continuation_number,
                                         uint16_t supervision_timeout) {
  // If the Connection_Handle parameter does not identify a current ACL connection, the
  // Controller shall return the error code Unknown Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    INFO(id_, "unknown connection_handle (0x{:06x})", connection_handle);
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // Note: no explicit error code stated for invalid values but assuming
  // Unsupported Feature or Parameter Value (0x11) error code based on similar commands.

  if (subrate_min < 0x0001 || subrate_min > 0x01f4) {
    INFO(id_,
         "subrate_min (0x{:04x}) is outside the range"
         " of supported values (0x0001 - 0x01f4)",
         subrate_min);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (subrate_max < 0x0001 || subrate_max > 0x01f4) {
    INFO(id_,
         "subrate_max (0x{:04x}) is outside the range"
         " of supported values (0x0001 - 0x01f4)",
         subrate_max);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // If the Host issues this command with Subrate_Max less than Subrate_Min, the
  // Controller shall return the error code Invalid HCI Command Parameters (0x12).
  if (subrate_min > subrate_max) {
    INFO(id_, "subrate_min (0x{:04x}) is larger than subrate_max (0x{:04x})", subrate_min,
         subrate_max);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  if (max_latency > 0x01f3) {
    INFO(id_,
         "max_latency (0x{:04x}) is outside the range"
         " of supported values (0x0000 - 0x01f3)",
         max_latency);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (continuation_number > 0x01f3) {
    INFO(id_,
         "continuation_number (0x{:04x}) is outside the range"
         " of supported values (0x0000 - 0x01f3)",
         continuation_number);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (supervision_timeout < 0x000a || supervision_timeout > 0x0c80) {
    INFO(id_,
         "supervision_timeout (0x{:04x}) is outside the range"
         " of supported values (0x000a - 0x0c80)",
         supervision_timeout);
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // If the Host issues this command with parameters such that
  // Subrate_Max × (Max_Latency + 1) is greater than 500 or the current connection interval
  // × Subrate_Max × (Max_Latency + 1) is greater than or equal to half the
  // Supervision_Timeout parameter, the Controller shall return the error code
  // Invalid HCI Command Parameters (0x12).
  if (subrate_max * (max_latency + 1) > 500) {
    INFO(id_, "subrate_max (0x{:04x}) x (max_latency (0x{:04x}) + 1) is greater than 500",
         subrate_max, max_latency);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  if (connection.parameters.conn_interval * subrate_max * (max_latency + 1) >=
      supervision_timeout / 2) {
    INFO(id_,
         "connInterval (0x{:04x}) x subrate_max (0x{:04x}) x (max_latency (0x{:04x}) + 1)"
         " is greater than or equal to supervision_timeout (0x{:04x}) / 2",
         connection.parameters.conn_interval, subrate_max, max_latency, supervision_timeout);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the Host issues this command with Continuation_Number greater than or equal to
  // Subrate_Max, then the Controller shall return the error code Invalid HCI Command
  // Parameters (0x12).
  if (continuation_number >= subrate_max) {
    INFO(id_, "continuation_number (0x{:04x}) is larger than subrate_max (0x{:04x})",
         continuation_number, subrate_max);
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  if (connection.role == bluetooth::hci::Role::CENTRAL) {
    // If the Central's Host issues this command when the Connection Subrating
    // (Host Support) bit is not set in the Peripheral's FeatureSet, the Controller
    // shall return the error code Unsupported Remote Feature (0x1A).
    // TODO: implement when the peripheral feature set is tracked in the ACL connection object.

    // If this command is issued on the Central, the following rules shall apply
    // when the Controller initiates the Connection Subrate Update procedure
    // (see [Vol 6] Part B, Section 5.1.19):
    //     - The Peripheral latency shall be less than or equal to Max_Latency.
    //     - The subrate factor shall be between Subrate_Min and Subrate_Max.
    //     - The continuation number shall be equal to the lesser of
    //       Continuation_Number and (subrate factor - 1).
    //     - The connection supervision timeout shall be equal to Supervision_Timeout.

    // As Central, it is allowed to directly send
    // LL_SUBRATE_IND to update the parameters.
    SendLeLinkLayerPacket(LlSubrateIndBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::SUCCESS), subrate_max,
            /* subrate_base_event */ 0, max_latency, continuation_number, supervision_timeout));

    // Update the connection parameters.
    connection.parameters.conn_subrate_factor = subrate_max;
    connection.parameters.conn_continuation_number = continuation_number;
    connection.parameters.conn_peripheral_latency = max_latency;
    connection.parameters.conn_supervision_timeout = supervision_timeout;

    // If this command is issued on the Central, it also sets the acceptable parameters
    // for requests from the Peripheral (see [Vol 6] Part B, Section 5.1.20). The acceptable
    // parameters set by this command override those provided via the HCI_LE_Set_Default_Subrate
    // command or any values set by previous uses of this command on the same connection.
    connection.subrate_parameters = LeAclSubrateParameters{
            .subrate_min = subrate_min,
            .subrate_max = subrate_max,
            .max_latency = max_latency,
            .continuation_number = continuation_number,
            .supervision_timeout = supervision_timeout,
    };

    if (IsLeEventUnmasked(SubeventCode::LE_SUBRATE_CHANGE)) {
      ScheduleTask(kNoDelayMs, [=, this]() {
        send_event_(bluetooth::hci::LeSubrateChangeBuilder(
                ErrorCode::SUCCESS, connection_handle, subrate_max, max_latency,
                continuation_number, supervision_timeout));
      });
    }
  } else {
    // Send LL_SUBRATE_REQ and wait for LL_SUBRATE_IND in return.
    SendLeLinkLayerPacket(LlSubrateReqBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(), subrate_min,
            subrate_max, max_latency, continuation_number, supervision_timeout));
  }

  return ErrorCode::SUCCESS;
}

void LeController::IncomingLlSubrateReq(LeAclConnection& connection,
                                        model::packets::LinkLayerPacketView incoming) {
  auto subrate_req = model::packets::LlSubrateReqView::Decode(incoming);
  ASSERT(subrate_req.has_value());
  ASSERT(connection.role == bluetooth::hci::Role::CENTRAL);

  LeAclSubrateParameters subrate_parameters = connection.subrate_parameters;
  uint16_t subrate_factor_min = subrate_req->GetSubrateFactorMin();
  uint16_t subrate_factor_max = subrate_req->GetSubrateFactorMax();
  uint16_t max_latency = subrate_req->GetMaxLatency();
  uint16_t continuation_number = subrate_req->GetContinuationNumber();
  uint16_t timeout = subrate_req->GetTimeout();

  ErrorCode status = ErrorCode::SUCCESS;

  // Validate parameters according to the rules set in
  // section 5.1.20. Connection Subrate Request procedure.
  if (subrate_factor_max < subrate_parameters.subrate_min ||
      subrate_factor_min > subrate_parameters.subrate_max) {
    INFO(id_, "rejecting LL_Subrate_Req because of incompatible subrate_factor requirement");
    status = ErrorCode::INVALID_LMP_OR_LL_PARAMETERS;
  }

  if (max_latency > subrate_parameters.max_latency) {
    INFO(id_, "rejecting LL_Subrate_Req because of incompatible max_latency requirement");
    status = ErrorCode::INVALID_LMP_OR_LL_PARAMETERS;
  }

  if (timeout > subrate_parameters.supervision_timeout) {
    INFO(id_, "rejecting LL_Subrate_Req because of incompatible timeout requirement");
    status = ErrorCode::INVALID_LMP_OR_LL_PARAMETERS;
  }

  if (max_latency > subrate_parameters.max_latency) {
    INFO(id_, "rejecting LL_Subrate_Req because of incompatible max_latency requirement");
    status = ErrorCode::INVALID_LMP_OR_LL_PARAMETERS;
  }

  if (connection.parameters.conn_interval * subrate_factor_min * (max_latency + 1) * 2 < timeout) {
    INFO(id_, "rejecting LL_Subrate_Req because of incompatible timeout requirement");
    status = ErrorCode::INVALID_LMP_OR_LL_PARAMETERS;
  }

  if (status != ErrorCode::SUCCESS) {
    SendLeLinkLayerPacket(LlSubrateIndBuilder(connection.own_address.GetAddress(),
                                              connection.address.GetAddress(),
                                              static_cast<uint8_t>(status), 0, 0, 0, 0, 0));
    return;
  }

  // If the Central accepts the Peripheral’s request, then the new connSubrateFactor shall be
  // between Subrate_Min_acc and Subrate_Max_acc and shall also be between SubrateFactorMin_req and
  // SubrateFactorMax_req.
  uint16_t subrate_factor = std::min(subrate_factor_max, subrate_parameters.subrate_max);

  // If the Central accepts the Peripheral’s request, then the new connContinuationNumber shall
  // equal
  //  min(max(Continuation_Number_acc, ContinuationNumber_req), (new connSubrateFactor) - 1).
  continuation_number =
          std::min<uint16_t>(std::max(continuation_number, subrate_parameters.continuation_number),
                             subrate_factor - 1);

  // If the Central accepts the Peripheral’s request, then the new connPeripheralLatency shall be
  // less than or equal to min(Max_Latency_req, Max_Latency_acc),
  uint16_t perihperal_latency = std::min(max_latency, subrate_parameters.max_latency);

  // If the Central accepts the Peripheral’s request, then the new connSupervisionTimeout shall
  // equal min(Timeout_req, Supervision_Timeout_acc).
  uint16_t supervision_timeout = std::min(timeout, subrate_parameters.supervision_timeout);

  // Update the local connection parameters.
  connection.parameters.conn_subrate_factor = subrate_factor;
  connection.parameters.conn_continuation_number = continuation_number;
  connection.parameters.conn_peripheral_latency = perihperal_latency;
  connection.parameters.conn_supervision_timeout = supervision_timeout;

  if (IsLeEventUnmasked(SubeventCode::LE_SUBRATE_CHANGE)) {
    ScheduleTask(kNoDelayMs, [=, this]() {
      send_event_(bluetooth::hci::LeSubrateChangeBuilder(ErrorCode::SUCCESS, connection.handle,
                                                         subrate_factor, perihperal_latency,
                                                         continuation_number, supervision_timeout));
    });
  }

  SendLeLinkLayerPacket(LlSubrateIndBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          static_cast<uint8_t>(status), subrate_factor, /* subrate_base_event */ 0,
          perihperal_latency, continuation_number, supervision_timeout));
}

void LeController::IncomingLlSubrateInd(LeAclConnection& connection,
                                        model::packets::LinkLayerPacketView incoming) {
  auto subrate_ind = model::packets::LlSubrateIndView::Decode(incoming);
  ASSERT(subrate_ind.has_value());
  ASSERT(connection.role == bluetooth::hci::Role::PERIPHERAL);

  uint16_t subrate_factor = subrate_ind->GetSubrateFactor();
  uint16_t latency = subrate_ind->GetLatency();
  uint16_t continuation_number = subrate_ind->GetContinuationNumber();
  uint16_t timeout = subrate_ind->GetTimeout();
  ErrorCode status = static_cast<ErrorCode>(subrate_ind->GetStatus());

  if (status == ErrorCode::SUCCESS) {
    // Update the local connection parameters on success.
    connection.parameters.conn_subrate_factor = subrate_factor;
    connection.parameters.conn_continuation_number = continuation_number;
    connection.parameters.conn_peripheral_latency = latency;
    connection.parameters.conn_supervision_timeout = timeout;
  }

  if (IsLeEventUnmasked(SubeventCode::LE_SUBRATE_CHANGE)) {
    ScheduleTask(kNoDelayMs, [=, this]() {
      send_event_(bluetooth::hci::LeSubrateChangeBuilder(status, connection.handle, subrate_factor,
                                                         latency, continuation_number, timeout));
    });
  }
}

ErrorCode LeController::LeCsReadRemoteSupportedCapabilities(uint16_t connection_handle) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // If the Host issues this command when the local or remote Channel Sounding (Host Support)
  // feature bit (see [Vol 6] Part B, Section 4.6.33.4) is not set, then the Controller shall return
  // the error code Command Disallowed (0x0C).
  if (!channel_sounding_host_support_ ||
      (connection.remote_supported_features.has_value() &&
       (connection.remote_supported_features.value() &
        static_cast<uint64_t>(bluetooth::hci::LLFeaturesBits::CHANNEL_SOUNDING_HOST_SUPPORT)) ==
               0)) {
    return bluetooth::hci::ErrorCode::COMMAND_DISALLOWED;
  }

  if (connection.cs_parameters.remote_cs_capabilities.has_value()) {
    auto const& caps = connection.cs_parameters.remote_cs_capabilities.value();
    if (IsLeEventUnmasked(SubeventCode::LE_CS_READ_REMOTE_SUPPORTED_CAPABILITIES_COMPLETE)) {
      ScheduleTask(kNoDelayMs, [this, connection_handle = connection.handle, caps]() {
        send_event_(bluetooth::hci::LeCsReadRemoteSupportedCapabilitiesCompleteBuilder(
                ErrorCode::SUCCESS, connection_handle, caps.num_config_supported,
                caps.max_consecutive_procedures_supported, caps.num_antennae_supported,
                caps.max_antenna_paths_supported, caps.roles_supported, caps.modes_supported,
                caps.rtt_capability, caps.rtt_aa_only_n, caps.rtt_sounding_n,
                caps.rtt_random_sequence_n, caps.nadm_sounding_capability,
                caps.nadm_random_capability, caps.cs_sync_phys_supported,
                caps.subfeatures_supported, caps.t_ip1_times_supported, caps.t_ip2_times_supported,
                caps.t_fcs_times_supported, caps.t_pm_times_supported, caps.t_sw_time_supported,
                caps.tx_snr_capability));
      });
    }
    return ErrorCode::SUCCESS;
  }

  SendLeLinkLayerPacket(CreateCsCapabilitiesRequest(properties_, connection));

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsSetDefaultSettings(uint16_t connection_handle, uint8_t role_enable,
                                               uint8_t cs_sync_antenna_selection,
                                               int8_t max_tx_power) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // If the Host issues this command to disable a Role for which a valid
  // CS configuration is present, then the Controller shall return the error
  // code Invalid HCI Command Parameters (0x12).
  if (role_enable == 0 && !connection.cs_parameters.config_map.empty()) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the Role_Enable parameter is used to enable an unsupported role or the
  // CS_SYNC_Antenna_Selection parameter indicates an unsupported antenna
  // identifier, then the Controller shall return the error code Unsupported
  // Feature or Parameter Value (0x11).
  if ((role_enable & ~properties_.cs_local_supported_capabilities.roles_supported) != 0) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  uint8_t num_antennas = properties_.cs_local_supported_capabilities.num_antennae_supported;
  switch (static_cast<bluetooth::hci::CsSyncAntennaSelection>(cs_sync_antenna_selection)) {
    case bluetooth::hci::CsSyncAntennaSelection::ANTENNA_1:
    case bluetooth::hci::CsSyncAntennaSelection::ANTENNA_2:
    case bluetooth::hci::CsSyncAntennaSelection::ANTENNA_3:
    case bluetooth::hci::CsSyncAntennaSelection::ANTENNA_4:
      if (cs_sync_antenna_selection > num_antennas) {
        return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
      }
      break;
    case bluetooth::hci::CsSyncAntennaSelection::ANTENNAS_IN_ORDER:
    case bluetooth::hci::CsSyncAntennaSelection::ANTENNAS_IN_REPETITIVE_ORDER:
    case bluetooth::hci::CsSyncAntennaSelection::NO_RECOMMENDATION:
      break;
    default:
      return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  connection.cs_parameters.default_settings = {
          .role_enable = role_enable,
          .cs_sync_antenna_selection = cs_sync_antenna_selection,
          .max_tx_power = max_tx_power};
  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsReadRemoteFaeTable(uint16_t connection_handle) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  // If the Host issues this command when the Channel Sounding (Host Support) feature bit (see [Vol
  // 6] Part B, Section 4.6.33.4) is not set, then the Controller shall return the error code
  // Command Disallowed (0x0C).
  if (!channel_sounding_host_support_) {
    return bluetooth::hci::ErrorCode::COMMAND_DISALLOWED;
  }

  LeAclConnection const& connection = connections_.GetLeAclConnection(connection_handle);

  // If the remote Controller supports a Frequency Actuation Error of zero relative to its mode-0
  // transmissions in the reflector role (No_FAE bit set as described in [Vol 6] Part B, Section
  // 2.4.2.44), then the Controller shall return the error code Unsupported Feature or Parameter
  // Value (0x11).
  if (connection.cs_parameters.remote_cs_capabilities.has_value() &&
      (connection.cs_parameters.remote_cs_capabilities->subfeatures_supported & 0x02) != 0) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (connection.cs_parameters.remote_fae_table.has_value()) {
    if (IsLeEventUnmasked(SubeventCode::LE_CS_READ_REMOTE_FAE_TABLE_COMPLETE)) {
      ScheduleTask(kNoDelayMs,
                   [this, connection_handle = connection.handle,
                    remote_fae_table = connection.cs_parameters.remote_fae_table.value()]() {
                     send_event_(bluetooth::hci::LeCsReadRemoteFaeTableCompleteBuilder(
                             ErrorCode::SUCCESS, connection_handle, remote_fae_table));
                   });
    }
    return ErrorCode::SUCCESS;
  }

  SendLeLinkLayerPacket(model::packets::LlCsFaeReqBuilder(connection.own_address.GetAddress(),
                                                          connection.address.GetAddress()));

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsWriteCachedRemoteFaeTable(uint16_t connection_handle,
                                                      std::array<uint8_t, 72> remote_fae_table) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // If the remote Controller supports a Frequency Actuation Error of zero relative to its mode-0
  // transmissions in the reflector role (No_FAE bit set as described in [Vol 6] Part B,
  // Section 2.4.2.44), then the Controller shall return the error code Unsupported Feature or
  // Parameter Value (0x11).
  if (connection.cs_parameters.remote_cs_capabilities.has_value() &&
      (connection.cs_parameters.remote_cs_capabilities->subfeatures_supported & 0x02) != 0) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // If the Host issues this command after an LL_CS_FAE_RSP PDU has been received from the remote
  // Controller, then the Controller shall return the error code Command Disallowed (0x0C).
  if (connection.cs_parameters.remote_fae_table.has_value()) {
    return bluetooth::hci::ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host issues this command after a CS configuration has been
  // created in the local Controller, then the Controller shall return the
  // error code Command Disallowed (0x0C).
  if (!connection.cs_parameters.config_map.empty()) {
    return bluetooth::hci::ErrorCode::COMMAND_DISALLOWED;
  }

  connection.cs_parameters.remote_fae_table = remote_fae_table;

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsWriteCachedRemoteSupportedCapabilities(
        uint16_t connection_handle, uint8_t num_config_supported,
        uint16_t max_consecutive_procedures_supported, uint8_t num_antennae_supported,
        uint8_t max_antenna_paths_supported, uint8_t roles_supported, uint8_t modes_supported,
        uint8_t rtt_capability, uint8_t rtt_aa_only_n, uint8_t rtt_sounding_n,
        uint8_t rtt_random_sequence_n, uint16_t nadm_sounding_capability,
        uint16_t nadm_random_capability, uint8_t cs_sync_phys_supported,
        uint16_t subfeatures_supported, uint16_t t_ip1_times_supported,
        uint16_t t_ip2_times_supported, uint16_t t_fcs_times_supported,
        uint16_t t_pm_times_supported, uint8_t t_sw_time_supported, uint8_t tx_snr_capability) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  // If the Host issues this command when the Channel Sounding (Host Support) feature bit (see [Vol
  // 6] Part B, Section 4.6.33.4) is not set, then the Controller shall return the error code
  // Command Disallowed (0x0C)
  if (!channel_sounding_host_support_) {
    return bluetooth::hci::ErrorCode::COMMAND_DISALLOWED;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // If the Host issues this command after an LL_CS_CAPABILITIES_REQ or LL_CS_CAPABILITIES_RSP
  // PDU has been received from the remote Controller, then the Controller shall return the error
  // code Command Disallowed (0x0C).
  if (connection.cs_parameters.remote_cs_capabilities.has_value()) {
    return bluetooth::hci::ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host issues this command after a CS configuration has been created in the
  // local Controller, then the Controller shall return the error code Command Disallowed (0x0C).
  if (!connection.cs_parameters.config_map.empty()) {
    return bluetooth::hci::ErrorCode::COMMAND_DISALLOWED;
  }

  connection.cs_parameters.remote_cs_capabilities = CsLocalSupportedCapabilities{
          .num_config_supported = num_config_supported,
          .max_consecutive_procedures_supported = max_consecutive_procedures_supported,
          .num_antennae_supported = num_antennae_supported,
          .max_antenna_paths_supported = max_antenna_paths_supported,
          .roles_supported = roles_supported,
          .modes_supported = modes_supported,
          .rtt_capability = rtt_capability,
          .rtt_aa_only_n = rtt_aa_only_n,
          .rtt_sounding_n = rtt_sounding_n,
          .rtt_random_sequence_n = rtt_random_sequence_n,
          .nadm_sounding_capability = nadm_sounding_capability,
          .nadm_random_capability = nadm_random_capability,
          .cs_sync_phys_supported = cs_sync_phys_supported,
          .subfeatures_supported = subfeatures_supported,
          .t_ip1_times_supported = t_ip1_times_supported,
          .t_ip2_times_supported = t_ip2_times_supported,
          .t_fcs_times_supported = t_fcs_times_supported,
          .t_pm_times_supported = t_pm_times_supported,
          .t_sw_time_supported = t_sw_time_supported,
          .tx_snr_capability = tx_snr_capability};

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsCreateConfig(
        uint16_t connection_handle, uint8_t config_id,
        bluetooth::hci::CsCreateContext create_context,
        bluetooth::hci::CsMainModeType main_mode_type, bluetooth::hci::CsSubModeType sub_mode_type,
        uint8_t min_main_mode_steps, uint8_t max_main_mode_steps, uint8_t main_mode_repetition,
        uint8_t mode_0_steps, bluetooth::hci::CsRole role, bluetooth::hci::CsRttType rtt_type,
        bluetooth::hci::CsSyncPhy cs_sync_phy, std::array<uint8_t, 10> channel_map,
        uint8_t channel_map_repetition,
        bluetooth::hci::CsChannelSelectionType channel_selection_type,
        bluetooth::hci::CsCh3cShape ch3c_shape, uint8_t ch3c_jump, uint8_t reserved_) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // If the Host issues this command before a Channel Sounding Capability Exchange procedure has
  // been completed or an HCI_LE_CS_Write_Cached_Remote_Supported_Capabilities command has
  // been issued for the connection identified by the Connection_Handle parameter, then the
  // Controller may autonomously initiate the Channel Sounding Capability Exchange procedure.
  // Otherwise, the Controller shall return the error code Command Disallowed (0x0C).
  if (!connection.cs_parameters.remote_cs_capabilities.has_value()) {
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the Host issues this command with a Role not enabled by a prior
  // HCI_LE_CS_Set_Default_Settings command or with a set of parameters that are considered an
  // invalid configuration according to [Vol 6] Part H, then the Controller shall return the error
  // code Invalid HCI Command Parameters (0x12).

  bool role_enabled = connection.cs_parameters.default_settings.role_enable &
                      (role == bluetooth::hci::CsRole::INITIATOR ? 0x01 : 0x02);
  if (!role_enabled) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  if (config_id > 3) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  if (!(create_context == bluetooth::hci::CsCreateContext::LOCAL_CONTROLLER_ONLY ||
        create_context == bluetooth::hci::CsCreateContext::BOTH_LOCAL_AND_REMOTE_CONTROLLER)) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  if (main_mode_type != bluetooth::hci::CsMainModeType::MODE_1 &&
      main_mode_type != bluetooth::hci::CsMainModeType::MODE_2 &&
      main_mode_type != bluetooth::hci::CsMainModeType::MODE_3) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }
  if (sub_mode_type != bluetooth::hci::CsSubModeType::UNUSED &&
      (sub_mode_type != bluetooth::hci::CsSubModeType::MODE_1 &&
       sub_mode_type != bluetooth::hci::CsSubModeType::MODE_2 &&
       sub_mode_type != bluetooth::hci::CsSubModeType::MODE_3)) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }
  if (main_mode_repetition > 3) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }
  if (mode_0_steps < 1 || mode_0_steps > 3) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }
  // role is an enum, assume valid
  // rtt_type is an enum, assume valid
  // cs_sync_phy is an enum, assume valid
  if (channel_map_repetition < 1) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }
  // When the Channel_Selection_Type is set to 0x01, the Ch3c_Shape and the Ch3c_Jump parameters
  // shall each be set to the selected shape and channels to be skipped as described in [Vol 6]
  // Part- H, Section 4.1.4.2. Otherwise, the Ch3c_Shape and the Ch3c_Jump parameters shall be
  // ignored.
  if (channel_selection_type == bluetooth::hci::CsChannelSelectionType::TYPE_3C) {
    if (!(ch3c_shape == bluetooth::hci::CsCh3cShape::HAT_SHAPE ||
          ch3c_shape == bluetooth::hci::CsCh3cShape::X_SHAPE)) {
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }

    if (ch3c_jump < 2 || ch3c_jump > 8) {
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }
  }

  // When the Sub_Mode_Type parameter is set to 0xFF, the Min_Main_Mode_Steps and
  // Max_Main_Mode_Steps parameters are reserved for future use.
  if (sub_mode_type != bluetooth::hci::CsSubModeType::UNUSED) {
    if (min_main_mode_steps < 1 || max_main_mode_steps < 1 ||
        max_main_mode_steps < min_main_mode_steps) {
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }
  }

  // Channel Map Validation
  // Channels 0, 1, 23, 24, 25, 77, 78 shall be ignored and shall be set to zero.
  // At least 15 channels shall be enabled.
  std::array<uint8_t, 10> reserved_mask = {
          0b00000011,  // Channels 0, 1
          0b00000000,
          0b10000000,  // Channel 23
          0b00000011,  // Channels 24, 25
          0b00000000, 0b00000000, 0b00000000, 0b00000000, 0b00000000,
          0b01100000  // Channels 77, 78
  };

  int num_channels = 0;
  for (int i = 0; i < 10; ++i) {
    if ((channel_map[i] & reserved_mask[i]) != 0) {
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }
    num_channels += __builtin_popcount(channel_map[i]);
  }

  if (num_channels < 15) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // Valid combinations of Main_Mode_Type and Sub_Mode_Type
  bool valid_combination = false;
  if (sub_mode_type == bluetooth::hci::CsSubModeType::UNUSED) {
    valid_combination = true;
  } else {
    if (main_mode_type == bluetooth::hci::CsMainModeType::MODE_2 &&
        sub_mode_type == bluetooth::hci::CsSubModeType::MODE_1) {
      valid_combination = true;
    }
    if (main_mode_type == bluetooth::hci::CsMainModeType::MODE_2 &&
        sub_mode_type == bluetooth::hci::CsSubModeType::MODE_3) {
      valid_combination = true;
    }
    if (main_mode_type == bluetooth::hci::CsMainModeType::MODE_3 &&
        sub_mode_type == bluetooth::hci::CsSubModeType::MODE_2) {
      valid_combination = true;
    }
  }
  if (!valid_combination) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  if (reserved_ != 0) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // TODO : If the Host issues this command to update a CS configuration identified by the
  // Config_ID parameter that is already enabled using the HCI_LE_CS_Procedure_Enable command,
  // then the Controller shall return the error code Command Disallowed (0x0C).

  const auto& local_caps = properties_.cs_local_supported_capabilities;
  const auto& remote_caps = connection.cs_parameters.remote_cs_capabilities.value();

  //  If the Host issues this command with parameters that are not supported by the local or remote
  //  Controllers, then the Controller shall return the error code Unsupported Feature or Parameter
  //  Value (0x11).
  if (config_id >= local_caps.num_config_supported ||
      config_id >= remote_caps.num_config_supported) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // Check Role
  // 0x00: Initiator (Local) -> Reflector (Remote)
  // 0x01: Reflector (Local) -> Initiator (Remote)
  bool local_supports_role = false;
  bool remote_supports_role = false;
  local_supports_role = (local_caps.roles_supported & (1 << static_cast<uint8_t>(role)));
  remote_supports_role =
          (remote_caps.roles_supported & (role == bluetooth::hci::CsRole::INITIATOR ? 0x02 : 0x01));

  if (!local_supports_role || !remote_supports_role) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // Check Role enabled by Default Settings (Invalid HCI Command Parameters 0x12)

  // Check if modes are supported by local and remote
  // Modes_Supported: Bit 0 = Mode-3.
  auto check_mode_supported = [](bluetooth::hci::CsMainModeType mode, uint8_t supported_mask) {
    if (mode == bluetooth::hci::CsMainModeType::MODE_1 ||
        mode == bluetooth::hci::CsMainModeType::MODE_2) {
      return true;
    }
    if (mode == bluetooth::hci::CsMainModeType::MODE_3) {
      return (supported_mask & 0x01) != 0;
    }
    // Mode 1 and 2 are not represented in the Modes_Supported bitmask
    // (reserved bits).
    return false;
  };

  auto check_sub_mode_supported = [](bluetooth::hci::CsSubModeType mode, uint8_t supported_mask) {
    switch (mode) {
      case bluetooth::hci::CsSubModeType::UNUSED:
      case bluetooth::hci::CsSubModeType::MODE_1:
      case bluetooth::hci::CsSubModeType::MODE_2:
        return true;
      case bluetooth::hci::CsSubModeType::MODE_3:
        return (supported_mask & 0x01) != 0;
      default:
        return false;
    }
    return false;
  };

  if (!check_mode_supported(main_mode_type, local_caps.modes_supported) ||
      !check_mode_supported(main_mode_type, remote_caps.modes_supported)) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (sub_mode_type != bluetooth::hci::CsSubModeType::UNUSED) {
    if (!check_sub_mode_supported(sub_mode_type, local_caps.modes_supported) ||
        !check_sub_mode_supported(sub_mode_type, remote_caps.modes_supported)) {
      return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
    }
  }

  bool local_rtt_supported = false;
  bool remote_rtt_supported = false;
  switch (rtt_type) {
    case bluetooth::hci::CsRttType::RTT_AA_ONLY:
      local_rtt_supported = local_caps.rtt_aa_only_n != 0;
      remote_rtt_supported = remote_caps.rtt_aa_only_n != 0;
      break;
    case bluetooth::hci::CsRttType::RTT_WITH_32_BIT_SOUNDING_SEQUENCE:
    case bluetooth::hci::CsRttType::RTT_WITH_96_BIT_SOUNDING_SEQUENCE:
      local_rtt_supported = local_caps.rtt_sounding_n != 0;
      remote_rtt_supported = remote_caps.rtt_sounding_n != 0;
      break;
    case bluetooth::hci::CsRttType::RTT_WITH_32_BIT_RANDOM_SEQUENCE:
    case bluetooth::hci::CsRttType::RTT_WITH_64_BIT_RANDOM_SEQUENCE:
    case bluetooth::hci::CsRttType::RTT_WITH_96_BIT_RANDOM_SEQUENCE:
    case bluetooth::hci::CsRttType::RTT_WITH_128_BIT_RANDOM_SEQUENCE:
      local_rtt_supported = local_caps.rtt_random_sequence_n != 0;
      remote_rtt_supported = remote_caps.rtt_random_sequence_n != 0;
      break;
  }

  if (!local_rtt_supported || !remote_rtt_supported) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  bool local_phy_supported = false;
  bool remote_phy_supported = false;
  switch (cs_sync_phy) {
    case bluetooth::hci::CsSyncPhy::LE_1M_PHY:
      // LE 1M PHY is mandatory if CS is supported, and has no capability bit.
      local_phy_supported = true;
      remote_phy_supported = true;
      break;
    case bluetooth::hci::CsSyncPhy::LE_2M_PHY:
      // Checked against Bit 1 (0x02) of CS_SYNC_PHYs_Supported.
      local_phy_supported = (local_caps.cs_sync_phys_supported & 0x02) != 0;
      remote_phy_supported = (remote_caps.cs_sync_phys_supported & 0x02) != 0;
      break;
    case bluetooth::hci::CsSyncPhy::LE_2M_2BT_PHY:
      // Checked against Bit 2 (0x04) of CS_SYNC_PHYs_Supported.
      local_phy_supported = (local_caps.cs_sync_phys_supported & 0x04) != 0;
      remote_phy_supported = (remote_caps.cs_sync_phys_supported & 0x04) != 0;
      break;
  }

  if (!local_phy_supported || !remote_phy_supported) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  if (!(channel_selection_type == bluetooth::hci::CsChannelSelectionType::TYPE_3C ||
        channel_selection_type == bluetooth::hci::CsChannelSelectionType::TYPE_3B)) {
    return ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE;
  }

  // Update or Create Config
  LeCsConfig new_config = {.config_id = config_id,
                           .channel_map = channel_map,
                           .channel_map_repetition = channel_map_repetition,
                           .main_mode_type = static_cast<uint8_t>(main_mode_type),
                           .sub_mode_type = static_cast<uint8_t>(sub_mode_type),
                           .min_main_mode_steps = min_main_mode_steps,
                           .max_main_mode_steps = max_main_mode_steps,
                           .main_mode_repetition = main_mode_repetition,
                           .mode_0_steps = mode_0_steps,
                           .cs_sync_phy = static_cast<uint8_t>(cs_sync_phy),
                           .rtt_type = static_cast<uint8_t>(rtt_type),
                           .role = static_cast<uint8_t>(role),
                           .channel_selection_type = static_cast<uint8_t>(channel_selection_type),
                           .ch3c_shape = static_cast<uint8_t>(ch3c_shape),
                           .ch3c_jump = ch3c_jump};

  connection.cs_parameters.config_map[config_id] = new_config;

  if (create_context == bluetooth::hci::CsCreateContext::BOTH_LOCAL_AND_REMOTE_CONTROLLER) {
    SendLeLinkLayerPacket(model::packets::LlCsConfigReqBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(), config_id,
            1 /* Create */, channel_map, channel_map_repetition,
            static_cast<uint8_t>(main_mode_type), static_cast<uint8_t>(sub_mode_type),
            min_main_mode_steps, max_main_mode_steps, main_mode_repetition, mode_0_steps,
            static_cast<uint8_t>(cs_sync_phy), static_cast<uint8_t>(rtt_type),
            static_cast<uint8_t>(role), static_cast<uint8_t>(channel_selection_type),
            static_cast<uint8_t>(ch3c_shape), ch3c_jump, 0 /* t_ip1_time */, 0 /* t_ip2_time */,
            0 /* t_fcs_time */, 0 /* t_pm_time */));

  } else if (create_context == bluetooth::hci::CsCreateContext::LOCAL_CONTROLLER_ONLY) {
    if (IsLeEventUnmasked(SubeventCode::LE_CS_CONFIG_COMPLETE)) {
      ScheduleTask(kNoDelayMs, [=, this]() {
        send_event_(bluetooth::hci::LeCsConfigCompleteBuilder(
                ErrorCode::SUCCESS, connection_handle, config_id,
                bluetooth::hci::CsAction::CONFIG_CREATED, main_mode_type, sub_mode_type,
                min_main_mode_steps, max_main_mode_steps, main_mode_repetition, mode_0_steps, role,
                rtt_type, cs_sync_phy, channel_map, channel_map_repetition, channel_selection_type,
                ch3c_shape, ch3c_jump, 0 /* reserved */, 0 /* t_ip1_time */, 0 /* t_ip2_time */,
                0 /* t_fcs_time */, 0 /* t_pm_time */));
      });
    }
  }

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsSetChannelClassification(
        std::array<uint8_t, 10> channel_classification) {
  // If the Host issues this command less than 1 second after the previous time it issued this
  // command, then the Controller shall return the error code Command Disallowed (0x0C).
  auto now = std::chrono::steady_clock::now();
  if (now < last_le_cs_set_channel_classification_time_ + std::chrono::seconds(1)) {
    return ErrorCode::COMMAND_DISALLOWED;
  }

  std::array<uint8_t, 10> reserved_mask = {0x03, 0x00, 0x80, 0x03, 0x00,
                                           0x00, 0x00, 0x00, 0x00, 0xE0};
  int num_channels = 0;
  for (size_t i = 0; i < 10; ++i) {
    if ((channel_classification[i] & reserved_mask[i]) != 0) {
      return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
    }
    num_channels += __builtin_popcount(channel_classification[i]);
  }

  // If the Channel_Classification parameter enables channels that are reserved for future use or
  // enables fewer than 15 channels, then the Controller shall return the error code Invalid HCI
  // Command Parameters (0x12).
  if (num_channels < 15) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  le_cs_channel_classification_ = channel_classification;
  last_le_cs_set_channel_classification_time_ = now;

  std::vector<uint16_t> le_acl_handles = connections_.GetLeAclHandles();
  for (auto handle : le_acl_handles) {
    auto& connection = connections_.GetLeAclConnection(handle);
    SendLeLinkLayerPacket(model::packets::LlCsChannelMapIndBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            channel_classification, 0 /* instant */));

    // Also update the channel map in all configs for this connection
    for (auto& [_, config] : connection.cs_parameters.config_map) {
      config.channel_map = channel_classification;
    }
  }

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsRemoveConfig(uint16_t connection_handle, uint8_t config_id) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  // TODO If the Host issues this command when one or more CS procedures have been enabled using the
  // HCI_LE_CS_Procedure_Enable command, then the Controller shall return the error code Command
  // Disallowed (0x0C).

  // If the CS configuration corresponding to Config_ID does not exist, then the Controller shall
  // return the error code Invalid HCI Command Parameters (0x12).
  auto& connection = connections_.GetLeAclConnection(connection_handle);
  auto it = connection.cs_parameters.config_map.find(config_id);
  if (it == connection.cs_parameters.config_map.end()) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  connection.cs_parameters.config_map.erase(it);

  SendLeLinkLayerPacket(model::packets::LlCsConfigReqBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(), config_id,
          0 /* Delete */, std::array<uint8_t, 10>{} /* channel_map */,
          0 /* channel_map_repetition */, 1 /* main_mode_type */, 0xff /* sub_mode_type */,
          0 /* min_main_mode_steps */, 0 /* max_main_mode_steps */, 0 /* main_mode_repetition */,
          0 /* mode_0_steps */, 1 /* cs_sync_phy */, 0 /* rtt_type */, 0 /* role */,
          0 /* channel_selection_type */, 0 /* ch3c_shape */, 0 /* ch3c_jump */, 0 /* t_ip1_time */,
          0 /* t_ip2_time */, 0 /* t_fcs_time */, 0 /* t_pm_time */));

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsSecurityEnable(uint16_t connection_handle) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // If the Host issues this command on a Connection_Handle where the Controller is the Peripheral,
  // then the Controller shall return the error code Command Disallowed (0x0C).
  if (connection.role == bluetooth::hci::Role::PERIPHERAL) {
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the connection identified by the Connection_Handle parameter is not encrypted, then the
  // Controller shall return the error code Insufficient Security (0x2F).
  if (!connection.IsEncrypted()) {
    return ErrorCode::INSUFFICIENT_SECURITY;
  }

  // If the Host issues this command when the Channel Sounding (Host Support) feature bit (see [Vol
  // 6] Part B, Section 4.6.33.4) is not set, then the Controller shall return the error code
  // Command Disallowed (0x0C).
  if (!channel_sounding_host_support_) {
    return ErrorCode::COMMAND_DISALLOWED;
  }

  uint64_t cs_iv_c = 0x1122334455667788;
  uint32_t cs_in_c = 0x12345678;
  uint64_t cs_pv_c = 0x0011223344556677;

  connection.cs_parameters.iv = cs_iv_c;
  connection.cs_parameters.in = cs_in_c;
  connection.cs_parameters.pv = cs_pv_c;

  SendLeLinkLayerPacket(model::packets::LlCsSecurityEnableReqBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(), cs_iv_c, cs_in_c,
          cs_pv_c));
  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsSetProcedureParameters(
        uint16_t connection_handle, uint8_t config_id, uint16_t max_procedure_len,
        uint16_t min_procedure_interval, uint16_t max_procedure_interval,
        uint16_t max_procedure_count, uint32_t min_subevent_len, uint32_t max_subevent_len,
        uint8_t tone_antenna_config_selection, bluetooth::hci::CsPhy phy, uint8_t tx_power_delta,
        bluetooth::hci::CsPreferredPeerAntenna preferred_peer_antenna,
        bluetooth::hci::CsSnrControl snr_control_initiator,
        bluetooth::hci::CsSnrControl snr_control_reflector) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // If the CS configuration corresponding to Config_ID does not exist or is removed using the
  // HCI_LE_CS_Remove_Config command, then the Controller shall return the error code Invalid HCI
  // Command Parameters (0x12).
  auto it = connection.cs_parameters.config_map.find(config_id);
  if (it == connection.cs_parameters.config_map.end()) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // If the Host issues this command when a CS procedure measurement is already enabled for
  // the specified Config_ID in the Controller using the HCI_LE_CS_Procedure_Enable command,
  // then the Controller shall return the error code Command Disallowed (0x0C).
  if (connection.cs_parameters.config_map[config_id].enabled) {
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the number of channels available for Channel Sounding before the start of a new CS procedure
  // measurement is less than 15, then the Controller shall return the error code Insufficient
  // Channels (0x48).
  // The specification mentions returning INSUFFICIENT_CHANNELS if the number of available channels
  // is less than 15, Since channel usage is dynamically tracked in rootcanal and channel_map
  // validity is checked in LeCsCreateConfig,this check is skipped here.

  // If the Host issues this command with parameters that exceed the CS capabilities or any
  // coexistence constraints, then the Controller shall return the error code Rejected Due to
  // Limited Resources (0x0D).
  if (min_subevent_len < 1250 || min_subevent_len > 3999999) {
    INFO(id_, "Min_Subevent_Len {} is out of range (1250-3999999 us)", min_subevent_len);
    return ErrorCode::CONNECTION_REJECTED_LIMITED_RESOURCES;
  }
  if (max_subevent_len < 1250 || max_subevent_len > 3999999) {
    INFO(id_, "Max_Subevent_Len {} is out of range (1250-3999999 us)", max_subevent_len);
    return ErrorCode::CONNECTION_REJECTED_LIMITED_RESOURCES;
  }
  if (min_subevent_len > max_subevent_len) {
    INFO(id_, "Min_Subevent_Len {} is greater than Max_Subevent_Len {}", min_subevent_len,
         max_subevent_len);
    return ErrorCode::CONNECTION_REJECTED_LIMITED_RESOURCES;
  }

  if (tone_antenna_config_selection >=
      properties_.cs_local_supported_capabilities.num_antennae_supported) {
    return ErrorCode::CONNECTION_REJECTED_LIMITED_RESOURCES;
  }

  bool phy_supported = false;
  switch (phy) {
    case bluetooth::hci::CsPhy::LE_1M_PHY:
      phy_supported = true;
      break;
    case bluetooth::hci::CsPhy::LE_2M_PHY:
      phy_supported = (properties_.cs_local_supported_capabilities.cs_sync_phys_supported &
                       (1 << static_cast<uint8_t>(bluetooth::hci::CsPhy::LE_2M_PHY))) != 0;
      break;
    case bluetooth::hci::CsPhy::LE_CODED_PHY_S2:
      phy_supported = (properties_.cs_local_supported_capabilities.cs_sync_phys_supported &
                       (1 << static_cast<uint8_t>(bluetooth::hci::CsPhy::LE_CODED_PHY_S2))) != 0;
      break;
    case bluetooth::hci::CsPhy::LE_CODED_PHY_S8:
    default:
      break;
  }

  if (!phy_supported) {
    return ErrorCode::CONNECTION_REJECTED_LIMITED_RESOURCES;
  }

  LeCsProcedureParameters procedure_parameters = {
          .max_procedure_len = max_procedure_len,
          .min_procedure_interval = min_procedure_interval,
          .max_procedure_interval = max_procedure_interval,
          .max_procedure_count = max_procedure_count,
          .min_subevent_len = min_subevent_len,
          .max_subevent_len = max_subevent_len,
          .tone_antenna_config_selection = tone_antenna_config_selection,
          .phy = phy,
          .tx_power_delta = tx_power_delta,
          .preferred_peer_antenna = preferred_peer_antenna,
          .snr_control_initiator = snr_control_initiator,
          .snr_control_reflector = snr_control_reflector};

  connection.cs_parameters.config_map[config_id].procedure_parameters = procedure_parameters;

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeCsProcedureEnable(uint16_t connection_handle, uint8_t config_id,
                                            bluetooth::hci::Enable enable) {
  // If the Host sends this command with a Connection_Handle that does not exist, or the
  // Connection_Handle is not for an ACL, then the Controller shall return the error code Unknown
  // Connection Identifier (0x02).
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  // If the CS configuration corresponding to Config_ID does not exist (or has been removed using
  // the HCI_LE_CS_Remove_Config command), then the Controller shall return the error code Invalid
  // HCI Command Parameters (0x12).
  auto config_it = connection.cs_parameters.config_map.find(config_id);
  if (config_it == connection.cs_parameters.config_map.end()) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  auto& cs_config = config_it->second;
  // If the Host issues this command to enable a CS configuration identified by the Config_ID
  // parameter before a corresponding HCI_LE_CS_Set_Procedure_Parameters command has been issued
  // for the same Config_ID, then the Controller shall return the error code Command Disallowed
  // (0x0C).
  if (!cs_config.procedure_parameters.has_value()) {
    return ErrorCode::COMMAND_DISALLOWED;
  }

  // If the CS procedure parameters associated with the given Config_ID exceed any scheduling or
  // coexistence constraints at the time this command is issued, then the Controller shall return
  // the error code Connection Rejected Due to Limited Resources (0x0D).
  // Assume infinite bandwidth for now.

  // If the Host issues this command to enable a CS configuration identified by the Config_ID
  // parameter that is already enabled using the HCI_LE_CS_Procedure_Enable command, then the
  // Controller shall return the error code Command Disallowed (0x0C).
  if (enable == bluetooth::hci::Enable::ENABLED && cs_config.enabled) {
    return ErrorCode::COMMAND_DISALLOWED;
  }
  if (enable == bluetooth::hci::Enable::DISABLED && !cs_config.enabled) {
    DEBUG(id_, "CS procedure is already disabled");
    return ErrorCode::SUCCESS;
  }

  // If the number of channels available for Channel Sounding before the start of a new CS procedure
  // measurement is less than 15, then the Controller shall return the error code Insufficient
  // Channels (0x48).
  // The specification mentions returning INSUFFICIENT_CHANNELS if the number of available channels
  // is less than 15, Since channel usage is dynamically tracked in rootcanal and channel_map
  // validity is checked in LeCsCreateConfig,this check is skipped here.

  auto convert_snr_control = [](bluetooth::hci::CsSnrControl snr_control) {
    switch (snr_control) {
      case bluetooth::hci::CsSnrControl::ADJUST_18_DB:
        return 0x0;
      case bluetooth::hci::CsSnrControl::ADJUST_21_DB:
        return 0x1;
      case bluetooth::hci::CsSnrControl::ADJUST_24_DB:
        return 0x2;
      case bluetooth::hci::CsSnrControl::ADJUST_27_DB:
        return 0x3;
      case bluetooth::hci::CsSnrControl::ADJUST_30_DB:
        return 0x4;
      case bluetooth::hci::CsSnrControl::NOT_APPLIED:
        return 0x05;
    }
  };

  if (enable == bluetooth::hci::Enable::ENABLED) {
    const auto& params = cs_config.procedure_parameters.value();
    SendLeLinkLayerPacket(model::packets::LlCsReqBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(), config_id,
            0 /* conn_event_count */, 0 /* offset_min */, 0 /* offset_max */,
            params.max_procedure_len, 0 /* event_interval */, 1 /* subevents_per_event */,
            0 /* subevent_interval */, params.min_subevent_len, params.min_procedure_interval,
            params.max_procedure_count, params.tone_antenna_config_selection,
            static_cast<uint8_t>(params.preferred_peer_antenna), static_cast<uint8_t>(params.phy),
            params.tx_power_delta, convert_snr_control(params.snr_control_initiator),
            convert_snr_control(params.snr_control_reflector)));
    cs_config.enabled = true;
  } else if (enable == bluetooth::hci::Enable::DISABLED) {
    cs_config.enabled = false;
    SendLeLinkLayerPacket(model::packets::LlCsTerminateReqBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(), config_id,
            1 /* procedure_count */, static_cast<uint8_t>(ErrorCode::SUCCESS)));
  }

  return ErrorCode::SUCCESS;
}

void LeController::IncomingLlCsCapabilitiesReq(LeAclConnection& connection,
                                               model::packets::LinkLayerPacketView incoming) {
  auto req = model::packets::LlCsCapabilitiesReqView::Decode(incoming);
  ASSERT(req.has_value());

  if (!channel_sounding_host_support_) {
    SendLeLinkLayerPacket(CreateCsCapabilitiesResponse(
            properties_, connection, ErrorCode::UNSUPPORTED_REMOTE_OR_LMP_FEATURE));
    return;
  }

  ErrorCode status = ErrorCode::SUCCESS;

  // If the remote Link Layer sends an LL_CS_CAPABILITIES_REQ PDU when the Channel Sounding (Host
  // Support) feature bit is not set in the local Link Layer, the local Link Layer shall send an
  // LL_REJECT_EXT_IND PDU with the error code Unsupported Remote Feature / Unsupported LMP
  // Feature (0x1A).
  if (!channel_sounding_host_support_) {
    status = ErrorCode::UNSUPPORTED_REMOTE_OR_LMP_FEATURE;
  }

  constexpr uint16_t kNoFaeMask = 0x0002;
  constexpr uint16_t kDefaultSubfeatures = 0;
  connection.cs_parameters.remote_cs_capabilities = CsLocalSupportedCapabilities{
          .num_config_supported = req->GetNumConfigs(),
          .max_consecutive_procedures_supported = req->GetMaxProceduresSupported(),
          .num_antennae_supported = req->GetNumAnt(),
          .max_antenna_paths_supported = req->GetMaxAntPath(),
          .roles_supported = req->GetRole(),
          .modes_supported = req->GetModeTypes(),
          .rtt_capability = req->GetRttCapability(),
          .rtt_aa_only_n = req->GetRttAaOnlyN(),
          .rtt_sounding_n = req->GetRttSoundingN(),
          .rtt_random_sequence_n = req->GetRttRandomSequenceN(),
          .nadm_sounding_capability = req->GetNadmSoundingCapability(),
          .nadm_random_capability = req->GetNadmRandomCapability(),
          .cs_sync_phys_supported = req->GetCsSyncPhyCapability(),
          .subfeatures_supported = req->GetNoFae() ? kNoFaeMask : kDefaultSubfeatures,
          .t_ip1_times_supported = req->GetTIp1Capability(),
          .t_ip2_times_supported = req->GetTIp2Capability(),
          .t_fcs_times_supported = req->GetTFcsCapability(),
          .t_pm_times_supported = req->GetTPmCapability(),
          .t_sw_time_supported = req->GetTSw(),
          .tx_snr_capability = req->GetTxSnrCapability()};
  SendLeLinkLayerPacket(CreateCsCapabilitiesResponse(properties_, connection, status));

  // This event shall be generated when a locally initiated CS Capabilities Exchange procedure has
  // completed or when the local Controller has received an LL_CS_CAPABILITIES_REQ from the remote
  // Controller.
  if (IsLeEventUnmasked(SubeventCode::LE_CS_READ_REMOTE_SUPPORTED_CAPABILITIES_COMPLETE)) {
    send_event_(bluetooth::hci::LeCsReadRemoteSupportedCapabilitiesCompleteBuilder(
            ErrorCode::SUCCESS, connection.handle, req->GetNumConfigs(),
            req->GetMaxProceduresSupported(), req->GetNumAnt(), req->GetMaxAntPath(),
            req->GetRole(), req->GetModeTypes(), req->GetRttCapability(), req->GetRttAaOnlyN(),
            req->GetRttSoundingN(), req->GetRttRandomSequenceN(), req->GetNadmSoundingCapability(),
            req->GetNadmRandomCapability(), req->GetCsSyncPhyCapability(),
            0,  // subfeatures_supported
            req->GetTIp1Capability(), req->GetTIp2Capability(), req->GetTFcsCapability(),
            req->GetTPmCapability(), req->GetTSw(), req->GetTxSnrCapability()));
  }
}

void LeController::IncomingLlCsCapabilitiesRsp(LeAclConnection& connection,
                                               model::packets::LinkLayerPacketView incoming) {
  auto rsp = model::packets::LlCsCapabilitiesRspView::Decode(incoming);
  ASSERT(rsp.has_value());

  if (rsp->GetStatus() != static_cast<uint8_t>(ErrorCode::SUCCESS)) {
    INFO(id_, "CS Capabilities Exchange failed with status 0x{:x}", rsp->GetStatus());
    if (IsLeEventUnmasked(SubeventCode::LE_CS_READ_REMOTE_SUPPORTED_CAPABILITIES_COMPLETE)) {
      send_event_(bluetooth::hci::LeCsReadRemoteSupportedCapabilitiesCompleteBuilder(
              static_cast<ErrorCode>(rsp->GetStatus()), connection.handle,
              0 /* num_config_supported */, 0 /* max_consecutive_procedures_supported */,
              0 /* num_antennae_supported */, 0 /* max_antenna_paths_supported */,
              0 /* roles_supported */, 0 /* modes_supported */, 0 /* rtt_capability */,
              0 /* rtt_aa_only_n */, 0 /* rtt_sounding_n */, 0 /* rtt_random_sequence_n */,
              0 /* nadm_sounding_capability */, 0 /* nadm_random_capability */,
              0 /* cs_sync_phys_supported */, 0 /* subfeatures_supported */,
              0 /* t_ip1_times_supported */, 0 /* t_ip2_times_supported */,
              0 /* t_fcs_times_supported */, 0 /* t_pm_times_supported */,
              0 /* t_sw_time_supported */, 0 /* tx_snr_capability */));
    }
    return;
  }

  constexpr uint16_t kNoFaeMask = 0x0002;
  constexpr uint16_t kDefaultSubfeatures = 0;

  connection.cs_parameters.remote_cs_capabilities = CsLocalSupportedCapabilities{
          .num_config_supported = rsp->GetNumConfigs(),
          .max_consecutive_procedures_supported = rsp->GetMaxProceduresSupported(),
          .num_antennae_supported = rsp->GetNumAnt(),
          .max_antenna_paths_supported = rsp->GetMaxAntPath(),
          .roles_supported = rsp->GetRole(),
          .modes_supported = rsp->GetModeTypes(),
          .rtt_capability = rsp->GetRttCapability(),
          .rtt_aa_only_n = rsp->GetRttAaOnlyN(),
          .rtt_sounding_n = rsp->GetRttSoundingN(),
          .rtt_random_sequence_n = rsp->GetRttRandomSequenceN(),
          .nadm_sounding_capability = rsp->GetNadmSoundingCapability(),
          .nadm_random_capability = rsp->GetNadmRandomCapability(),
          .cs_sync_phys_supported = rsp->GetCsSyncPhyCapability(),
          .subfeatures_supported = rsp->GetNoFae() ? kNoFaeMask : kDefaultSubfeatures,
          .t_ip1_times_supported = rsp->GetTIp1Capability(),
          .t_ip2_times_supported = rsp->GetTIp2Capability(),
          .t_fcs_times_supported = rsp->GetTFcsCapability(),
          .t_pm_times_supported = rsp->GetTPmCapability(),
          .t_sw_time_supported = rsp->GetTSw(),
          .tx_snr_capability = rsp->GetTxSnrCapability()};

  if (IsLeEventUnmasked(SubeventCode::LE_CS_READ_REMOTE_SUPPORTED_CAPABILITIES_COMPLETE)) {
    send_event_(bluetooth::hci::LeCsReadRemoteSupportedCapabilitiesCompleteBuilder(
            ErrorCode::SUCCESS, connection.handle, rsp->GetNumConfigs(),
            rsp->GetMaxProceduresSupported(), rsp->GetNumAnt(), rsp->GetMaxAntPath(),
            rsp->GetRole(), rsp->GetModeTypes(), rsp->GetRttCapability(), rsp->GetRttAaOnlyN(),
            rsp->GetRttSoundingN(), rsp->GetRttRandomSequenceN(), rsp->GetNadmSoundingCapability(),
            rsp->GetNadmRandomCapability(), rsp->GetCsSyncPhyCapability(),
            0,  // subfeatures_supported
            rsp->GetTIp1Capability(), rsp->GetTIp2Capability(), rsp->GetTFcsCapability(),
            rsp->GetTPmCapability(), rsp->GetTSw(), rsp->GetTxSnrCapability()));
  }
}

void LeController::IncomingLlCsFaeReq(LeAclConnection& connection,
                                      model::packets::LinkLayerPacketView incoming) {
  auto req = model::packets::LlCsFaeReqView::Decode(incoming);
  ASSERT(req.has_value());

  // If a remote Link Layer sends an LL_CS_FAE_REQ PDU when the Channel Sounding (Host Support)
  // feature bit is not set in the local Link Layer, then the local Link Layer shall send an
  // LL_REJECT_EXT_IND PDU with the error code Unsupported Remote Feature / Unsupported LMP
  // Feature (0x1A).
  if (!channel_sounding_host_support_) {
    INFO(id_, "Rejecting LL_CS_FAE_REQ because CS Host Support is disabled");
    SendLeLinkLayerPacket(model::packets::LlCsFaeRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_REMOTE_OR_LMP_FEATURE),
            {} /* remote_fae_table */));
    return;
  }

  std::array<uint8_t, 72> remote_fae_table;
  for (size_t i = 0; i < remote_fae_table.size(); i++) {
    remote_fae_table[i] = i + 1;
  }
  SendLeLinkLayerPacket(model::packets::LlCsFaeRspBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          static_cast<uint8_t>(ErrorCode::SUCCESS), remote_fae_table));
}

void LeController::IncomingLlCsFaeRsp(LeAclConnection& connection,
                                      model::packets::LinkLayerPacketView incoming) {
  auto rsp = model::packets::LlCsFaeRspView::Decode(incoming);
  ASSERT(rsp.has_value());

  if (rsp->GetStatus() != static_cast<uint8_t>(ErrorCode::SUCCESS)) {
    INFO(id_, "CS FAE Table Request failed with status 0x{:x}", rsp->GetStatus());
    if (IsLeEventUnmasked(SubeventCode::LE_CS_READ_REMOTE_FAE_TABLE_COMPLETE)) {
      send_event_(bluetooth::hci::LeCsReadRemoteFaeTableCompleteBuilder(
              static_cast<ErrorCode>(rsp->GetStatus()), connection.handle,
              {} /* remote_fae_table */));
    }
    return;
  }

  connection.cs_parameters.remote_fae_table = rsp->GetRemoteFaeTable();

  if (IsLeEventUnmasked(SubeventCode::LE_CS_READ_REMOTE_FAE_TABLE_COMPLETE)) {
    send_event_(bluetooth::hci::LeCsReadRemoteFaeTableCompleteBuilder(
            ErrorCode::SUCCESS, connection.handle, rsp->GetRemoteFaeTable()));
  }
}

void LeController::IncomingLlCsConfigReq(LeAclConnection& connection,
                                         model::packets::LinkLayerPacketView incoming) {
  auto req = model::packets::LlCsConfigReqView::Decode(incoming);
  ASSERT(req.has_value());

  // If the remote Link Layer sends an LL_CS_CONFIG_REQ PDU when the Channel Sounding (Host
  // Support) feature bit is not set in the local Link Layer, then the local Link Layer shall send
  // an LL_REJECT_EXT_IND PDU with the error code Unsupported Remote Feature / Unsupported LMP
  // Feature (0x1A).
  if (!channel_sounding_host_support_) {
    INFO(id_, "Rejecting LL_CS_CONFIG_REQ because CS Host Support is disabled");
    SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_REMOTE_OR_LMP_FEATURE), 0 /* config_id */));
    return;
  }

  // If the parameters received in an LL_CS_CONFIG_REQ PDU are not acceptable to that Link Layer,
  // then it shall immediately reject the configuration parameter set with an LL_REJECT_EXT_IND
  // PDU with the error code Unsupported LL Parameter Value (0x20).

  const auto& local_caps = properties_.cs_local_supported_capabilities;

  // Validate Role
  // Peer role in PDU is what the peer *selected for itself*.
  // If peer says 0 (Initiator), we must accept 1 (Reflector).
  // If peer says 1 (Reflector), we must accept 0 (Initiator).
  uint8_t peer_role = req->GetRole();
  bool role_supported =
          local_caps.roles_supported &
          ((peer_role == static_cast<uint8_t>(bluetooth::hci::CsRolesSupported::INITIATOR))
                   ? static_cast<uint8_t>(bluetooth::hci::CsRolesSupported::REFLECTOR)
                   : static_cast<uint8_t>(bluetooth::hci::CsRolesSupported::INITIATOR));
  auto config_id = req->GetConfigId();

  if (!role_supported) {
    INFO(id_, "Rejecting LL_CS_CONFIG_REQ because role {} is not supported", peer_role);
    SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_LMP_OR_LL_PARAMETER), config_id));
    return;
  }

  // Check if modes are supported by local
  auto check_mode_supported = [](bluetooth::hci::CsMainModeType mode, uint8_t supported_mask) {
    switch (mode) {
      case bluetooth::hci::CsMainModeType::MODE_1:
      case bluetooth::hci::CsMainModeType::MODE_2:
        return true;
      case bluetooth::hci::CsMainModeType::MODE_3:
        return (supported_mask & static_cast<uint8_t>(bluetooth::hci::CsMainModeType::MODE_3)) != 0;
      default:
        return false;
    }
    return false;
  };

  if (!check_mode_supported(static_cast<bluetooth::hci::CsMainModeType>(req->GetMainModeType()),
                            local_caps.modes_supported)) {
    INFO(id_, "Rejecting LL_CS_CONFIG_REQ because main mode {} is not supported",
         req->GetMainModeType());
    SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_LMP_OR_LL_PARAMETER), config_id));
    return;
  }

  // Currently we support only Mode 3, so submode should be either None or Mode 2 (see [Vol 6] Part
  // H, Table 4.11 of [Vol 6] Part H, Section 4.4.2 for valid combinations).
  if (!(req->GetSubModeType() == static_cast<uint8_t>(bluetooth::hci::CsSubModeType::UNUSED) ||
        req->GetSubModeType() == static_cast<uint8_t>(bluetooth::hci::CsSubModeType::MODE_2))) {
    INFO(id_, "Rejecting LL_CS_CONFIG_REQ because sub mode {} is not supported",
         req->GetSubModeType());
    SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_LMP_OR_LL_PARAMETER), config_id));
    return;
  }

  bool rtt_supported = false;
  switch (req->GetRttType()) {
    case 0x00:  // AA Only
      rtt_supported = local_caps.rtt_aa_only_n != 0;
      break;
    case 0x01:  // Sounding 32-bit
    case 0x02:  // Sounding 96-bit
      rtt_supported = local_caps.rtt_sounding_n != 0;
      break;
    case 0x03:  // Random 32-bit
    case 0x04:  // Random 64-bit
    case 0x05:  // Random 96-bit
    case 0x06:  // Random 128-bit
      rtt_supported = local_caps.rtt_random_sequence_n != 0;
      break;
  }

  if (!rtt_supported) {
    INFO(id_, "Rejecting LL_CS_CONFIG_REQ because rtt type {} is not supported", req->GetRttType());
    SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_LMP_OR_LL_PARAMETER), config_id));
    return;
  }

  bool phy_supported = false;
  switch (req->GetCsSyncPhy()) {
    case 0x01:  // LE 1M PHY
      // LE 1M PHY is mandatory if CS is supported, and has no capability bit.
      phy_supported = true;
      break;
    case 0x02:  // LE 2M PHY
      // Checked against Bit 1 (0x02) of CS_SYNC_PHYs_Supported.
      phy_supported = (local_caps.cs_sync_phys_supported & 0x02) != 0;
      break;
    case 0x03:  // LE 2M 2BT PHY
      // Checked against Bit 2 (0x04) of CS_SYNC_PHYs_Supported.
      phy_supported = (local_caps.cs_sync_phys_supported & 0x04) != 0;
      break;
  }

  if (!phy_supported) {
    INFO(id_, "Rejecting LL_CS_CONFIG_REQ because cs sync phy {} is not supported",
         req->GetCsSyncPhy());
    SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_LMP_OR_LL_PARAMETER), config_id));
    return;
  }

  auto channel_selection_type = req->GetChannelSelectionType();
  if (!(channel_selection_type == 0x01 || channel_selection_type == 0x00)) {
    INFO(id_, "Rejecting LL_CS_CONFIG_REQ because channel selection type {} is not supported",
         req->GetChannelSelectionType());
    SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_LMP_OR_LL_PARAMETER), config_id));
    return;
  }

  auto ch3c_shape = req->GetCh3cShape();
  if (ch3c_shape != 0x00 && ch3c_shape != 0x01) {
    // Onlly Hat and X-Shapes are allowed.
    INFO(id_, "Rejecting LL_CS_CONFIG_REQ because channel 3C shape {} is not supported",
         ch3c_shape);
    SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_LMP_OR_LL_PARAMETER), config_id));
    return;
  }

  auto ch3c_jump = req->GetCh3cJump();
  if (!(ch3c_jump >= 0x02 && ch3c_jump <= 0x08)) {
    // Only 0x02 to 0x08 are allowed.
    INFO(id_, "Rejecting LL_CS_CONFIG_REQ because channel 3C jump {} is not supported", ch3c_jump);
    SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_LMP_OR_LL_PARAMETER), config_id));
    return;
  }

  uint8_t action = req->GetAction();
  uint8_t local_role = (peer_role == 0) ? 1 : 0;

  if (action == 1) {  // Create/Update
    LeCsConfig new_config = {.config_id = config_id,
                             .channel_map = req->GetChannelMap(),
                             .channel_map_repetition = req->GetChannelMapRepetition(),
                             .main_mode_type = req->GetMainModeType(),
                             .sub_mode_type = req->GetSubModeType(),
                             .min_main_mode_steps = req->GetMinMainModeSteps(),
                             .max_main_mode_steps = req->GetMaxMainModeSteps(),
                             .main_mode_repetition = req->GetMainModeRepetition(),
                             .mode_0_steps = req->GetMode0Steps(),
                             .cs_sync_phy = req->GetCsSyncPhy(),
                             .rtt_type = req->GetRttType(),
                             .role = local_role,
                             .channel_selection_type = req->GetChannelSelectionType(),
                             .ch3c_shape = req->GetCh3cShape(),
                             .ch3c_jump = req->GetCh3cJump()};

    auto it = connection.cs_parameters.config_map.find(config_id);
    if (it != connection.cs_parameters.config_map.end()) {
      it->second = new_config;
    } else {
      connection.cs_parameters.config_map.insert({config_id, new_config});
    }
  } else if (action == 0) {  // Remove
    auto it = connection.cs_parameters.config_map.find(config_id);
    if (it != connection.cs_parameters.config_map.end()) {
      connection.cs_parameters.config_map.erase(it);
    } else {
      INFO(id_, "Received LL_CS_CONFIG_REQ to remove unknown config_id {}", config_id);
    }
  }

  // Send Response
  SendLeLinkLayerPacket(model::packets::LlCsConfigRspBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          static_cast<uint8_t>(ErrorCode::SUCCESS), config_id));

  // This event shall be generated when a locally initiated Channel Sounding Configuration procedure
  // has completed or when the local Controller has responded to a CS configuration request from the
  // remote Controller for the CS configuration identified by Config_ID or when a CS configuration
  // is created only with local context.
  if (IsLeEventUnmasked(SubeventCode::LE_CS_CONFIG_COMPLETE)) {
    auto build_cs_config_event = [&](bluetooth::hci::CsAction action_type) {
      bluetooth::hci::CsMainModeType main_mode = bluetooth::hci::CsMainModeType::MODE_1;
      bluetooth::hci::CsSubModeType sub_mode = bluetooth::hci::CsSubModeType::UNUSED;
      bluetooth::hci::CsRole role = bluetooth::hci::CsRole::INITIATOR;
      bluetooth::hci::CsRttType rtt = bluetooth::hci::CsRttType::RTT_AA_ONLY;
      bluetooth::hci::CsSyncPhy sync_phy = bluetooth::hci::CsSyncPhy::LE_1M_PHY;
      bluetooth::hci::CsChannelSelectionType channel_selection =
              bluetooth::hci::CsChannelSelectionType::TYPE_3B;
      bluetooth::hci::CsCh3cShape shape = bluetooth::hci::CsCh3cShape::HAT_SHAPE;

      if (action_type == bluetooth::hci::CsAction::CONFIG_CREATED) {
        main_mode = static_cast<bluetooth::hci::CsMainModeType>(req->GetMainModeType());
        sub_mode = static_cast<bluetooth::hci::CsSubModeType>(req->GetSubModeType());
        role = static_cast<bluetooth::hci::CsRole>(local_role);
        rtt = static_cast<bluetooth::hci::CsRttType>(req->GetRttType());
        sync_phy = static_cast<bluetooth::hci::CsSyncPhy>(req->GetCsSyncPhy());
        channel_selection =
                static_cast<bluetooth::hci::CsChannelSelectionType>(req->GetChannelSelectionType());
        shape = static_cast<bluetooth::hci::CsCh3cShape>(req->GetCh3cShape());
      }

      return bluetooth::hci::LeCsConfigCompleteBuilder(
              ErrorCode::SUCCESS, connection.handle, config_id, action_type, main_mode, sub_mode,
              req->GetMinMainModeSteps(), req->GetMaxMainModeSteps(), req->GetMainModeRepetition(),
              req->GetMode0Steps(), role, rtt, sync_phy, req->GetChannelMap(),
              req->GetChannelMapRepetition(), channel_selection, shape, 0 /*reserved*/,
              req->GetCh3cJump(), req->GetTIp1(), req->GetTIp2(), req->GetTFcs(), req->GetTPm());
    };

    bluetooth::hci::CsAction final_action = (action == 1)
                                                    ? bluetooth::hci::CsAction::CONFIG_CREATED
                                                    : bluetooth::hci::CsAction::CONFIG_REMOVED;

    send_event_(build_cs_config_event(final_action));
  }
}

void LeController::IncomingLlCsConfigRsp(LeAclConnection& connection,
                                         model::packets::LinkLayerPacketView incoming) {
  auto rsp = model::packets::LlCsConfigRspView::Decode(incoming);
  ASSERT(rsp.has_value());

  auto error_code = static_cast<ErrorCode>(rsp->GetStatus());

  uint8_t config_id = rsp->GetConfigId();

  // Find the config to determine if it was a create or remove action for the event.
  auto it = connection.cs_parameters.config_map.find(config_id);

  if (it == connection.cs_parameters.config_map.end()) {
    DEBUG("Config removed or never existed (fallback)!");
    if (IsLeEventUnmasked(SubeventCode::LE_CS_CONFIG_COMPLETE)) {
      send_event_(bluetooth::hci::LeCsConfigCompleteBuilder(
              error_code, connection.handle, config_id, bluetooth::hci::CsAction::CONFIG_REMOVED,
              bluetooth::hci::CsMainModeType::MODE_1, bluetooth::hci::CsSubModeType::UNUSED,
              0 /*min_main_mode_steps*/, 0 /*max_main_mode_steps*/, 0 /*main_mode_repetition*/,
              0 /*mode_0_steps*/, bluetooth::hci::CsRole::INITIATOR,
              bluetooth::hci::CsRttType::RTT_AA_ONLY, bluetooth::hci::CsSyncPhy::LE_1M_PHY,
              {} /*channel_map*/, 0 /*channel_map_repetition*/,
              bluetooth::hci::CsChannelSelectionType::TYPE_3B,
              bluetooth::hci::CsCh3cShape::HAT_SHAPE, 0 /*ch3c_jump*/, 0 /*reserved*/, 0 /*t_ip1*/,
              0 /*t_ip2*/, 0 /*tfcs*/, 0 /*tpm*/));
      return;
    }
  }

  const auto config = it->second;
  if (error_code != ErrorCode::SUCCESS) {
    connection.cs_parameters.config_map.erase(it);
  }

  if (IsLeEventUnmasked(SubeventCode::LE_CS_CONFIG_COMPLETE)) {
    send_event_(bluetooth::hci::LeCsConfigCompleteBuilder(
            error_code, connection.handle, config_id, bluetooth::hci::CsAction::CONFIG_CREATED,
            static_cast<bluetooth::hci::CsMainModeType>(config.main_mode_type),
            static_cast<bluetooth::hci::CsSubModeType>(config.sub_mode_type),
            config.min_main_mode_steps, config.max_main_mode_steps, config.main_mode_repetition,
            config.mode_0_steps, static_cast<bluetooth::hci::CsRole>(config.role),
            static_cast<bluetooth::hci::CsRttType>(config.rtt_type),
            static_cast<bluetooth::hci::CsSyncPhy>(config.cs_sync_phy), config.channel_map,
            config.channel_map_repetition,
            static_cast<bluetooth::hci::CsChannelSelectionType>(config.channel_selection_type),
            static_cast<bluetooth::hci::CsCh3cShape>(config.ch3c_shape), config.ch3c_jump,
            0 /*reserved*/, 0 /*t_ip1*/, 0 /*t_ip2*/, 0 /*tfcs*/, 0 /*tpm*/));
  }
}

void LeController::IncomingLlCsSecurityReq(LeAclConnection& connection,
                                           model::packets::LinkLayerPacketView incoming) {
  auto req = model::packets::LlCsSecurityEnableReqView::Decode(incoming);
  ASSERT(req.has_value());

  auto status = ErrorCode::SUCCESS;

  // The Central or Peripheral shall not enable the CS Security Start procedure if the Channel
  // Sounding (Host Support) feature bit is not set in the Controller. If the remote Link Layer
  // sends an LL_CS_SEC_REQ PDU when the Channel Sounding (Host Support) feature bit is not set in
  // the local Link Layer, then the local Link Layer shall send an LL_REJECT_EXT_IND PDU with the
  // error code Unsupported Remote Feature / Unsupported LMP Feature (0x1A).
  if (!channel_sounding_host_support_) {
    status = ErrorCode::UNSUPPORTED_REMOTE_OR_LMP_FEATURE;
  }

  // If the remote Link Layer sends an LL_CS_SEC_REQ PDU without the Encryption Start procedure
  // having successfully completed, the local Link Layer shall send an LL_REJECT_EXT_IND PDU with
  // the error code Insufficient Security (0x2F).
  if (!connection.IsEncrypted()) {
    status = ErrorCode::INSUFFICIENT_SECURITY;
  }

  if (status != ErrorCode::SUCCESS) {
    SendLeLinkLayerPacket(model::packets::LlCsSecurityEnableRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(status), 0 /*cs_iv_p*/, 0 /*cs_in_p*/, 0 /*cs_pv_p*/));
    return;
  }

  uint64_t cs_iv_p = 0x1234567890ABCDEF;
  uint32_t cs_in_p = 0x12345678;
  uint64_t cs_pv_p = 0xFEDCBA0987654321;

  connection.cs_parameters.iv = cs_iv_p;
  connection.cs_parameters.in = cs_in_p;
  connection.cs_parameters.pv = cs_pv_p;
  connection.cs_parameters.security_enabled = true;

  SendLeLinkLayerPacket(model::packets::LlCsSecurityEnableRspBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          static_cast<uint8_t>(status), cs_iv_p, cs_in_p, cs_pv_p));

  if (IsLeEventUnmasked(SubeventCode::LE_CS_SECURITY_ENABLE_COMPLETE)) {
    ScheduleTask(kNoDelayMs, [this, connection_handle = connection.handle]() {
      send_event_(bluetooth::hci::LeCsSecurityEnableCompleteBuilder(ErrorCode::SUCCESS,
                                                                    connection_handle));
    });
  }
}

void LeController::IncomingLlCsSecurityRsp(LeAclConnection& connection,
                                           model::packets::LinkLayerPacketView incoming) {
  auto rsp = model::packets::LlCsSecurityEnableRspView::Decode(incoming);
  ASSERT(rsp.has_value());

  auto status = rsp->GetStatus();
  if (status != static_cast<uint8_t>(ErrorCode::SUCCESS)) {
    INFO("CS Security Enable Complete failed with status: {}", status);
    if (IsLeEventUnmasked(SubeventCode::LE_CS_SECURITY_ENABLE_COMPLETE)) {
      send_event_(bluetooth::hci::LeCsSecurityEnableCompleteBuilder(static_cast<ErrorCode>(status),
                                                                    connection.handle));
    }
    return;
  }

  connection.cs_parameters.security_enabled = true;
  if (IsLeEventUnmasked(SubeventCode::LE_CS_SECURITY_ENABLE_COMPLETE)) {
    send_event_(bluetooth::hci::LeCsSecurityEnableCompleteBuilder(ErrorCode::SUCCESS,
                                                                  connection.handle));
  }
}

void LeController::IncomingLlCsReq(LeAclConnection& connection,
                                   model::packets::LinkLayerPacketView incoming) {
  auto req = model::packets::LlCsReqView::Decode(incoming);
  ASSERT(req.has_value());

  // If the remote Link Layer sends an LL_CS_REQ PDU when the Channel Sounding (Host Support)
  // feature bit is not set in the local Link Layer, the local Link Layer shall send an
  // LL_REJECT_EXT_IND PDU with the error code Unsupported Remote Feature / Unsupported LMP
  // Feature (0x1A).
  if (!channel_sounding_host_support_) {
    SendLeLinkLayerPacket(model::packets::LlCsRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_REMOTE_OR_LMP_FEATURE), 0 /* config_id */,
            0 /* conn_event_count */, 0 /* offset_min */, 0 /* offset_max */,
            0 /* event_interval */, 0 /* subevents_per_event */, 0 /* subevent_interval */,
            0 /* subevent_len */, 0 /* aci */, 0 /* phy */, 0 /* pwr_delta */));
    return;
  }

  //  If the CS configuration ID received during the CS Start procedure is not properly created,
  //  then the receiving Link Layer shall immediately respond with an LL_REJECT_EXT_IND PDU with
  //  the error code Invalid LL Parameters (0x1E).
  auto config_id = req->GetConfigId();
  auto it = connection.cs_parameters.config_map.find(config_id);
  if (it == connection.cs_parameters.config_map.end()) {
    SendLeLinkLayerPacket(model::packets::LlCsRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::INVALID_LMP_OR_LL_PARAMETERS), 0 /* config_id */,
            0 /* conn_event_count */, 0 /* offset_min */, 0 /* offset_max */,
            0 /* event_interval */, 0 /* subevents_per_event */, 0 /* subevent_interval */,
            0 /* subevent_len */, 0 /* aci */, 0 /* phy */, 0 /* pwr_delta */));
    return;
  }

  if (connection.cs_parameters.iv == 0) {
    SendLeLinkLayerPacket(model::packets::LlCsRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::PIN_OR_KEY_MISSING), config_id,
            0 /* conn_event_count */, 0 /* offset_min */, 0 /* offset_max */,
            0 /* event_interval */, 0 /* subevents_per_event */, 0 /* subevent_interval */,
            0 /* subevent_len */, 0 /* aci */, 0 /* phy */, 0 /* pwr_delta */));
    return;
  }

  if (!connection.cs_parameters.remote_fae_table.has_value()) {
    SendLeLinkLayerPacket(model::packets::LlCsRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::COMMAND_DISALLOWED), config_id,
            0 /* conn_event_count */, 0 /* offset_min */, 0 /* offset_max */,
            0 /* event_interval */, 0 /* subevents_per_event */, 0 /* subevent_interval */,
            0 /* subevent_len */, 0 /* aci */, 0 /* phy */, 0 /* pwr_delta */));
    return;
  }

  // If the receiving Link Layer is in the Peripheral role and accepts the parameters received in
  // the LL_CS_REQ PDU or chooses to select alternative parameters, then it shall send an
  // LL_CS_RSP PDU.
  if (connection.role == bluetooth::hci::Role::PERIPHERAL) {
    it->second.procedure_parameters = LeCsProcedureParameters{
            .max_procedure_len = req->GetMaxProcedureLen(),
            .min_procedure_interval = req->GetProcedureInterval(),
            .max_procedure_interval = req->GetProcedureInterval(),
            .max_procedure_count = req->GetProcedureCount(),
            .min_subevent_len = req->GetSubeventLen(),
            .max_subevent_len = req->GetSubeventLen(),
            .tone_antenna_config_selection = req->GetAci(),
            .phy = static_cast<bluetooth::hci::CsPhy>(req->GetPhy()),
            .tx_power_delta = static_cast<uint8_t>(req->GetPwrDelta()),
            .preferred_peer_antenna =
                    static_cast<bluetooth::hci::CsPreferredPeerAntenna>(req->GetPreferredPeerAnt()),
            .snr_control_initiator = static_cast<bluetooth::hci::CsSnrControl>(req->GetTxSnrI()),
            .snr_control_reflector = static_cast<bluetooth::hci::CsSnrControl>(req->GetTxSnrR())};

    SendLeLinkLayerPacket(model::packets::LlCsRspBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::SUCCESS), config_id, req->GetConnEventCount(),
            req->GetOffsetMin(), req->GetOffsetMax(), req->GetEventInterval(),
            req->GetSubeventsPerEvent(), req->GetSubeventInterval(), req->GetSubeventLen(),
            req->GetAci(), req->GetPhy(), req->GetPwrDelta()));
  } else {
    SendLeLinkLayerPacket(model::packets::LlCsIndBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::SUCCESS), config_id, req->GetConnEventCount(),
            req->GetOffsetMin(), req->GetEventInterval(), req->GetSubeventsPerEvent(),
            req->GetSubeventInterval(), req->GetSubeventLen(), req->GetAci(), req->GetPhy(),
            req->GetPwrDelta()));

    // This event shall be generated when the local or remote Controller has scheduled a new CS
    // procedure measurement or disabled an ongoing CS procedure measurement as a result of an
    // HCI_LE_CS_Procedure_Enable command. When a new CS procedure measurement is enabled, the
    // HCI_LE_CS_Procedure_Enable_Complete event shall be sent to the Host after the LL_CS_IND is
    // transmitted and before any CS subevent results are available.
    if (IsLeEventUnmasked(SubeventCode::LE_CS_PROCEDURE_ENABLE_COMPLETE)) {
      uint8_t tone_antenna_config_selection = 0;
      int8_t tx_power_delta = 0;
      uint16_t min_procedure_interval = 0;
      uint16_t max_procedure_count = 0;
      uint16_t max_procedure_len = 0;

      if (it->second.procedure_parameters.has_value()) {
        const auto& params = it->second.procedure_parameters.value();
        tone_antenna_config_selection = params.tone_antenna_config_selection;
        tx_power_delta = params.tx_power_delta;
        min_procedure_interval = params.min_procedure_interval;
        max_procedure_count = params.max_procedure_count;
        max_procedure_len = params.max_procedure_len;
      } else {
        tone_antenna_config_selection = req->GetAci();
        tx_power_delta = req->GetPwrDelta();
      }

      send_event_(bluetooth::hci::LeCsProcedureEnableCompleteBuilder(
              ErrorCode::SUCCESS, connection.handle, config_id, bluetooth::hci::Enable::ENABLED,
              tone_antenna_config_selection, tx_power_delta, req->GetSubeventLen(),
              req->GetSubeventsPerEvent(), req->GetSubeventInterval(), req->GetEventInterval(),
              min_procedure_interval, max_procedure_count, max_procedure_len));
    }

    if (it != connection.cs_parameters.config_map.end()) {
      it->second.enabled = true;
      it->second.remaining_procedure_count =
              it->second.procedure_parameters.has_value()
                      ? it->second.procedure_parameters->max_procedure_count
                      : 1;
      it->second.result_timeout = std::chrono::steady_clock::now() + kCsProcedureInterval;
    }
  }
}

void LeController::IncomingLlCsRsp(LeAclConnection& connection,
                                   model::packets::LinkLayerPacketView incoming) {
  if (!channel_sounding_host_support_) {
    return;
  }

  auto rsp = model::packets::LlCsRspView::Decode(incoming);
  ASSERT(rsp.has_value());

  uint8_t config_id = rsp->GetConfigId();
  auto config_it = connection.cs_parameters.config_map.find(config_id);
  // If the receiving Link Layer is in the Peripheral role
  // This packet is sent by Peripheral to Central.
  // So we are Central.

  if (connection.role == bluetooth::hci::Role::CENTRAL) {
    // When a Link Layer in the Central role receives either an LL_CS_REQ PDU or an LL_CS_RSP PDU,
    // it shall either prepare to start the CS procedure by replying with an LL_CS_IND PDU or it
    // shall cancel the CS Start procedure by replying with an LL_REJECT_EXT_IND PDU with the
    // appropriate error code.
    SendLeLinkLayerPacket(model::packets::LlCsIndBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::SUCCESS), rsp->GetConfigId(), rsp->GetConnEventCount(),
            rsp->GetOffsetMin(), rsp->GetEventInterval(), rsp->GetSubeventsPerEvent(),
            rsp->GetSubeventInterval(), rsp->GetSubeventLen(), rsp->GetAci(), rsp->GetPhy(),
            rsp->GetPwrDelta()));

    if (IsLeEventUnmasked(SubeventCode::LE_CS_PROCEDURE_ENABLE_COMPLETE)) {
      if (config_it != connection.cs_parameters.config_map.end()) {
        uint8_t tone_antenna_config_selection = 0;
        int8_t tx_power_delta = 0;
        uint16_t min_procedure_interval = 0;
        uint16_t max_procedure_count = 0;
        uint16_t max_procedure_len = 0;

        if (config_it->second.procedure_parameters.has_value()) {
          const auto& params = config_it->second.procedure_parameters.value();
          tone_antenna_config_selection = params.tone_antenna_config_selection;
          tx_power_delta = params.tx_power_delta;
          min_procedure_interval = params.min_procedure_interval;
          max_procedure_count = params.max_procedure_count;
          max_procedure_len = params.max_procedure_len;
        } else {
          tone_antenna_config_selection = rsp->GetAci();
          tx_power_delta = rsp->GetPwrDelta();
          // max_procedure_len, min_procedure_interval, max_procedure_count
          // should not be 0 here ideally but they are not available directly
          // from rsp in this path unless stored via LL_CS_REQ
        }

        send_event_(bluetooth::hci::LeCsProcedureEnableCompleteBuilder(
                ErrorCode::SUCCESS, connection.handle, config_id, bluetooth::hci::Enable::ENABLED,
                tone_antenna_config_selection, tx_power_delta, rsp->GetSubeventLen(),
                rsp->GetSubeventsPerEvent(), rsp->GetSubeventInterval(), rsp->GetEventInterval(),
                min_procedure_interval, max_procedure_count, max_procedure_len));
      }
    }
    if (config_it != connection.cs_parameters.config_map.end()) {
      config_it->second.enabled = true;
      config_it->second.remaining_procedure_count =
              config_it->second.procedure_parameters.has_value()
                      ? config_it->second.procedure_parameters->max_procedure_count
                      : 1;
      config_it->second.result_timeout = std::chrono::steady_clock::now() + kCsProcedureInterval;
    }
  }
}

void LeController::IncomingLlCsChannelMapInd(LeAclConnection& connection,
                                             model::packets::LinkLayerPacketView incoming) {
  auto ind = model::packets::LlCsChannelMapIndView::Decode(incoming);
  ASSERT(ind.has_value());

  for (auto& [_, config] : connection.cs_parameters.config_map) {
    if (config.enabled) {
      config.channel_map = ind->GetChannelMap();
    }
  }
}

void LeController::IncomingLlCsInd(LeAclConnection& connection,
                                   model::packets::LinkLayerPacketView incoming) {
  if (!channel_sounding_host_support_) {
    return;
  }

  auto ind = model::packets::LlCsIndView::Decode(incoming);
  ASSERT(ind.has_value());

  uint8_t config_id = ind->GetConfigId();
  auto config_it = connection.cs_parameters.config_map.find(config_id);
  if (connection.role == bluetooth::hci::Role::PERIPHERAL) {
    INFO(id_, "CS procedure started (Config ID: {})", config_id);

    if (IsLeEventUnmasked(SubeventCode::LE_CS_PROCEDURE_ENABLE_COMPLETE)) {
      if (config_it != connection.cs_parameters.config_map.end()) {
        uint8_t tone_antenna_config_selection = 0;
        int8_t tx_power_delta = 0;
        uint16_t min_procedure_interval = 0;
        uint16_t max_procedure_count = 0;
        uint16_t max_procedure_len = 0;

        if (config_it->second.procedure_parameters.has_value()) {
          const auto& params = config_it->second.procedure_parameters.value();
          tone_antenna_config_selection = params.tone_antenna_config_selection;
          tx_power_delta = params.tx_power_delta;
          min_procedure_interval = params.min_procedure_interval;
          max_procedure_count = params.max_procedure_count;
          max_procedure_len = params.max_procedure_len;
        } else {
          tone_antenna_config_selection = ind->GetAci();
          tx_power_delta = ind->GetPwrDelta();
        }

        send_event_(bluetooth::hci::LeCsProcedureEnableCompleteBuilder(
                ErrorCode::SUCCESS, connection.handle, config_id, bluetooth::hci::Enable::ENABLED,
                tone_antenna_config_selection, tx_power_delta, ind->GetSubeventLen(),
                ind->GetSubeventsPerEvent(), ind->GetSubeventInterval(), ind->GetEventInterval(),
                min_procedure_interval, max_procedure_count, max_procedure_len));
      }
    }

    if (config_it != connection.cs_parameters.config_map.end()) {
      config_it->second.enabled = true;
      config_it->second.remaining_procedure_count =
              config_it->second.procedure_parameters.has_value()
                      ? config_it->second.procedure_parameters->max_procedure_count
                      : 1;
      config_it->second.result_timeout = std::chrono::steady_clock::now() + kCsProcedureInterval;
    }
  }
}

void LeController::IncomingLlCsTerminateReq(LeAclConnection& connection,
                                            model::packets::LinkLayerPacketView incoming) {
  auto terminate_req = model::packets::LlCsTerminateReqView::Decode(incoming);
  ASSERT(terminate_req.has_value());
  auto error_code = terminate_req->GetErrorCode();
  auto config_it = connection.cs_parameters.config_map.find(terminate_req->GetConfigId());

  //  Additionally, the Link Layer receiving the LL_CS_TERMINATE_REQ PDU shall
  //  respond by sending an LL_REJECT_EXT_IND PDU with error code Command
  //  Disallowed (0x0C) if the Config_ID value received is not associated with the
  //  CS procedure repeat series associated with the received ProcCount value.
  if (config_it == connection.cs_parameters.config_map.end()) {
    DEBUG(id_, "Config ID {} not found", terminate_req->GetConfigId());
    error_code = static_cast<uint8_t>(ErrorCode::COMMAND_DISALLOWED);
  } else if (error_code == static_cast<uint8_t>(ErrorCode::SUCCESS)) {
    config_it->second.enabled = false;
  }

  SendLeLinkLayerPacket(model::packets::LlCsTerminateRspBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          terminate_req->GetConfigId(), terminate_req->GetProcedureCount(), error_code));

  if (IsLeEventUnmasked(SubeventCode::LE_CS_PROCEDURE_ENABLE_COMPLETE)) {
    send_event_(bluetooth::hci::LeCsProcedureEnableCompleteBuilder(
            static_cast<ErrorCode>(error_code), connection.handle, terminate_req->GetConfigId(),
            bluetooth::hci::Enable::DISABLED, 0 /* tone_antenna_config_selection */,
            0 /* selected_tx_power */, 0 /* subevent_len */, 0 /* subevents_per_event */,
            0 /* subevent_interval */, 0 /* event_interval */, 0 /*procedure_interval */,
            0 /*procedure_count*/, 0 /*max_procedure_len*/));
  }
}

void LeController::IncomingLlCsTerminateRsp(LeAclConnection& connection,
                                            model::packets::LinkLayerPacketView incoming) {
  auto terminate_rsp = model::packets::LlCsTerminateRspView::Decode(incoming);
  ASSERT(terminate_rsp.has_value());

  if (IsLeEventUnmasked(SubeventCode::LE_CS_PROCEDURE_ENABLE_COMPLETE)) {
    send_event_(bluetooth::hci::LeCsProcedureEnableCompleteBuilder(
            static_cast<ErrorCode>(terminate_rsp->GetErrorCode()), connection.handle,
            terminate_rsp->GetConfigId(), bluetooth::hci::Enable::DISABLED,
            0 /* tone_antenna_config_selection */, 0 /* selected_tx_power */, 0 /* subevent_len */,
            0 /* subevents_per_event */, 0 /* subevent_interval */, 0 /* event_interval */,
            0 /*procedure_interval */, 0 /*procedure_count*/, 0 /*max_procedure_len*/));
  }
}

void LeController::LeChannelSounding() {
  auto now = std::chrono::steady_clock::now();
  for (auto handle : connections_.GetLeAclHandles()) {
    auto& connection = connections_.GetLeAclConnection(handle);
    for (auto& [config_id, config] : connection.cs_parameters.config_map) {
      if (config.enabled && config.remaining_procedure_count > 0 &&
          config.result_timeout.has_value() && now >= config.result_timeout.value()) {
        DEBUG(id_, "Sending CS subevent result; procedures remaining: {}",
              config.remaining_procedure_count);
        config.remaining_procedure_count--;
        SendLeCsSubeventResult(connection, config);
        connection.cs_parameters.procedure_count++;
        if (config.remaining_procedure_count > 0) {
          config.result_timeout = now + kCsProcedureInterval;
        } else {
          config.enabled = false;
        }
      }
    }
  }
}

void LeController::SendLeCsSubeventResult(LeAclConnection& connection, LeCsConfig& config) {
  if (!IsLeEventUnmasked(SubeventCode::LE_CS_SUBEVENT_RESULT)) {
    return;
  }

  unsigned simulated_distance_cm = 10;
  if (ranging_estimator_) {
    simulated_distance_cm = ranging_estimator_(connection.own_address.GetAddress(),
                                               connection.address.GetAddress());
  }

  auto connection_handle = connection.handle;

  std::vector<bluetooth::hci::LeCsResultDataStructure> results;
  uint16_t total_steps_requested = config.max_main_mode_steps;
  uint8_t main_mode_type = config.main_mode_type;
  uint16_t kMinMainModeSteps = 48;
  if (total_steps_requested < kMinMainModeSteps) {
    total_steps_requested = kMinMainModeSteps;
  }
  bool is_initiator = config.role == static_cast<uint8_t>(bluetooth::hci::CsRole::INITIATOR);
  bool has_sounding_sequence =
          (config.rtt_type ==
                   static_cast<uint8_t>(
                           bluetooth::hci::CsRttType::RTT_WITH_32_BIT_SOUNDING_SEQUENCE) ||
           config.rtt_type ==
                   static_cast<uint8_t>(
                           bluetooth::hci::CsRttType::RTT_WITH_96_BIT_SOUNDING_SEQUENCE));
  uint8_t num_antenna_paths = 1;
  uint16_t num_tone_data = num_antenna_paths + 1;

  // 1. Hoist Invariants: Calculate sizes outside the loop
  // Please refer Core Spec Vol 4, Part E § 7.7.6.44 for calculation of data size based on main mode
  // type.
  uint8_t mode1_size = has_sounding_sequence ? 14 : 6;
  uint8_t mode2_size = 1 + (4 * num_tone_data);
  uint8_t step_data_size;

  switch (main_mode_type) {
    case 0:
      step_data_size = is_initiator ? 5 : 3;
      break;
    case 1:
      step_data_size = mode1_size;
      break;
    case 2:
      step_data_size = mode2_size;
      break;
    case 3:
      step_data_size = mode1_size + mode2_size;
      break;
    default:
      step_data_size = 5;
      break;
  }

  double distance_meters = simulated_distance_cm / 100.0;
  double speed_of_light = 299792458.0;
  double time_delay_s = distance_meters / speed_of_light;
  uint16_t toa_tod = static_cast<uint16_t>((simulated_distance_cm * 2) / 15);

  // 3. Define helper lambdas for bit-packing
  auto pack_mode1 = [&](std::vector<uint8_t>& data_out, size_t offset) {
    data_out[offset + 0] = 0;     // Packet_Quality
    data_out[offset + 1] = 0xFF;  // Packet_NADM
    data_out[offset + 2] = 0x7F;  // Packet_RSSI
    data_out[offset + 3] = static_cast<uint8_t>(toa_tod & 0xFF);
    data_out[offset + 4] = static_cast<uint8_t>((toa_tod >> 8) & 0xFF);
    data_out[offset + 5] = 1;  // Packet_Antenna
    if (has_sounding_sequence) {
      // Cleanly fill the 8 bytes of PCT1 and PCT2 with 0xFF
      std::fill(data_out.begin() + offset + 6, data_out.begin() + offset + 14, 0xFF);
    }
  };

  auto pack_mode2 = [&](std::vector<uint8_t>& data_out, size_t offset, int16_t i_val,
                        int16_t q_val) {
    data_out[offset] = 0;  // Antenna_Path_Permutation_Index
    for (int k = 0; k < num_tone_data; k++) {
      int t_offset = offset + 1 + (k * 4);
      data_out[t_offset] = i_val & 0xFF;
      data_out[t_offset + 1] = ((q_val & 0xF) << 4) | ((i_val >> 8) & 0xF);
      data_out[t_offset + 2] = (q_val >> 4) & 0xFF;
      data_out[t_offset + 3] = 0;  // Tone Quality Indicator
    }
  };

  // 4. Flattened Iteration Loop
  while (results.size() < total_steps_requested) {
    config.last_rotated_channel = (config.last_rotated_channel + 1) % 80;
    uint8_t current_ch = config.last_rotated_channel;

    if (!(config.channel_map[current_ch / 8] & (1 << (current_ch % 8)))) {
      continue;
    }
    // Calculate channel-specific physics
    double freq_mhz = 2402.0 + current_ch;
    double freq_hz = freq_mhz * 1000000.0;
    // The Host CS distance algorithm adds up phases from both initiator and reflector:
    // (Phase_Initiator + Phase_Reflector_Turnaround).
    // If we specify a 2-way delay for each Endpoint here, the Host perceives double the physical
    // distance because it inherently factors both endpoint measurements as part of a single
    // Roundtrip link! To correct this, we report a realistic independent measurement (one-way
    // physical delay)
    double phase = -2.0 * std::numbers::pi * freq_hz * time_delay_s;
    int16_t i_sample = static_cast<int16_t>(cos(phase) * 2047.0);
    int16_t q_sample = static_cast<int16_t>(sin(phase) * 2047.0);

    std::vector<uint8_t> data(step_data_size, 0);

    switch (main_mode_type) {
      case 0:
        data[0] = 0;     // Packet_Quality
        data[1] = 0x7F;  // Packet_RSSI
        data[2] = 1;     // Packet_Antenna
        if (is_initiator) {
          data[3] = 0;  // Measured_Freq_Offset LSB
          data[4] = 0;  // Measured_Freq_Offset MSB
        }
        break;
      case 1:
        pack_mode1(data, 0);
        break;
      case 2:
        pack_mode2(data, 0, i_sample, q_sample);
        break;
      case 3:
        pack_mode1(data, 0);
        pack_mode2(data, mode1_size, i_sample, q_sample);
        break;
    }

    bluetooth::hci::LeCsResultDataStructure res;
    res.step_mode_ = static_cast<uint8_t>(main_mode_type);
    res.step_channel_ = current_ch;
    res.step_data_ = std::move(data);

    results.push_back(std::move(res));
  }

  const size_t max_payload = 255;
  const size_t first_event_header_size = 16;  // Based on PDL fields
  const size_t continue_event_header_size = 9;

  size_t result_index = 0;
  size_t current_size = 0;
  std::vector<bluetooth::hci::LeCsResultDataStructure> current_batch;

  // Fill first packet (LE_CS_SUBEVENT_RESULT)

  size_t result_size = results[result_index].EncodedSize();
  for (; result_index < results.size(); ++result_index) {
    if (first_event_header_size + current_size + result_size > max_payload) {
      break;
    }
    current_size += result_size;
    current_batch.push_back(std::move(results[result_index]));
  }

  bool more_results = result_index < results.size();
  bluetooth::hci::CsSubeventDoneStatus first_status =
          more_results ? bluetooth::hci::CsSubeventDoneStatus::PARTIAL_RESULTS
                       : bluetooth::hci::CsSubeventDoneStatus::ALL_RESULTS_COMPLETE;
  bluetooth::hci::CsProcedureDoneStatus first_proc_status =
          more_results ? bluetooth::hci::CsProcedureDoneStatus::PARTIAL_RESULTS
                       : bluetooth::hci::CsProcedureDoneStatus::ALL_RESULTS_COMPLETE;

  send_event_(bluetooth::hci::LeCsSubeventResultBuilder(
          connection_handle, config.config_id, 0 /* start_acl_conn_event_counter */,
          connection.cs_parameters.procedure_count, 0xC000 /* frequency_compensation */,
          0x7f /* reference_power_level */, first_proc_status, first_status,
          bluetooth::hci::ProcedureAbortReason::NO_ABORT,
          bluetooth::hci::SubeventAbortReason::NO_ABORT, 1 /* num_antenna_paths */,
          std::move(current_batch)));

  if (!IsLeEventUnmasked(SubeventCode::LE_CS_SUBEVENT_RESULT_CONTINUE)) {
    return;
  }
  // Fill subsequent packets (LE_CS_SUBEVENT_RESULT_CONTINUE)
  while (more_results) {
    current_size = 0;
    current_batch.clear();
    for (; result_index < results.size(); ++result_index) {
      size_t result_size = results[result_index].EncodedSize();
      if (continue_event_header_size + current_size + result_size > max_payload) {
        break;
      }
      current_size += result_size;
      current_batch.push_back(results[result_index]);
    }

    more_results = result_index < results.size();
    bluetooth::hci::CsSubeventDoneStatus continue_status =
            more_results ? bluetooth::hci::CsSubeventDoneStatus::PARTIAL_RESULTS
                         : bluetooth::hci::CsSubeventDoneStatus::ALL_RESULTS_COMPLETE;
    bluetooth::hci::CsProcedureDoneStatus continue_proc_status =
            more_results ? bluetooth::hci::CsProcedureDoneStatus::PARTIAL_RESULTS
                         : bluetooth::hci::CsProcedureDoneStatus::ALL_RESULTS_COMPLETE;

    send_event_(bluetooth::hci::LeCsSubeventResultContinueBuilder(
            connection_handle, config.config_id, continue_proc_status, continue_status,
            bluetooth::hci::ProcedureAbortReason::NO_ABORT,
            bluetooth::hci::SubeventAbortReason::NO_ABORT, 1 /* num_antenna_paths */,
            std::move(current_batch)));
  }
}

void LeController::SetSecureSimplePairingSupport(bool enable) {
  uint64_t bit = 0x1;
  secure_simple_pairing_host_support_ = enable;
  if (enable) {
    host_supported_features_ |= bit;
  } else {
    host_supported_features_ &= ~bit;
  }
}

void LeController::SetLeHostSupport(bool enable) {
  // TODO: Vol 2, Part C § 3.5 Feature requirements.
  // (65) LE Supported (Host)             implies
  //    (38) LE Supported (Controller)
  uint64_t bit = 0x2;
  le_host_support_ = enable;
  if (enable) {
    host_supported_features_ |= bit;
  } else {
    host_supported_features_ &= ~bit;
  }
}

void LeController::SetSecureConnectionsSupport(bool enable) {
  // TODO: Vol 2, Part C § 3.5 Feature requirements.
  // (67) Secure Connections (Host Support)           implies
  //    (64) Secure Simple Pairing (Host Support)     and
  //    (136) Secure Connections (Controller Support)
  uint64_t bit = 0x8;
  secure_connections_host_support_ = enable;
  if (enable) {
    host_supported_features_ |= bit;
  } else {
    host_supported_features_ &= ~bit;
  }
}

LeController::LeController(const Address& address, const ControllerProperties& properties,
                           uint32_t id)
    : id_(id), address_(address), properties_(properties), ll_(nullptr, link_layer_destroy) {
  if (properties_.quirks.has_default_random_address) {
    WARNING(id_, "Configuring a default random address for this controller");
    random_address_ = Address{0xba, 0xdb, 0xad, 0xba, 0xdb, 0xad};
  }

  controller_ops_ = {
          .user_pointer = this,
          .get_handle =
                  [](void* user, const uint8_t (*address)[6]) {
                    auto controller = static_cast<LeController*>(user);

                    // Returns the connection handle but only for established
                    // BR-EDR connections.
                    return controller->connections_.GetAclConnectionHandle(Address(*address))
                            .value_or(-1);
                  },

          .get_address =
                  [](void* user, uint16_t handle, uint8_t (*result)[6]) {
                    auto controller = static_cast<LeController*>(user);
                    Address address = {};

                    if (controller->connections_.HasLeAclHandle(handle)) {
                      address = controller->connections_.GetLeAclConnection(handle)
                                        .address.GetAddress();
                    }

                    std::copy(address.data(), address.data() + 6,
                              reinterpret_cast<uint8_t*>(result));
                  },

          .get_le_features =
                  [](void* user) {
                    auto controller = static_cast<LeController*>(user);
                    return controller->GetLeSupportedFeatures();
                  },

          .get_le_event_mask =
                  [](void* user) {
                    auto controller = static_cast<LeController*>(user);
                    return controller->le_event_mask_;
                  },

          .send_hci_event =
                  [](void* user, const uint8_t* data, uintptr_t len) {
                    auto controller = static_cast<LeController*>(user);

                    auto event_code = static_cast<EventCode>(data[0]);
                    controller->send_event_(bluetooth::hci::EventBuilder(
                            event_code, std::vector(data + 2, data + len)));
                  },

          .send_llcp_packet =
                  [](void* user, uint16_t acl_connection_handle, const uint8_t* data,
                     uintptr_t len) {
                    auto controller = static_cast<LeController*>(user);

                    if (!controller->connections_.HasLeAclHandle(acl_connection_handle)) {
                      ERROR("Dropping LLCP packet sent for unknown connection handle "
                            "0x{:x}",
                            acl_connection_handle);
                      return;
                    }

                    LeAclConnection const& connection =
                            controller->connections_.GetLeAclConnection(acl_connection_handle);
                    Address source = connection.own_address.GetAddress();
                    Address destination = connection.address.GetAddress();

                    controller->SendLeLinkLayerPacket(model::packets::LlcpBuilder(
                            source, destination, std::vector(data, data + len)));
                  },

          .get_advertiser_info =
                  [](void* user, uint8_t advertising_handle, bool* periodic_enabled) {
                    auto controller = static_cast<LeController*>(user);
                    auto it = controller->extended_advertisers_.find(advertising_handle);
                    if (it == controller->extended_advertisers_.end()) {
                      return false;
                    }

                    *periodic_enabled = it->second.IsPeriodicEnabled();
                    return true;
                  },

          .get_sync_big_info =
                  [](void* user, uint16_t sync_handle, uint8_t* num_bis, uint8_t* nse,
                     uint16_t* iso_interval, uint8_t* bn, uint8_t* pto, uint8_t* irc,
                     uint16_t* max_pdu, uint32_t* sdu_interval, uint16_t* max_sdu, uint8_t* phy,
                     uint8_t* framing, uint8_t* encryption) {
                    auto controller = static_cast<LeController*>(user);
                    auto it = controller->synchronized_.find(sync_handle);
                    if (it == controller->synchronized_.end()) {
                      return false;
                    }
                    if (auto const& big_info = it->second.big_info) {
                      *num_bis = big_info->num_bis_;
                      *nse = big_info->nse_;
                      *iso_interval = big_info->iso_interval_;
                      *bn = big_info->bn_;
                      *pto = big_info->pto_;
                      *irc = big_info->irc_;
                      *max_pdu = big_info->max_pdu_;
                      *sdu_interval = big_info->sdu_interval_;
                      *max_sdu = big_info->max_sdu_;
                      *phy = big_info->phy_;
                      *framing = big_info->framing_;
                      *encryption = big_info->encryption_;
                      return true;
                    }
                    return false;
                  },

          .get_sync_advertiser =
                  [](void* user, uint16_t sync_handle, uint8_t (*advertiser_address)[6],
                     uint8_t* advertising_sid) {
                    auto controller = static_cast<LeController*>(user);
                    auto it = controller->synchronized_.find(sync_handle);
                    if (it == controller->synchronized_.end()) {
                      return false;
                    }
                    Address const& address = it->second.advertiser_address;
                    std::copy(address.data(), address.data() + 6,
                              reinterpret_cast<uint8_t*>(advertiser_address));
                    *advertising_sid = it->second.advertising_sid;
                    return true;
                  },

          .send_big_terminate_ind =
                  [](void* user, uint8_t advertising_handle, uint8_t reason) {
                    auto controller = static_cast<LeController*>(user);
                    Address source = controller->address_;
                    model::packets::AddressType source_type = model::packets::AddressType::PUBLIC;
                    uint8_t sid = 0;
                    auto it = controller->extended_advertisers_.find(advertising_handle);
                    if (it != controller->extended_advertisers_.end()) {
                      AddressWithType advertiser_address = it->second.GetAdvertisingAddress();
                      source = advertiser_address.GetAddress();
                      source_type = static_cast<model::packets::AddressType>(
                              advertiser_address.GetAddressType());
                      sid = it->second.advertising_sid;
                    }
                    controller->SendLeLinkLayerPacket(model::packets::LlBigTerminateIndBuilder(
                            source, bluetooth::hci::Address::kEmpty, source_type, sid, reason, 0));
                  }};

  ll_.reset(link_layer_create(controller_ops_));
}

void LeController::RegisterRangingEstimator(
        std::function<unsigned(const Address source_address, const Address target_address)> const&
                callback) {
  ranging_estimator_ = callback;
}

LeController::~LeController() {}

void LeController::SendLeLinkLayerPacket(std::shared_ptr<std::vector<uint8_t>> packet,
                                         int8_t tx_power) {
  ScheduleTask(kNoDelayMs, [this, packet = std::move(packet), tx_power]() {
    send_to_remote_(packet, Phy::Type::LOW_ENERGY, tx_power);
  });
}

ErrorCode LeController::LeReadRemoteFeaturesPage0(uint16_t connection_handle) {
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto const& connection = connections_.GetLeAclConnection(connection_handle);
  SendLeLinkLayerPacket(model::packets::LeReadRemoteFeaturesBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress()));

  return ErrorCode::SUCCESS;
}

void LeController::IncomingPacket(model::packets::LinkLayerPacketView incoming, int8_t rssi) {
  auto destination_address = incoming.GetDestinationAddress();
  auto source_address = incoming.GetSourceAddress();

  // Handle connection-less packet types.
  // Whether the packet needs to be handled by this controller instance is decided
  // by the current controller state.
  switch (incoming.GetType()) {
    case model::packets::PacketType::LE_SCAN:
      return IncomingLeScanPacket(incoming);
    case model::packets::PacketType::LE_SCAN_RESPONSE:
      return IncomingLeScanResponsePacket(incoming, rssi);
    case model::packets::PacketType::LE_LEGACY_ADVERTISING_PDU:
      return IncomingLeLegacyAdvertisingPdu(incoming, rssi);
    case model::packets::PacketType::LE_EXTENDED_ADVERTISING_PDU:
      return IncomingLeExtendedAdvertisingPdu(incoming, rssi);
    case model::packets::PacketType::LE_PERIODIC_ADVERTISING_PDU:
      return IncomingLePeriodicAdvertisingPdu(incoming, rssi);
    case model::packets::PacketType::LL_BIG_TERMINATE_IND:
      return IncomingLlBigTerminateInd(incoming);
    case model::packets::PacketType::LE_CONNECT:
      return IncomingLeConnectPacket(incoming);
    case model::packets::PacketType::LE_CONNECT_COMPLETE:
      return IncomingLeConnectCompletePacket(incoming);
    case model::packets::PacketType::LE_BROADCAST_ISOCHRONOUS_PDU:
      return IncomingLeBroadcastIsochronousPdu(incoming);
    default:
      break;
  }

  // Verify the existence of an LE-ACL connection with the proper source and
  // destination addresses.
  auto connection_handle =
          connections_.GetLeAclConnectionHandle(destination_address, source_address);
  if (!connection_handle.has_value()) {
    DEBUG(id_, "[LL] {} | Dropping {} packet not addressed to me {}->{}", address_,
          PacketTypeToString(incoming.GetType()), source_address, destination_address);
    return;
  }

  // Update link timeout for valid ACL connections
  auto& connection = connections_.GetLeAclConnection(*connection_handle);
  connection.ResetLinkTimer();

  switch (incoming.GetType()) {
    case model::packets::PacketType::ACL:
      IncomingLeAclPacket(connection, incoming, rssi);
      break;
    case model::packets::PacketType::LE_CONNECTED_ISOCHRONOUS_PDU:
      IncomingLeConnectedIsochronousPdu(incoming);
      break;
    case model::packets::PacketType::LL_PERIODIC_SYNC_IND:
      IncomingLlPeriodicSyncInd(connection, incoming);
      break;
    case model::packets::PacketType::DISCONNECT:
      IncomingLeDisconnectPacket(connection, incoming);
      break;
    case model::packets::PacketType::LLCP:
      IncomingLlcpPacket(incoming);
      break;
    case model::packets::PacketType::LE_CONNECTION_PARAMETER_REQUEST:
      IncomingLeConnectionParameterRequest(connection, incoming);
      break;
    case model::packets::PacketType::LE_CONNECTION_PARAMETER_UPDATE:
      IncomingLeConnectionParameterUpdate(connection, incoming);
      break;
    case model::packets::PacketType::LE_ENCRYPT_CONNECTION:
      IncomingLeEncryptConnection(connection, incoming);
      break;
    case model::packets::PacketType::LE_ENCRYPT_CONNECTION_RESPONSE:
      IncomingLeEncryptConnectionResponse(connection, incoming);
      break;
    case (model::packets::PacketType::LE_READ_REMOTE_FEATURES):
      IncomingLeReadRemoteFeatures(connection, incoming);
      break;
    case (model::packets::PacketType::LE_READ_REMOTE_FEATURES_RESPONSE):
      IncomingLeReadRemoteFeaturesResponse(connection, incoming);
      break;
    case model::packets::PacketType::READ_REMOTE_VERSION_INFORMATION:
      IncomingReadRemoteVersion(incoming);
      break;
    case model::packets::PacketType::READ_REMOTE_VERSION_INFORMATION_RESPONSE:
      IncomingReadRemoteVersionResponse(incoming);
      break;
    case model::packets::PacketType::PING_REQUEST:
      IncomingPingRequest(incoming);
      break;
    case model::packets::PacketType::PING_RESPONSE:
      // ping responses require no action
      break;
    case model::packets::PacketType::LL_PHY_REQ:
      IncomingLlPhyReq(connection, incoming);
      break;
    case model::packets::PacketType::LL_PHY_RSP:
      IncomingLlPhyRsp(connection, incoming);
      break;
    case model::packets::PacketType::LL_PHY_UPDATE_IND:
      IncomingLlPhyUpdateInd(connection, incoming);
      break;
    case model::packets::PacketType::LL_SUBRATE_REQ:
      IncomingLlSubrateReq(connection, incoming);
      break;
    case model::packets::PacketType::LL_SUBRATE_IND:
      IncomingLlSubrateInd(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_CAPABILITIES_REQ:
      IncomingLlCsCapabilitiesReq(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_CAPABILITIES_RSP:
      IncomingLlCsCapabilitiesRsp(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_FAE_REQ:
      IncomingLlCsFaeReq(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_FAE_RSP:
      IncomingLlCsFaeRsp(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_CONFIG_REQ:
      IncomingLlCsConfigReq(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_CONFIG_RSP:
      IncomingLlCsConfigRsp(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_SEC_REQ:
      IncomingLlCsSecurityReq(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_SEC_RSP:
      IncomingLlCsSecurityRsp(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_REQ:
      IncomingLlCsReq(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_RSP:
      IncomingLlCsRsp(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_IND:
      IncomingLlCsInd(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_CHANNEL_MAP_IND:
      IncomingLlCsChannelMapInd(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_TERMINATE_REQ:
      IncomingLlCsTerminateReq(connection, incoming);
      break;
    case model::packets::PacketType::LL_CS_TERMINATE_RSP:
      IncomingLlCsTerminateRsp(connection, incoming);
      break;
    default:
      WARNING(id_, "Dropping unhandled packet of type {}",
              model::packets::PacketTypeToString(incoming.GetType()));
  }
}

void LeController::IncomingLeAclPacket(LeAclConnection& connection,
                                       model::packets::LinkLayerPacketView incoming, int8_t rssi) {
  auto acl = model::packets::AclView::Decode(incoming);
  ASSERT(acl.has_value());

  auto acl_data = acl->GetData();
  auto packet_boundary_flag = bluetooth::hci::PacketBoundaryFlag(acl->GetPacketBoundaryFlag());
  auto broadcast_flag = bluetooth::hci::BroadcastFlag(acl->GetBroadcastFlag());

  if (packet_boundary_flag ==
      bluetooth::hci::PacketBoundaryFlag::FIRST_NON_AUTOMATICALLY_FLUSHABLE) {
    packet_boundary_flag = bluetooth::hci::PacketBoundaryFlag::FIRST_AUTOMATICALLY_FLUSHABLE;
  }

  INFO(id_, "LE-ACL Packet [{}] {} -> {}", acl_data.size(), incoming.GetSourceAddress(),
       incoming.GetDestinationAddress());

  // Update the RSSI for the local ACL connection.
  connection.SetRssi(rssi);

  send_acl_(bluetooth::hci::AclBuilder(connection.handle, packet_boundary_flag, broadcast_flag,
                                       std::vector<uint8_t>(acl_data.begin(), acl_data.end())));
}

void LeController::IncomingReadRemoteVersion(model::packets::LinkLayerPacketView incoming) {
  SendLeLinkLayerPacket(model::packets::ReadRemoteVersionInformationResponseBuilder(
          incoming.GetDestinationAddress(), incoming.GetSourceAddress(),
          static_cast<uint8_t>(properties_.lmp_version),
          static_cast<uint16_t>(properties_.lmp_subversion), properties_.company_identifier));
}

void LeController::IncomingReadRemoteVersionResponse(model::packets::LinkLayerPacketView incoming) {
  auto view = model::packets::ReadRemoteVersionInformationResponseView::Decode(incoming);
  ASSERT(view.has_value());
  Address source = incoming.GetSourceAddress();
  Address destination = incoming.GetDestinationAddress();

  auto handle = connections_.GetLeAclConnectionHandle(destination, source);

  if (!handle.has_value()) {
    INFO(id_, "Discarding response from a disconnected device {}", source);
    return;
  }

  if (IsEventUnmasked(EventCode::READ_REMOTE_VERSION_INFORMATION_COMPLETE)) {
    send_event_(bluetooth::hci::ReadRemoteVersionInformationCompleteBuilder(
            ErrorCode::SUCCESS, *handle, view->GetLmpVersion(), view->GetManufacturerName(),
            view->GetLmpSubversion()));
  }
}

void LeController::IncomingLeDisconnectPacket(LeAclConnection& connection,
                                              model::packets::LinkLayerPacketView incoming) {
  INFO(id_, "Disconnect Packet");
  auto disconnect = model::packets::DisconnectView::Decode(incoming);
  ASSERT(disconnect.has_value());

  // /!\ The connection reference becomes invalid after it is removed from the
  //     connection handler.
  uint16_t connection_handle = connection.handle;
  ASSERT_LOG(connections_.Disconnect(connection_handle,
                                     [this](TaskId task_id) { CancelScheduledTask(task_id); }),
             "GetHandle() returned invalid handle 0x{:x}", connection_handle);

  uint8_t reason = disconnect->GetReason();
  // Will optionally notify CIS disconnections.
  ASSERT(link_layer_remove_link(ll_.get(), connection_handle, reason));
  SendDisconnectionCompleteEvent(connection_handle, ErrorCode(reason));
}

Address LeController::generate_rpa(std::array<uint8_t, LeController::kIrkSize> irk) {
  // most significant bit, bit7, bit6 is 01 to be resolvable random
  // Bits of the random part of prand shall not be all 1 or all 0
  std::array<uint8_t, 3> prand;
  prand[0] = std::rand();
  prand[1] = std::rand();
  prand[2] = std::rand();

  constexpr uint8_t BLE_RESOLVE_ADDR_MSB = 0x40;
  prand[2] &= ~0xC0;  // BLE Address mask
  if ((prand[0] == 0x00 && prand[1] == 0x00 && prand[2] == 0x00) ||
      (prand[0] == 0xFF && prand[1] == 0xFF && prand[2] == 0x3F)) {
    prand[0] = (uint8_t)(std::rand() % 0xFE + 1);
  }
  prand[2] |= BLE_RESOLVE_ADDR_MSB;

  Address rpa;
  rpa.address[3] = prand[0];
  rpa.address[4] = prand[1];
  rpa.address[5] = prand[2];

  /* encrypt with IRK */
  rootcanal::crypto::Octet16 p = rootcanal::crypto::aes_128(irk, prand.data(), 3);

  /* set hash to be LSB of rpAddress */
  rpa.address[0] = p[0];
  rpa.address[1] = p[1];
  rpa.address[2] = p[2];
  INFO("RPA {}", rpa);
  return rpa;
}

bool LeController::irk_is_zero(std::array<uint8_t, LeController::kIrkSize> irk) {
  return std::all_of(irk.begin(), irk.end(), [](uint8_t b) { return b == 0; });
}

// Handle legacy advertising PDUs while in the Scanning state.
void LeController::ScanIncomingLeLegacyAdvertisingPdu(
        model::packets::LeLegacyAdvertisingPduView& pdu, uint8_t rssi) {
  if (!scanner_.IsEnabled()) {
    return;
  }

  auto advertising_type = pdu.GetAdvertisingType();
  std::vector<uint8_t> advertising_data = pdu.GetAdvertisingData();

  AddressWithType advertising_address{pdu.GetSourceAddress(),
                                      static_cast<AddressType>(pdu.GetAdvertisingAddressType())};

  AddressWithType target_address{pdu.GetDestinationAddress(),
                                 static_cast<AddressType>(pdu.GetTargetAddressType())};

  bool scannable_advertising =
          advertising_type == model::packets::LegacyAdvertisingType::ADV_IND ||
          advertising_type == model::packets::LegacyAdvertisingType::ADV_SCAN_IND;

  bool directed_advertising =
          advertising_type == model::packets::LegacyAdvertisingType::ADV_DIRECT_IND;

  bool connectable_advertising =
          advertising_type == model::packets::LegacyAdvertisingType::ADV_IND ||
          advertising_type == model::packets::LegacyAdvertisingType::ADV_DIRECT_IND;

  // TODO: check originating PHY, compare against active scanning PHYs
  // (scanner_.le_1m_phy or scanner_.le_coded_phy).

  // When a scanner receives an advertising packet that contains a resolvable
  // private address for the advertiser’s device address (AdvA field) and
  // address resolution is enabled, the Link Layer shall resolve the private
  // address. The scanner’s filter policy shall then determine if the scanner
  // responds with a scan request.
  AddressWithType resolved_advertising_address =
          ResolvePrivateAddress(advertising_address).value_or(advertising_address);

  if (resolved_advertising_address != advertising_address) {
    DEBUG(id_, "Resolved the advertising address {} to {}", advertising_address,
          resolved_advertising_address);
  }

  // Vol 6, Part B § 4.3.3 Scanner filter policy
  switch (scanner_.scan_filter_policy) {
    case bluetooth::hci::LeScanningFilterPolicy::ACCEPT_ALL:
    case bluetooth::hci::LeScanningFilterPolicy::CHECK_INITIATORS_IDENTITY:
      break;
    case bluetooth::hci::LeScanningFilterPolicy::FILTER_ACCEPT_LIST_ONLY:
    case bluetooth::hci::LeScanningFilterPolicy::FILTER_ACCEPT_LIST_AND_INITIATORS_IDENTITY:
      if (!LeFilterAcceptListContainsDevice(resolved_advertising_address)) {
        DEBUG(id_,
              "Legacy advertising ignored by scanner because the advertising "
              "address {} is not in the filter accept list",
              resolved_advertising_address);
        return;
      }
      break;
  }

  // When LE_Set_Scan_Enable is used:
  //
  // When the Scanning_Filter_Policy is set to 0x02 or 0x03 (see Section 7.8.10)
  // and a directed advertisement was received where the advertiser used a
  // resolvable private address which the Controller is unable to resolve, an
  // HCI_LE_Directed_Advertising_Report event shall be generated instead of an
  // HCI_LE_Advertising_Report event.
  bool should_send_directed_advertising_report = false;

  if (directed_advertising) {
    switch (scanner_.scan_filter_policy) {
      // In both basic scanner filter policy modes, a directed advertising PDU
      // shall be ignored unless either:
      //  • the TargetA field is identical to the scanner's device address, or
      //  • the TargetA field is a resolvable private address, address
      //  resolution is enabled, and the address is resolved successfully
      case bluetooth::hci::LeScanningFilterPolicy::ACCEPT_ALL:
      case bluetooth::hci::LeScanningFilterPolicy::FILTER_ACCEPT_LIST_ONLY:
        if (!ValidateTargetA(target_address, resolved_advertising_address)) {
          DEBUG(id_,
                "Legacy advertising ignored by scanner because the directed "
                "address {} does not match the current device or cannot be "
                "resolved",
                target_address);
          return;
        }
        break;
      // These are identical to the basic modes except
      // that a directed advertising PDU shall be ignored unless either:
      //  • the TargetA field is identical to the scanner's device address, or
      //  • the TargetA field is a resolvable private address.
      case bluetooth::hci::LeScanningFilterPolicy::CHECK_INITIATORS_IDENTITY:
      case bluetooth::hci::LeScanningFilterPolicy::FILTER_ACCEPT_LIST_AND_INITIATORS_IDENTITY:
        if (!IsLocalPublicOrRandomAddress(target_address) && !target_address.IsRpa()) {
          DEBUG(id_,
                "Legacy advertising ignored by scanner because the directed "
                "address {} does not match the current device or is not a "
                "resovable private address",
                target_address);
          return;
        }
        should_send_directed_advertising_report =
                target_address.IsRpa() &&
                !ResolveTargetA(target_address, resolved_advertising_address);
        break;
    }
  }

  bool should_send_advertising_report = true;
  if (scanner_.filter_duplicates != bluetooth::hci::FilterDuplicates::DISABLED) {
    if (scanner_.IsPacketInHistory(pdu.bytes())) {
      should_send_advertising_report = false;
    } else {
      scanner_.AddPacketToHistory(pdu.bytes());
    }
  }

  // Legacy scanning, directed advertising.
  if (LegacyAdvertising() && should_send_advertising_report &&
      should_send_directed_advertising_report &&
      IsLeEventUnmasked(SubeventCode::LE_DIRECTED_ADVERTISING_REPORT)) {
    bluetooth::hci::LeDirectedAdvertisingResponse response;
    response.event_type_ = bluetooth::hci::DirectAdvertisingEventType::ADV_DIRECT_IND;
    response.address_type_ = static_cast<bluetooth::hci::DirectAdvertisingAddressType>(
            resolved_advertising_address.GetAddressType());
    response.address_ = resolved_advertising_address.GetAddress();
    response.direct_address_type_ = bluetooth::hci::DirectAddressType::RANDOM_DEVICE_ADDRESS;
    response.direct_address_ = target_address.GetAddress();
    response.rssi_ = rssi;

    send_event_(bluetooth::hci::LeDirectedAdvertisingReportBuilder({response}));
  }

  // Legacy scanning, un-directed advertising.
  if (LegacyAdvertising() && should_send_advertising_report &&
      !should_send_directed_advertising_report &&
      IsLeEventUnmasked(SubeventCode::LE_ADVERTISING_REPORT)) {
    bluetooth::hci::LeAdvertisingResponse response;
    response.address_type_ = resolved_advertising_address.GetAddressType();
    response.address_ = resolved_advertising_address.GetAddress();
    response.advertising_data_ = advertising_data;
    response.rssi_ = rssi;

    switch (advertising_type) {
      case model::packets::LegacyAdvertisingType::ADV_IND:
        response.event_type_ = bluetooth::hci::AdvertisingEventType::ADV_IND;
        break;
      case model::packets::LegacyAdvertisingType::ADV_DIRECT_IND:
        response.event_type_ = bluetooth::hci::AdvertisingEventType::ADV_DIRECT_IND;
        break;
      case model::packets::LegacyAdvertisingType::ADV_SCAN_IND:
        response.event_type_ = bluetooth::hci::AdvertisingEventType::ADV_SCAN_IND;
        break;
      case model::packets::LegacyAdvertisingType::ADV_NONCONN_IND:
        response.event_type_ = bluetooth::hci::AdvertisingEventType::ADV_NONCONN_IND;
        break;
    }

    send_event_(bluetooth::hci::LeAdvertisingReportBuilder({response}));
  }

  // Extended scanning.
  if (ExtendedAdvertising() && should_send_advertising_report &&
      IsLeEventUnmasked(SubeventCode::LE_EXTENDED_ADVERTISING_REPORT)) {
    bluetooth::hci::LeExtendedAdvertisingResponse response;
    response.connectable_ = connectable_advertising;
    response.scannable_ = scannable_advertising;
    response.directed_ = directed_advertising;
    response.scan_response_ = false;
    response.legacy_ = true;
    response.data_status_ = bluetooth::hci::DataStatus::COMPLETE;
    response.address_type_ = static_cast<bluetooth::hci::DirectAdvertisingAddressType>(
            resolved_advertising_address.GetAddressType());
    response.address_ = resolved_advertising_address.GetAddress();
    response.primary_phy_ = bluetooth::hci::PrimaryPhyType::LE_1M;
    response.secondary_phy_ = bluetooth::hci::SecondaryPhyType::NO_PACKETS;
    response.advertising_sid_ = 0xff;  // ADI not provided.
    response.tx_power_ = 0x7f;         // TX power information not available.
    response.rssi_ = rssi;
    response.periodic_advertising_interval_ = 0;  // No periodic advertising.
    if (directed_advertising) {
      response.direct_address_type_ =
              bluetooth::hci::DirectAdvertisingAddressType(target_address.GetAddressType());
      response.direct_address_ = target_address.GetAddress();
    } else {
      response.direct_address_type_ =
              bluetooth::hci::DirectAdvertisingAddressType::NO_ADDRESS_PROVIDED;
      response.direct_address_ = Address::kEmpty;
    }
    response.advertising_data_ = advertising_data;

    send_event_(bluetooth::hci::LeExtendedAdvertisingReportBuilder({response}));
  }

  // Did the user enable Active scanning ?
  bool active_scanning = (scanner_.le_1m_phy.enabled &&
                          scanner_.le_1m_phy.scan_type == bluetooth::hci::LeScanType::ACTIVE) ||
                         (scanner_.le_coded_phy.enabled &&
                          scanner_.le_coded_phy.scan_type == bluetooth::hci::LeScanType::ACTIVE);

  // Active scanning.
  // Note: only send SCAN requests in response to scannable advertising
  // events (ADV_IND, ADV_SCAN_IND).
  if (!scannable_advertising) {
    DEBUG(id_,
          "Not sending LE Scan request to advertising address {} because "
          "it is not scannable",
          advertising_address);
  } else if (!active_scanning) {
    DEBUG(id_,
          "Not sending LE Scan request to advertising address {} because "
          "the scanner is passive",
          advertising_address);
  } else if (scanner_.pending_scan_requests.find(advertising_address) !=
             scanner_.pending_scan_requests.end()) {
    DEBUG(id_,
          "Not sending LE Scan request to advertising address {} because "
          "an LE Scan request is already pending",
          advertising_address);
  } else if (!should_send_advertising_report) {
    DEBUG(id_,
          "Not sending LE Scan request to advertising address {} because "
          "the advertising message was filtered",
          advertising_address);
  } else {
    // TODO: apply privacy mode in resolving list.
    // Scan requests with public or random device addresses must be ignored
    // when the peer has network privacy mode.

    AddressWithType public_address{address_, AddressType::PUBLIC_DEVICE_ADDRESS};
    AddressWithType random_address{random_address_, AddressType::RANDOM_DEVICE_ADDRESS};
    std::optional<AddressWithType> resolvable_scanning_address =
            GenerateResolvablePrivateAddress(resolved_advertising_address, IrkSelection::Local);

    // The ScanA field of the scanning PDU is generated using the
    // Resolving List’s Local IRK value and the Resolvable Private Address
    // Generation procedure (see Section 1.3.2.2), or the address is provided
    // by the Host.
    AddressWithType scanning_address;
    switch (scanner_.own_address_type) {
      case bluetooth::hci::OwnAddressType::PUBLIC_DEVICE_ADDRESS:
        scanning_address = public_address;
        break;
      case bluetooth::hci::OwnAddressType::RANDOM_DEVICE_ADDRESS:
        // The random address is checked in Le_Set_Scan_Enable or
        // Le_Set_Extended_Scan_Enable.
        ASSERT(random_address_ != Address::kEmpty);
        scanning_address = random_address;
        break;
      case bluetooth::hci::OwnAddressType::RESOLVABLE_OR_PUBLIC_ADDRESS:
        scanning_address = resolvable_scanning_address.value_or(public_address);
        break;
      case bluetooth::hci::OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS:
        // The random address is checked in Le_Set_Scan_Enable or
        // Le_Set_Extended_Scan_Enable.
        ASSERT(random_address_ != Address::kEmpty);
        scanning_address = resolvable_scanning_address.value_or(random_address);
        break;
    }

    // Save the original advertising type to report if the advertising
    // is connectable in the scan response report.
    scanner_.pending_scan_requests[advertising_address] = Scanner::ScanRequest{
            .connectable = connectable_advertising,
            .extended = false,
            .primary_phy = model::packets::PhyType::LE_1M,
            .secondary_phy = model::packets::PhyType::NO_PACKETS,
            .timeout = std::chrono::steady_clock::now() + kScanRequestTimeout,
    };

    INFO(id_,
         "Sending LE Scan request to advertising address {} with scanning "
         "address {}",
         advertising_address, scanning_address);

    // The advertiser’s device address (AdvA field) in the scan request PDU
    // shall be the same as the advertiser’s device address (AdvA field)
    // received in the advertising PDU to which the scanner is responding.
    SendLeLinkLayerPacket(model::packets::LeScanBuilder(
            scanning_address.GetAddress(), advertising_address.GetAddress(),
            static_cast<model::packets::AddressType>(scanning_address.GetAddressType()),
            static_cast<model::packets::AddressType>(advertising_address.GetAddressType())));
  }
}

void LeController::ConnectIncomingLeLegacyAdvertisingPdu(
        model::packets::LeLegacyAdvertisingPduView& pdu, uint8_t rssi) {
  if (!initiator_.IsEnabled()) {
    return;
  }

  auto advertising_type = pdu.GetAdvertisingType();
  bool connectable_advertising =
          advertising_type == model::packets::LegacyAdvertisingType::ADV_IND ||
          advertising_type == model::packets::LegacyAdvertisingType::ADV_DIRECT_IND;
  bool directed_advertising =
          advertising_type == model::packets::LegacyAdvertisingType::ADV_DIRECT_IND;

  // Connection.
  // Note: only send CONNECT requests in response to connectable advertising
  // events (ADV_IND, ADV_DIRECT_IND).
  if (!connectable_advertising) {
    DEBUG(id_,
          "Legacy advertising ignored by initiator because it is not "
          "connectable");
    return;
  }
  if (initiator_.pending_connect_request) {
    DEBUG(id_,
          "Legacy advertising ignored because an LE Connect request is already "
          "pending");
    return;
  }

  AddressWithType advertising_address{pdu.GetSourceAddress(),
                                      static_cast<AddressType>(pdu.GetAdvertisingAddressType())};

  AddressWithType target_address{pdu.GetDestinationAddress(),
                                 static_cast<AddressType>(pdu.GetTargetAddressType())};

  AddressWithType resolved_advertising_address =
          ResolvePrivateAddress(advertising_address).value_or(advertising_address);

  // Vol 6, Part B § 4.3.5 Initiator filter policy.
  switch (initiator_.initiator_filter_policy) {
    case bluetooth::hci::InitiatorFilterPolicy::USE_PEER_ADDRESS:
      if (resolved_advertising_address != initiator_.peer_address) {
        DEBUG(id_,
              "Legacy advertising ignored by initiator because the "
              "advertising address {} does not match the peer address {}",
              resolved_advertising_address, initiator_.peer_address);
        return;
      }
      break;
    case bluetooth::hci::InitiatorFilterPolicy::USE_FILTER_ACCEPT_LIST_WITH_PEER_ADDRESS:
      if (!LeFilterAcceptListContainsDeviceWithThreshold(resolved_advertising_address,
                                                         static_cast<int8_t>(rssi),
                                                         pdu.GetAdvertisingData())) {
        DEBUG(id_,
              "Legacy advertising ignored by initiator because the "
              "advertising address {} is not in the filter accept list or threshold not met",
              resolved_advertising_address);
        return;
      }
      break;
    case bluetooth::hci::InitiatorFilterPolicy::USE_DECISION_PDUS:
    case bluetooth::hci::InitiatorFilterPolicy::USE_FILTER_ACCEPT_LIST_WITH_DECISION_PDUS:
      DEBUG(id_,
            "Legacy advertising ignored by initiated because the "
            "initiator filter policy is unsupported");
      return;
  }

  // When an initiator receives a directed connectable advertising event that
  // contains a resolvable private address for the target’s address
  // (TargetA field) and address resolution is enabled, the Link Layer shall
  // resolve the private address using the resolving list’s Local IRK values.
  // An initiator that has been instructed by the Host to use Resolvable Private
  // Addresses shall not respond to directed connectable advertising events that
  // contain Public or Static addresses for the target’s address (TargetA
  // field).
  if (directed_advertising) {
    if (!ValidateTargetA(target_address, resolved_advertising_address)) {
      DEBUG(id_,
            "Directed legacy advertising ignored by initiator because the "
            "target address {} does not match the current device addresses",
            target_address);
      return;
    }
    if (!target_address.IsRpa() &&
        (initiator_.own_address_type == OwnAddressType::RESOLVABLE_OR_PUBLIC_ADDRESS ||
         initiator_.own_address_type == OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS)) {
      DEBUG(id_,
            "Directed legacy advertising ignored by initiator because the "
            "target address {} is static or public and the initiator is "
            "configured to use resolvable addresses",
            target_address);
      return;
    }
  }

  AddressWithType public_address{address_, AddressType::PUBLIC_DEVICE_ADDRESS};
  AddressWithType random_address{random_address_, AddressType::RANDOM_DEVICE_ADDRESS};
  std::optional<AddressWithType> resolvable_initiating_address =
          GenerateResolvablePrivateAddress(resolved_advertising_address, IrkSelection::Local);

  // The Link Layer shall use resolvable private addresses for the initiator’s
  // device address (InitA field) when initiating connection establishment with
  // an associated device that exists in the Resolving List.
  AddressWithType initiating_address;
  switch (initiator_.own_address_type) {
    case bluetooth::hci::OwnAddressType::PUBLIC_DEVICE_ADDRESS:
      initiating_address = public_address;
      break;
    case bluetooth::hci::OwnAddressType::RANDOM_DEVICE_ADDRESS:
      // The random address is checked in Le_Create_Connection or
      // Le_Extended_Create_Connection.
      ASSERT(random_address_ != Address::kEmpty);
      initiating_address = random_address;
      break;
    case bluetooth::hci::OwnAddressType::RESOLVABLE_OR_PUBLIC_ADDRESS:
      initiating_address = resolvable_initiating_address.value_or(public_address);
      break;
    case bluetooth::hci::OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS:
      // The random address is checked in Le_Create_Connection or
      // Le_Extended_Create_Connection.
      ASSERT(random_address_ != Address::kEmpty);
      initiating_address = resolvable_initiating_address.value_or(random_address);
      break;
  }

  initiator_.pending_connect_request = advertising_address;
  initiator_.initiating_address = initiating_address.GetAddress();

  INFO(id_, "Sending LE Connect request to {} with initiating address {}",
       resolved_advertising_address, initiating_address);

  // The advertiser’s device address (AdvA field) in the initiating PDU
  // shall be the same as the advertiser’s device address (AdvA field)
  // received in the advertising event PDU to which the initiator is
  // responding.
  SendLeLinkLayerPacket(model::packets::LeConnectBuilder(
          initiating_address.GetAddress(), advertising_address.GetAddress(),
          static_cast<model::packets::AddressType>(initiating_address.GetAddressType()),
          static_cast<model::packets::AddressType>(advertising_address.GetAddressType()),
          // The connection is created with the highest allowed
          // value for the connection interval and the latency.
          initiator_.le_1m_phy.connection_interval_max, initiator_.le_1m_phy.max_latency,
          initiator_.le_1m_phy.supervision_timeout));
}

void LeController::IncomingLeLegacyAdvertisingPdu(model::packets::LinkLayerPacketView incoming,
                                                  uint8_t rssi) {
  auto pdu = model::packets::LeLegacyAdvertisingPduView::Decode(incoming);
  ASSERT(pdu.has_value());

  if (pdu->GetAdvertisingData().size() > kMaxLegacyAdvertisingDataLength) {
    WARNING(id_, "Dropping legacy advertising PDU with {} bytes of advertising data",
            pdu->GetAdvertisingData().size());
    return;
  }

  ScanIncomingLeLegacyAdvertisingPdu(*pdu, rssi);
  ConnectIncomingLeLegacyAdvertisingPdu(*pdu, rssi);
}

// Handle legacy advertising PDUs while in the Scanning state.
void LeController::ScanIncomingLeExtendedAdvertisingPdu(
        model::packets::LeExtendedAdvertisingPduView& pdu, uint8_t rssi) {
  if (!scanner_.IsEnabled()) {
    return;
  }
  if (!ExtendedAdvertising()) {
    DEBUG(id_, "Extended advertising ignored because the scanner is legacy");
    return;
  }

  std::vector<uint8_t> advertising_data = pdu.GetAdvertisingData();
  AddressWithType advertising_address{pdu.GetSourceAddress(),
                                      static_cast<AddressType>(pdu.GetAdvertisingAddressType())};

  AddressWithType target_address{pdu.GetDestinationAddress(),
                                 static_cast<AddressType>(pdu.GetTargetAddressType())};

  bool scannable_advertising = pdu.GetScannable();
  bool connectable_advertising = pdu.GetConnectable();
  bool directed_advertising = pdu.GetDirected();
  auto primary_phy = pdu.GetPrimaryPhy();
  auto secondary_phy = pdu.GetSecondaryPhy();

  // Check originating primary PHY, compare against active scanning PHYs.
  if ((primary_phy == model::packets::PhyType::LE_1M && !scanner_.le_1m_phy.enabled) ||
      (primary_phy == model::packets::PhyType::LE_CODED_S8 && !scanner_.le_coded_phy.enabled)) {
    DEBUG(id_,
          "Extended adverising ignored because the scanner is not scanning on "
          "the primary phy type {}",
          model::packets::PhyTypeToString(primary_phy));
    return;
  }

  // Check originating sceondary PHY, compare against local
  // supported features. The primary PHY is validated by the command
  // LE Set Extended Scan Parameters.
  if ((secondary_phy == model::packets::PhyType::LE_2M &&
       !properties_.SupportsLLFeature(bluetooth::hci::LLFeaturesBits::LE_2M_PHY)) ||
      (secondary_phy == model::packets::PhyType::LE_CODED_S8 &&
       !properties_.SupportsLLFeature(bluetooth::hci::LLFeaturesBits::LE_CODED_PHY)) ||
      (secondary_phy == model::packets::PhyType::LE_CODED_S2 &&
       !properties_.SupportsLLFeature(bluetooth::hci::LLFeaturesBits::LE_CODED_PHY))) {
    DEBUG(id_,
          "Extended adverising ignored because the scanner does not support "
          "the secondary phy type {}",
          model::packets::PhyTypeToString(secondary_phy));
    return;
  }

  // When a scanner receives an advertising packet that contains a resolvable
  // private address for the advertiser’s device address (AdvA field) and
  // address resolution is enabled, the Link Layer shall resolve the private
  // address. The scanner’s filter policy shall then determine if the scanner
  // responds with a scan request.
  AddressWithType resolved_advertising_address =
          ResolvePrivateAddress(advertising_address).value_or(advertising_address);

  if (resolved_advertising_address != advertising_address) {
    DEBUG(id_, "Resolved the advertising address {} to {}", advertising_address,
          bluetooth::hci::AddressTypeToString(advertising_address.GetAddressType()),
          resolved_advertising_address,
          bluetooth::hci::AddressTypeToString(resolved_advertising_address.GetAddressType()));
  }

  // Vol 6, Part B § 4.3.3 Scanner filter policy
  switch (scanner_.scan_filter_policy) {
    case bluetooth::hci::LeScanningFilterPolicy::ACCEPT_ALL:
    case bluetooth::hci::LeScanningFilterPolicy::CHECK_INITIATORS_IDENTITY:
      break;
    case bluetooth::hci::LeScanningFilterPolicy::FILTER_ACCEPT_LIST_ONLY:
    case bluetooth::hci::LeScanningFilterPolicy::FILTER_ACCEPT_LIST_AND_INITIATORS_IDENTITY:
      if (!LeFilterAcceptListContainsDevice(resolved_advertising_address)) {
        DEBUG(id_,
              "Extended advertising ignored by scanner because the advertising "
              "address {} is not in the filter accept list",
              resolved_advertising_address);
        return;
      }
      break;
  }

  if (directed_advertising) {
    switch (scanner_.scan_filter_policy) {
      // In both basic scanner filter policy modes, a directed advertising PDU
      // shall be ignored unless either:
      //  • the TargetA field is identical to the scanner's device address, or
      //  • the TargetA field is a resolvable private address, address
      //    resolution is enabled, and the address is resolved successfully
      case bluetooth::hci::LeScanningFilterPolicy::ACCEPT_ALL:
      case bluetooth::hci::LeScanningFilterPolicy::FILTER_ACCEPT_LIST_ONLY:
        if (!ValidateTargetA(target_address, resolved_advertising_address)) {
          DEBUG(id_,
                "Extended advertising ignored by scanner because the directed "
                "address {} does not match the current device or cannot be "
                "resolved",
                target_address);
          return;
        }
        break;
      // These are identical to the basic modes except
      // that a directed advertising PDU shall be ignored unless either:
      //  • the TargetA field is identical to the scanner's device address, or
      //  • the TargetA field is a resolvable private address.
      case bluetooth::hci::LeScanningFilterPolicy::CHECK_INITIATORS_IDENTITY:
      case bluetooth::hci::LeScanningFilterPolicy::FILTER_ACCEPT_LIST_AND_INITIATORS_IDENTITY:
        if (!IsLocalPublicOrRandomAddress(target_address) && !target_address.IsRpa()) {
          DEBUG(id_,
                "Extended advertising ignored by scanner because the directed "
                "address {} does not match the current device or is not a "
                "resovable private address",
                target_address);
          return;
        }
        break;
    }
  }

  bool should_send_advertising_report = true;
  if (scanner_.filter_duplicates != bluetooth::hci::FilterDuplicates::DISABLED) {
    if (scanner_.IsPacketInHistory(pdu.bytes())) {
      should_send_advertising_report = false;
    } else {
      scanner_.AddPacketToHistory(pdu.bytes());
    }
  }

  if (should_send_advertising_report &&
      IsLeEventUnmasked(SubeventCode::LE_EXTENDED_ADVERTISING_REPORT)) {
    bluetooth::hci::LeExtendedAdvertisingResponse response;
    response.connectable_ = connectable_advertising;
    response.scannable_ = scannable_advertising;
    response.directed_ = directed_advertising;
    response.scan_response_ = false;
    response.legacy_ = false;
    response.data_status_ = bluetooth::hci::DataStatus::COMPLETE;
    response.address_type_ = static_cast<bluetooth::hci::DirectAdvertisingAddressType>(
            resolved_advertising_address.GetAddressType());
    response.address_ = resolved_advertising_address.GetAddress();
    response.primary_phy_ = static_cast<bluetooth::hci::PrimaryPhyType>(primary_phy);
    response.secondary_phy_ = static_cast<bluetooth::hci::SecondaryPhyType>(secondary_phy);
    response.advertising_sid_ = pdu.GetSid();
    response.tx_power_ = pdu.GetTxPower();
    response.rssi_ = rssi;
    response.periodic_advertising_interval_ = pdu.GetPeriodicAdvertisingInterval();
    if (directed_advertising) {
      response.direct_address_type_ =
              bluetooth::hci::DirectAdvertisingAddressType(target_address.GetAddressType());
      response.direct_address_ = target_address.GetAddress();
    } else {
      response.direct_address_type_ =
              bluetooth::hci::DirectAdvertisingAddressType::NO_ADDRESS_PROVIDED;
      response.direct_address_ = Address::kEmpty;
    }
    response.advertising_data_ = advertising_data;

    // Each extended advertising report can only pass 229 bytes of
    // advertising data (255 - size of report fields).
    // RootCanal must fragment the report as necessary.
    const size_t max_fragment_size = 229;
    size_t offset = 0;
    do {
      size_t remaining_size = advertising_data.size() - offset;
      size_t fragment_size = std::min(max_fragment_size, remaining_size);
      response.data_status_ = remaining_size <= max_fragment_size
                                      ? bluetooth::hci::DataStatus::COMPLETE
                                      : bluetooth::hci::DataStatus::CONTINUING;
      response.advertising_data_ = std::vector(advertising_data.begin() + offset,
                                               advertising_data.begin() + offset + fragment_size);
      offset += fragment_size;
      send_event_(bluetooth::hci::LeExtendedAdvertisingReportBuilder({response}));
    } while (offset < advertising_data.size());
  }

  // Did the user enable Active scanning ?
  bool active_scanning = (scanner_.le_1m_phy.enabled &&
                          scanner_.le_1m_phy.scan_type == bluetooth::hci::LeScanType::ACTIVE) ||
                         (scanner_.le_coded_phy.enabled &&
                          scanner_.le_coded_phy.scan_type == bluetooth::hci::LeScanType::ACTIVE);

  // Active scanning.
  // Note: only send SCAN requests in response to scannable advertising
  // events (ADV_IND, ADV_SCAN_IND).
  if (!scannable_advertising) {
    DEBUG(id_,
          "Not sending LE Scan request to advertising address {} because "
          "it is not scannable",
          advertising_address);
  } else if (!active_scanning) {
    DEBUG(id_,
          "Not sending LE Scan request to advertising address {} because "
          "the scanner is passive",
          advertising_address);
  } else if (scanner_.pending_scan_requests.find(advertising_address) !=
             scanner_.pending_scan_requests.end()) {
    DEBUG(id_,
          "Not sending LE Scan request to advertising address {} because "
          "an LE Scan request is already pending",
          advertising_address);
  } else if (!should_send_advertising_report) {
    DEBUG(id_,
          "Not sending LE Scan request to advertising address {} because "
          "the advertising message was filtered",
          advertising_address);
  } else {
    // TODO: apply privacy mode in resolving list.
    // Scan requests with public or random device addresses must be ignored
    // when the peer has network privacy mode.

    AddressWithType public_address{address_, AddressType::PUBLIC_DEVICE_ADDRESS};
    AddressWithType random_address{random_address_, AddressType::RANDOM_DEVICE_ADDRESS};
    std::optional<AddressWithType> resolvable_address =
            GenerateResolvablePrivateAddress(resolved_advertising_address, IrkSelection::Local);

    // The ScanA field of the scanning PDU is generated using the
    // Resolving List’s Local IRK value and the Resolvable Private Address
    // Generation procedure (see Section 1.3.2.2), or the address is provided
    // by the Host.
    AddressWithType scanning_address;
    switch (scanner_.own_address_type) {
      case bluetooth::hci::OwnAddressType::PUBLIC_DEVICE_ADDRESS:
        scanning_address = public_address;
        break;
      case bluetooth::hci::OwnAddressType::RANDOM_DEVICE_ADDRESS:
        // The random address is checked in Le_Set_Scan_Enable or
        // Le_Set_Extended_Scan_Enable.
        ASSERT(random_address_ != Address::kEmpty);
        scanning_address = random_address;
        break;
      case bluetooth::hci::OwnAddressType::RESOLVABLE_OR_PUBLIC_ADDRESS:
        scanning_address = resolvable_address.value_or(public_address);
        break;
      case bluetooth::hci::OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS:
        // The random address is checked in Le_Set_Scan_Enable or
        // Le_Set_Extended_Scan_Enable.
        ASSERT(random_address_ != Address::kEmpty);
        scanning_address = resolvable_address.value_or(random_address);
        break;
    }

    // Save the original advertising type to report if the advertising
    // is connectable in the scan response report.
    scanner_.pending_scan_requests[advertising_address] = Scanner::ScanRequest{
            .connectable = connectable_advertising,
            .extended = true,
            .primary_phy = primary_phy,
            .secondary_phy = secondary_phy,
            .timeout = std::chrono::steady_clock::now() + kScanRequestTimeout,
    };

    INFO(id_,
         "Sending LE Scan request to advertising address {} with scanning "
         "address {}",
         advertising_address, scanning_address);

    // The advertiser’s device address (AdvA field) in the scan request PDU
    // shall be the same as the advertiser’s device address (AdvA field)
    // received in the advertising PDU to which the scanner is responding.
    SendLeLinkLayerPacket(model::packets::LeScanBuilder(
            scanning_address.GetAddress(), advertising_address.GetAddress(),
            static_cast<model::packets::AddressType>(scanning_address.GetAddressType()),
            static_cast<model::packets::AddressType>(advertising_address.GetAddressType())));
  }
}

void LeController::ConnectIncomingLeExtendedAdvertisingPdu(
        model::packets::LeExtendedAdvertisingPduView& pdu, uint8_t rssi) {
  if (!initiator_.IsEnabled()) {
    return;
  }
  if (!ExtendedAdvertising()) {
    DEBUG(id_, "Extended advertising ignored because the initiator is legacy");
    return;
  }

  // Connection.
  // Note: only send CONNECT requests in response to connectable advertising
  // events (ADV_IND, ADV_DIRECT_IND).
  if (!pdu.GetConnectable()) {
    DEBUG(id_,
          "Extended advertising ignored by initiator because it is not "
          "connectable");
    return;
  }
  if (initiator_.pending_connect_request) {
    DEBUG(id_,
          "Extended advertising ignored because an LE Connect request is already "
          "pending");
    return;
  }

  AddressWithType advertising_address{pdu.GetSourceAddress(),
                                      static_cast<AddressType>(pdu.GetAdvertisingAddressType())};

  AddressWithType target_address{pdu.GetDestinationAddress(),
                                 static_cast<AddressType>(pdu.GetTargetAddressType())};

  AddressWithType resolved_advertising_address =
          ResolvePrivateAddress(advertising_address).value_or(advertising_address);

  // Vol 6, Part B § 4.3.5 Initiator filter policy.
  switch (initiator_.initiator_filter_policy) {
    case bluetooth::hci::InitiatorFilterPolicy::USE_PEER_ADDRESS:
      if (resolved_advertising_address != initiator_.peer_address) {
        DEBUG(id_,
              "Extended advertising ignored by initiator because the "
              "advertising address {} does not match the peer address {}",
              resolved_advertising_address, initiator_.peer_address);
        return;
      }
      break;
    case bluetooth::hci::InitiatorFilterPolicy::USE_FILTER_ACCEPT_LIST_WITH_PEER_ADDRESS:
      if (!LeFilterAcceptListContainsDeviceWithThreshold(
                  resolved_advertising_address, static_cast<int8_t>(rssi), pdu.GetAdvertisingData(),
                  static_cast<int8_t>(pdu.GetTxPower()))) {
        DEBUG(id_,
              "Extended advertising ignored by initiator because the "
              "advertising address {} is not in the filter accept list or threshold not met",
              resolved_advertising_address);
        return;
      }
      break;
    case bluetooth::hci::InitiatorFilterPolicy::USE_DECISION_PDUS:
    case bluetooth::hci::InitiatorFilterPolicy::USE_FILTER_ACCEPT_LIST_WITH_DECISION_PDUS:
      DEBUG(id_,
            "Extended advertising ignored by initiator because the "
            "initiator filter policy is not supported");
      return;
  }

  // When an initiator receives a directed connectable advertising event that
  // contains a resolvable private address for the target’s address
  // (TargetA field) and address resolution is enabled, the Link Layer shall
  // resolve the private address using the resolving list’s Local IRK values.
  // An initiator that has been instructed by the Host to use Resolvable Private
  // Addresses shall not respond to directed connectable advertising events that
  // contain Public or Static addresses for the target’s address (TargetA
  // field).
  if (pdu.GetDirected()) {
    if (!ValidateTargetA(target_address, resolved_advertising_address)) {
      DEBUG(id_,
            "Directed extended advertising ignored by initiator because the "
            "target address {} does not match the current device addresses",
            target_address);
      return;
    }
    if (!target_address.IsRpa() &&
        (initiator_.own_address_type == OwnAddressType::RESOLVABLE_OR_PUBLIC_ADDRESS ||
         initiator_.own_address_type == OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS)) {
      DEBUG(id_,
            "Directed extended advertising ignored by initiator because the "
            "target address {} is static or public and the initiator is "
            "configured to use resolvable addresses",
            target_address);
      return;
    }
  }

  AddressWithType public_address{address_, AddressType::PUBLIC_DEVICE_ADDRESS};
  AddressWithType random_address{random_address_, AddressType::RANDOM_DEVICE_ADDRESS};
  std::optional<AddressWithType> resolvable_initiating_address =
          GenerateResolvablePrivateAddress(resolved_advertising_address, IrkSelection::Local);

  // The Link Layer shall use resolvable private addresses for the initiator’s
  // device address (InitA field) when initiating connection establishment with
  // an associated device that exists in the Resolving List.
  AddressWithType initiating_address;
  switch (initiator_.own_address_type) {
    case bluetooth::hci::OwnAddressType::PUBLIC_DEVICE_ADDRESS:
      initiating_address = public_address;
      break;
    case bluetooth::hci::OwnAddressType::RANDOM_DEVICE_ADDRESS:
      // The random address is checked in Le_Create_Connection or
      // Le_Extended_Create_Connection.
      ASSERT(random_address_ != Address::kEmpty);
      initiating_address = random_address;
      break;
    case bluetooth::hci::OwnAddressType::RESOLVABLE_OR_PUBLIC_ADDRESS:
      initiating_address = resolvable_initiating_address.value_or(public_address);
      break;
    case bluetooth::hci::OwnAddressType::RESOLVABLE_OR_RANDOM_ADDRESS:
      // The random address is checked in Le_Create_Connection or
      // Le_Extended_Create_Connection.
      ASSERT(random_address_ != Address::kEmpty);
      initiating_address = resolvable_initiating_address.value_or(random_address);
      break;
  }

  initiator_.pending_connect_request = advertising_address;
  initiator_.initiating_address = initiating_address.GetAddress();

  INFO(id_, "Sending LE Connect request to {} with initiating address {}",
       resolved_advertising_address, initiating_address);

  // The advertiser’s device address (AdvA field) in the initiating PDU
  // shall be the same as the advertiser’s device address (AdvA field)
  // received in the advertising event PDU to which the initiator is
  // responding.
  SendLeLinkLayerPacket(model::packets::LeConnectBuilder(
          initiating_address.GetAddress(), advertising_address.GetAddress(),
          static_cast<model::packets::AddressType>(initiating_address.GetAddressType()),
          static_cast<model::packets::AddressType>(advertising_address.GetAddressType()),
          // The connection is created with the highest allowed value
          // for the connection interval and the latency.
          initiator_.le_1m_phy.connection_interval_max, initiator_.le_1m_phy.max_latency,
          initiator_.le_1m_phy.supervision_timeout));
}

void LeController::IncomingLeExtendedAdvertisingPdu(model::packets::LinkLayerPacketView incoming,
                                                    uint8_t rssi) {
  auto pdu = model::packets::LeExtendedAdvertisingPduView::Decode(incoming);
  ASSERT(pdu.has_value());

  ScanIncomingLeExtendedAdvertisingPdu(*pdu, rssi);
  ConnectIncomingLeExtendedAdvertisingPdu(*pdu, rssi);
}

void LeController::IncomingLePeriodicAdvertisingPdu(model::packets::LinkLayerPacketView incoming,
                                                    uint8_t rssi) {
  auto pdu = model::packets::LePeriodicAdvertisingPduView::Decode(incoming);
  ASSERT(pdu.has_value());

  if (!ExtendedAdvertising()) {
    DEBUG(id_, "Extended advertising ignored because the scanner is legacy");
    return;
  }

  AddressWithType advertiser_address{pdu->GetSourceAddress(),
                                     static_cast<AddressType>(pdu->GetAdvertisingAddressType())};
  uint8_t advertising_sid = pdu->GetSid();

  // When a scanner receives an advertising packet that contains a resolvable
  // private address for the advertiser's device address (AdvA field) and
  // address resolution is enabled, the Link Layer shall resolve the private
  // address. The scanner's periodic sync establishment filter policy shall
  // determine if the scanner processes the advertising packet.
  AddressWithType resolved_advertiser_address =
          ResolvePrivateAddress(advertiser_address).value_or(advertiser_address);

  bluetooth::hci::AdvertiserAddressType advertiser_address_type;
  switch (resolved_advertiser_address.GetAddressType()) {
    case AddressType::PUBLIC_DEVICE_ADDRESS:
    case AddressType::PUBLIC_IDENTITY_ADDRESS:
    default:
      advertiser_address_type =
              bluetooth::hci::AdvertiserAddressType::PUBLIC_DEVICE_OR_IDENTITY_ADDRESS;
      break;
    case AddressType::RANDOM_DEVICE_ADDRESS:
    case AddressType::RANDOM_IDENTITY_ADDRESS:
      advertiser_address_type =
              bluetooth::hci::AdvertiserAddressType::RANDOM_DEVICE_OR_IDENTITY_ADDRESS;
      break;
  }

  // Check if the periodic advertising PDU matches any of the established syncs.
  // This does NOT require scanning to be enabled.
  for (auto& [_, sync] : synchronized_) {
    if (!sync.established_event_sent) {
      continue;
    }
    if (sync.advertiser_address_type != advertiser_address_type ||
        sync.advertiser_address != resolved_advertiser_address.GetAddress() ||
        sync.advertising_sid != advertising_sid) {
      continue;
    }

    // Send a Periodic Advertising event for the matching Sync,
    // and refresh the timeout for sync termination. The periodic
    // advertising event might need to be fragmented to fit the maximum
    // size of an HCI event.

    if (IsLeEventUnmasked(SubeventCode::LE_PERIODIC_ADVERTISING_REPORT_V1)) {
      // Each extended advertising report can only pass 229 bytes of
      // advertising data (255 - 8 = size of report fields).
      std::vector<uint8_t> advertising_data = pdu->GetAdvertisingData();
      const size_t max_fragment_size = 247;
      size_t offset = 0;
      do {
        size_t remaining_size = advertising_data.size() - offset;
        size_t fragment_size = std::min(max_fragment_size, remaining_size);

        bluetooth::hci::DataStatus data_status = remaining_size <= max_fragment_size
                                                         ? bluetooth::hci::DataStatus::COMPLETE
                                                         : bluetooth::hci::DataStatus::CONTINUING;
        std::vector<uint8_t> fragment_data(advertising_data.begin() + offset,
                                           advertising_data.begin() + offset + fragment_size);
        offset += fragment_size;
        send_event_(bluetooth::hci::LePeriodicAdvertisingReportV1Builder(
                sync.sync_handle, pdu->GetTxPower(), rssi,
                bluetooth::hci::CteType::NO_CONSTANT_TONE_EXTENSION, data_status, fragment_data));
      } while (offset < advertising_data.size());
    }

    // Refresh the timeout for the sync disconnection.
    sync.timeout = std::chrono::steady_clock::now() + sync.sync_timeout;

    // Send BIG Info report if BIG Info is present.
    auto big_info = pdu->GetBigInfo();
    if (big_info.num_bis_ > 0) {
      sync.big_info = big_info;

      // If the Controller also generates an HCI_LE_Periodic_Advertising_Report
      // event, the HCI_LE_BIGInfo_Advertising_Report event shall immediately
      // follow that event.
      if (IsLeEventUnmasked(SubeventCode::LE_BIG_INFO_ADVERTISING_REPORT)) {
        send_event_(bluetooth::hci::LeBigInfoAdvertisingReportBuilder(
                sync.sync_handle, big_info.num_bis_, big_info.nse_, big_info.iso_interval_,
                big_info.bn_, big_info.pto_, big_info.irc_, big_info.max_pdu_,
                big_info.sdu_interval_, big_info.max_sdu_,
                static_cast<bluetooth::hci::SecondaryPhyType>(big_info.phy_),
                static_cast<bluetooth::hci::Enable>(big_info.framing_),
                static_cast<bluetooth::hci::Enable>(big_info.encryption_)));
      }
    } else {
      // BIG has been terminated by the Broadcaster (or was never present).
      link_layer_big_sync_lost(
              ll_.get(), reinterpret_cast<const uint8_t (*)[6]>(sync.advertiser_address.data()),
              sync.advertising_sid,
              static_cast<uint8_t>(ErrorCode::REMOTE_USER_TERMINATED_CONNECTION));
      sync.big_info = std::nullopt;
    }
    return;  // Only match one established sync.
  }

  // If not matched established sync, we only process it if scanning is enabled
  // to establish new sync.
  if (!scanner_.IsEnabled()) {
    return;
  }

  bool matches_synchronizing = false;
  if (synchronizing_.has_value()) {
    matches_synchronizing =
            synchronizing_->options.use_periodic_advertiser_list_
                    ? LePeriodicAdvertiserListContainsDevice(
                              advertiser_address_type, resolved_advertiser_address.GetAddress(),
                              advertising_sid)
                    : synchronizing_->advertiser_address_type == advertiser_address_type &&
                              synchronizing_->advertiser_address ==
                                      resolved_advertiser_address.GetAddress() &&
                              synchronizing_->advertising_sid == advertising_sid;
  }

  // If the periodic advertising event matches the synchronizing state,
  // create the synchronized train and report to the Host.
  if (matches_synchronizing) {
    INFO(id_, "Established Sync with advertiser {}[{}] - SID 0x{:x}", advertiser_address,
         bluetooth::hci::AdvertiserAddressTypeToString(advertiser_address_type), advertising_sid);
    // Use the first unused Sync_Handle.
    // Note: sync handles are allocated from a different number space
    // compared to connection handles.
    uint16_t sync_handle = 0;
    for (; synchronized_.count(sync_handle) != 0; sync_handle++) {
    }

    // Notify of the new Synchronized train.
    uint16_t advertising_interval = pdu->GetAdvertisingInterval();
    AddressType addr_type = resolved_advertiser_address.GetAddressType();
    Address addr = resolved_advertiser_address.GetAddress();

    if (IsLeEventUnmasked(SubeventCode::LE_PERIODIC_ADVERTISING_SYNC_ESTABLISHED_V1)) {
      send_event_(bluetooth::hci::LePeriodicAdvertisingSyncEstablishedV1Builder(
              ErrorCode::SUCCESS, sync_handle, advertising_sid, addr_type, addr,
              bluetooth::hci::SecondaryPhyType::LE_1M, advertising_interval,
              bluetooth::hci::ClockAccuracy::PPM_500));
    }

    // Update the synchronization state.
    synchronized_.insert(
            {sync_handle,
             Synchronized{
                     .advertiser_address_type = advertiser_address_type,
                     .advertiser_address = resolved_advertiser_address.GetAddress(),
                     .advertising_sid = advertising_sid,
                     .sync_handle = sync_handle,
                     .sync_timeout = synchronizing_->sync_timeout,
                     .timeout = std::chrono::steady_clock::now() + synchronizing_->sync_timeout,
                     .advertising_interval = pdu->GetAdvertisingInterval(),
                     .established_event_sent = true,
             }});

    // Quit synchronizing state.
    synchronizing_ = {};

    // Create Sync ensure that they are no other established syncs that
    // already match the advertiser address and advertising SID;
    // no need to check again.
    return;
  }
}

void LeController::IncomingLlBigTerminateInd(model::packets::LinkLayerPacketView incoming) {
  auto pdu = model::packets::LlBigTerminateIndView::Decode(incoming);
  if (!pdu.has_value()) {
    return;
  }
  AddressWithType source_address{incoming.GetSourceAddress(),
                                 static_cast<AddressType>(pdu->GetAdvertisingAddressType())};
  uint8_t sid = pdu->GetSid();
  uint8_t reason = pdu->GetReason();
  uint16_t instant = pdu->GetInstant();

  Address resolved_source =
          ResolvePrivateAddress(source_address).value_or(source_address).GetAddress();
  bool big_sync_terminated = link_layer_big_sync_lost(
          ll_.get(), reinterpret_cast<const uint8_t (*)[6]>(resolved_source.data()), sid, reason);

  bool cleared_big_info = false;
  for (auto& [_, sync] : synchronized_) {
    if (sync.big_info.has_value() && sync.advertiser_address == resolved_source &&
        sync.advertising_sid == sid) {
      sync.big_info = std::nullopt;
      cleared_big_info = true;
    }
  }

  if (big_sync_terminated || cleared_big_info) {
    INFO(id_,
         "Received LL_BIG_TERMINATE_IND from {} (sid: {}, reason: 0x{:x}, "
         "instant: {})",
         source_address, sid, reason, instant);
  }
}

void LeController::IncomingLlcpPacket(model::packets::LinkLayerPacketView incoming) {
  Address source = incoming.GetSourceAddress();
  Address destination = incoming.GetDestinationAddress();
  auto request = model::packets::LlcpView::Decode(incoming);
  ASSERT(request.has_value());
  auto packet = request->GetPayload().bytes();
  auto acl_connection_handle = connections_.GetLeAclConnectionHandle(destination, source);

  if (!acl_connection_handle.has_value()) {
    INFO(id_, "Dropping LLCP packet since connection does not exist");
    return;
  }

  ASSERT(link_layer_ingest_llcp(ll_.get(), *acl_connection_handle, packet.data(), packet.size()));
}

void LeController::IncomingLeBroadcastIsochronousPdu(LinkLayerPacketView incoming) {
  auto pdu = model::packets::LeBroadcastIsochronousPduView::Decode(incoming);
  ASSERT(pdu.has_value());
  auto data = pdu->GetData();
  auto packet = std::vector(data.begin(), data.end());
  // The BIG is identified by the advertising address and the advertising SID
  // of its periodic advertising train. The BIG_Handle is local to each
  // controller and cannot be used to match the PDU.
  AddressWithType source_address{incoming.GetSourceAddress(),
                                 static_cast<AddressType>(pdu->GetAdvertisingAddressType())};
  uint8_t advertising_sid = pdu->GetAdvertisingSid();
  uint8_t bis_id = pdu->GetBisId();
  uint16_t bis_connection_handle = 0;
  uint16_t iso_sdu_length = packet.size();

  Address resolved_source =
          ResolvePrivateAddress(source_address).value_or(source_address).GetAddress();

  if (!link_layer_get_bis_connection_handle(
              ll_.get(), reinterpret_cast<const uint8_t (*)[6]>(resolved_source.data()),
              advertising_sid, bis_id, &bis_connection_handle)) {
    INFO(id_, "Ignoring BIS pdu since BIG {} sid={} bis_id={} is not synchronized", source_address,
         advertising_sid, bis_id);
    return;
  }

  // Fragment the ISO SDU if larger than the maximum payload size (4095).
  constexpr size_t kMaxPayloadSize = 4095 - 4;  // remove sequence_number and
                                                // iso_sdu_length
  size_t remaining_size = packet.size();
  size_t offset = 0;
  auto packet_boundary_flag = remaining_size <= kMaxPayloadSize
                                      ? bluetooth::hci::IsoPacketBoundaryFlag::COMPLETE_SDU
                                      : bluetooth::hci::IsoPacketBoundaryFlag::FIRST_FRAGMENT;

  do {
    size_t fragment_size = std::min(kMaxPayloadSize, remaining_size);
    std::vector<uint8_t> fragment(packet.data() + offset, packet.data() + offset + fragment_size);

    send_iso_(bluetooth::hci::IsoWithoutTimestampBuilder(
            bis_connection_handle, packet_boundary_flag, pdu->GetSequenceNumber(), iso_sdu_length,
            bluetooth::hci::IsoPacketStatusFlag::VALID, std::move(fragment)));

    remaining_size -= fragment_size;
    offset += fragment_size;
    packet_boundary_flag = remaining_size <= kMaxPayloadSize
                                   ? bluetooth::hci::IsoPacketBoundaryFlag::LAST_FRAGMENT
                                   : bluetooth::hci::IsoPacketBoundaryFlag::CONTINUATION_FRAGMENT;
  } while (remaining_size > 0);
}

void LeController::IncomingLeConnectedIsochronousPdu(LinkLayerPacketView incoming) {
  auto pdu = model::packets::LeConnectedIsochronousPduView::Decode(incoming);
  ASSERT(pdu.has_value());
  auto data = pdu->GetData();
  auto packet = std::vector(data.begin(), data.end());
  uint8_t cig_id = pdu->GetCigId();
  uint8_t cis_id = pdu->GetCisId();
  uint16_t cis_connection_handle = 0;
  uint16_t iso_sdu_length = packet.size();

  if (!link_layer_get_cis_connection_handle(ll_.get(), cig_id, cis_id, &cis_connection_handle)) {
    INFO(id_, "Dropping CIS pdu received on disconnected CIS cig_id={}, cis_id={}", cig_id, cis_id);
    return;
  }

  // Fragment the ISO SDU if larger than the maximum payload size (4095).
  constexpr size_t kMaxPayloadSize = 4095 - 4;  // remove sequence_number and
                                                // iso_sdu_length
  size_t remaining_size = packet.size();
  size_t offset = 0;
  auto packet_boundary_flag = remaining_size <= kMaxPayloadSize
                                      ? bluetooth::hci::IsoPacketBoundaryFlag::COMPLETE_SDU
                                      : bluetooth::hci::IsoPacketBoundaryFlag::FIRST_FRAGMENT;

  do {
    size_t fragment_size = std::min(kMaxPayloadSize, remaining_size);
    std::vector<uint8_t> fragment(packet.data() + offset, packet.data() + offset + fragment_size);

    send_iso_(bluetooth::hci::IsoWithoutTimestampBuilder(
            cis_connection_handle, packet_boundary_flag, pdu->GetSequenceNumber(), iso_sdu_length,
            bluetooth::hci::IsoPacketStatusFlag::VALID, std::move(fragment)));

    remaining_size -= fragment_size;
    offset += fragment_size;
    packet_boundary_flag = remaining_size <= kMaxPayloadSize
                                   ? bluetooth::hci::IsoPacketBoundaryFlag::LAST_FRAGMENT
                                   : bluetooth::hci::IsoPacketBoundaryFlag::CONTINUATION_FRAGMENT;
  } while (remaining_size > 0);
}

// Link Layer LL_PERIODIC_SYNC_IND Control PDU (Vol 6, Part B § 2.4.2.30).
void LeController::IncomingLlPeriodicSyncInd(LeAclConnection& connection,
                                             model::packets::LinkLayerPacketView incoming) {
  auto pdu = model::packets::LlPeriodicSyncIndView::Decode(incoming);
  ASSERT(pdu.has_value());

  LePeriodicAdvertisingSyncTransferParameters periodic_advertising_sync_transfer_params =
          connection.periodic_advertising_sync_transfer_parameters;
  if (periodic_advertising_sync_transfer_params.mode ==
      bluetooth::hci::SyncTransferMode::SYNC_DISABLED) {
    INFO(id_, "PAST received but disabled on this connection");
    return;
  }

  // Find an unused sync_handle.
  uint16_t sync_handle = 0;
  for (; synchronized_.count(sync_handle) != 0; sync_handle++) {
  }

  AddressWithType advertiser_address{pdu->GetAdvertiserAddress(),
                                     static_cast<AddressType>(pdu->GetAdvertiserAddressType())};
  AddressWithType resolved_advertiser_address =
          ResolvePrivateAddress(advertiser_address).value_or(advertiser_address);

  bluetooth::hci::AdvertiserAddressType advertiser_address_type =
          static_cast<bluetooth::hci::AdvertiserAddressType>(
                  resolved_advertiser_address.GetAddressType());

  bluetooth::hci::SecondaryPhyType secondary_phy =
          static_cast<bluetooth::hci::SecondaryPhyType>(pdu->GetPhy());

  if (IsLeEventUnmasked(SubeventCode::LE_PERIODIC_ADVERTISING_SYNC_TRANSFER_RECEIVED_V1)) {
    AddressType addr_type = static_cast<AddressType>(resolved_advertiser_address.GetAddressType());
    send_event_(bluetooth::hci::LePeriodicAdvertisingSyncTransferReceivedV1Builder(
            ErrorCode::SUCCESS, connection.handle, pdu->GetServiceData(), sync_handle,
            pdu->GetAdvertisingSid(), addr_type, resolved_advertiser_address.GetAddress(),
            secondary_phy, pdu->GetAdvertisingInterval(), ClockAccuracy::PPM_500));
  }

  std::optional<model::packets::BigInfo> big_info;
  if (pdu->GetHasBigInfo() != 0) {
    big_info = pdu->GetBigInfo();
  }

  synchronized_.insert(
          {sync_handle,
           Synchronized{
                   .advertiser_address_type = advertiser_address_type,
                   .advertiser_address = resolved_advertiser_address.GetAddress(),
                   .advertising_sid = pdu->GetAdvertisingSid(),
                   .sync_handle = sync_handle,
                   .sync_timeout = 10ms * periodic_advertising_sync_transfer_params.sync_timeout,
                   .timeout = std::chrono::steady_clock::now() +
                              10ms * periodic_advertising_sync_transfer_params.sync_timeout,
                   .advertising_interval = pdu->GetAdvertisingInterval(),
                   .secondary_phy = secondary_phy,
                   .big_info = big_info,
                   .established_event_sent = true,
           }});
}

void LeController::HandleAcl(bluetooth::hci::AclView acl) {
  uint16_t connection_handle = acl.GetHandle();
  auto pb_flag = acl.GetPacketBoundaryFlag();
  auto bc_flag = acl.GetBroadcastFlag();

  // TODO: Support Broadcast_Flag value of BR/EDR broadcast.
  if (bc_flag != bluetooth::hci::BroadcastFlag::POINT_TO_POINT) {
    FATAL("Received ACL HCI packet with Broadcast_flag set to unsupported value {}",
          static_cast<int>(bc_flag));
  }

  if (connections_.HasLeAclHandle(connection_handle)) {
    // LE-ACL connection.
    auto& connection = connections_.GetLeAclConnection(connection_handle);
    auto acl_packet = model::packets::AclBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(pb_flag), static_cast<uint8_t>(bc_flag), acl.GetPayload().bytes());
    SendLeLinkLayerPacket(std::move(acl_packet));

  } else {
    // ACL HCI packets received with an unknown or invalid Connection Handle
    // are silently dropped.
    DEBUG("Received ACL HCI packet with invalid ACL connection handle 0x{:x}", connection_handle);
  }

  // Send immediate acknowledgment for the ACL packet.
  // We don't really have a transmission queue in the controller.
  ScheduleTask(kNoDelayMs, [this, connection_handle]() {
    send_event_(bluetooth::hci::NumberOfCompletedPacketsBuilder(
            {bluetooth::hci::CompletedPackets(connection_handle, 1)}));
  });
}

void LeController::HandleIso(bluetooth::hci::IsoView iso) {
  uint16_t connection_handle = iso.GetConnectionHandle();
  auto pb_flag = iso.GetPbFlag();
  auto ts_flag = iso.GetTsFlag();
  auto iso_data_load = iso.GetPayload().bytes();

  ScheduleTask(kNoDelayMs, [this, connection_handle]() {
    send_event_(bluetooth::hci::NumberOfCompletedPacketsBuilder(
            {bluetooth::hci::CompletedPackets(connection_handle, 1)}));
  });

  // In the Host to Controller direction, ISO_Data_Load_Length
  // shall be less than or equal to the size of the buffer supported by the
  // Controller (which is returned using the ISO_Data_Packet_Length return
  // parameter of the LE Read Buffer Size command).
  if (iso_data_load.size() > properties_.iso_data_packet_length) {
    FATAL(id_,
          "Received ISO HCI packet with ISO_Data_Load_Length ({}) larger than"
          " the controller buffer size ISO_Data_Packet_Length ({})",
          iso_data_load.size(), properties_.iso_data_packet_length);
  }

  // The TS_Flag bit shall only be set if the PB_Flag field equals 0b00 or 0b10.
  if (ts_flag == bluetooth::hci::TimeStampFlag::PRESENT &&
      (pb_flag == bluetooth::hci::IsoPacketBoundaryFlag::CONTINUATION_FRAGMENT ||
       pb_flag == bluetooth::hci::IsoPacketBoundaryFlag::LAST_FRAGMENT)) {
    FATAL(id_,
          "Received ISO HCI packet with TS_Flag set, but no ISO Header is "
          "expected");
  }

  if (pb_flag == bluetooth::hci::IsoPacketBoundaryFlag::FIRST_FRAGMENT ||
      pb_flag == bluetooth::hci::IsoPacketBoundaryFlag::COMPLETE_SDU) {
    iso_sdu_.clear();
  }

  uint16_t packet_sequence_number = 0;
  switch (ts_flag) {
    case bluetooth::hci::TimeStampFlag::PRESENT: {
      auto iso_with_timestamp = bluetooth::hci::IsoWithTimestampView::Decode(iso);
      ASSERT(iso_with_timestamp.has_value());
      auto iso_payload = iso_with_timestamp->GetPayload().bytes();
      iso_sdu_.insert(iso_sdu_.end(), iso_payload.begin(), iso_payload.end());
      packet_sequence_number = iso_with_timestamp->GetPacketSequenceNumber();
      break;
    }
    default:
    case bluetooth::hci::TimeStampFlag::NOT_PRESENT: {
      auto iso_without_timestamp = bluetooth::hci::IsoWithoutTimestampView::Decode(iso);
      ASSERT(iso_without_timestamp.has_value());
      auto iso_payload = iso_without_timestamp->GetPayload().bytes();
      iso_sdu_.insert(iso_sdu_.end(), iso_payload.begin(), iso_payload.end());
      packet_sequence_number = iso_without_timestamp->GetPacketSequenceNumber();
      break;
    }
  }
  if (IsCisConnectionHandle(connection_handle)) {
    uint8_t cig_id = 0;
    uint8_t cis_id = 0;
    uint16_t acl_connection_handle = -1;
    uint16_t max_sdu_length = 0;

    if (!link_layer_get_cis_information(ll_.get(), connection_handle, &acl_connection_handle,
                                        &cig_id, &cis_id, &max_sdu_length)) {
      INFO(id_, "Ignoring CIS pdu received on disconnected CIS handle={}", connection_handle);
      return;
    }

    if (!connections_.HasLeAclHandle(acl_connection_handle)) {
      ERROR(id_, "Invalid LE-ACL connection handle returned from ISO manager");
      return;
    }

    if (pb_flag == bluetooth::hci::IsoPacketBoundaryFlag::LAST_FRAGMENT ||
        pb_flag == bluetooth::hci::IsoPacketBoundaryFlag::COMPLETE_SDU) {
      // Validate that the Host stack is not sending ISO SDUs that are larger
      // that what was configured for the CIS.
      if (iso_sdu_.size() > max_sdu_length) {
        WARNING(id_,
                "attempted to send an SDU of length {} that exceeds the configure "
                "Max_SDU_Length ({})",
                iso_sdu_.size(), max_sdu_length);
        return;
      }

      auto const& connection = connections_.GetLeAclConnection(acl_connection_handle);
      SendLeLinkLayerPacket(model::packets::LeConnectedIsochronousPduBuilder(
              connection.own_address.GetAddress(), connection.address.GetAddress(), cig_id, cis_id,
              packet_sequence_number, std::move(iso_sdu_)));
    }
  } else if (IsBisConnectionHandle(connection_handle)) {
    uint8_t big_id = 0;
    uint8_t bis_id = 0;
    uint8_t advertising_handle = 0;
    uint16_t max_sdu_length = 0;

    if (!link_layer_get_bis_information(ll_.get(), connection_handle, &big_id, &bis_id,
                                        &advertising_handle, &max_sdu_length)) {
      INFO(id_, "Ignoring BIS pdu received on disconnected BIS handle={}", connection_handle);
      return;
    }

    if (pb_flag == bluetooth::hci::IsoPacketBoundaryFlag::LAST_FRAGMENT ||
        pb_flag == bluetooth::hci::IsoPacketBoundaryFlag::COMPLETE_SDU) {
      // Validate that the Host stack is not sending ISO SDUs that are larger
      // that what was configured for the CIS.
      if (iso_sdu_.size() > max_sdu_length) {
        WARNING(id_,
                "attempted to send an SDU of length {} that exceeds the configure "
                "Max_SDU_Length ({})",
                iso_sdu_.size(), max_sdu_length);
        return;
      }
      auto advertiser = extended_advertisers_.find(advertising_handle);
      if (advertiser == extended_advertisers_.end()) {
        ERROR(id_, "Invalid advertising handle returned from ISO manager");
        return;
      }

      // The BIG is identified over the air by the advertising address and
      // the advertising SID of its periodic advertising train.
      SendLeLinkLayerPacket(model::packets::LeBroadcastIsochronousPduBuilder(
              advertiser->second.advertising_address.GetAddress(), Address::kEmpty,
              static_cast<model::packets::AddressType>(
                      advertiser->second.advertising_address.GetAddressType()),
              advertiser->second.advertising_sid, bis_id, packet_sequence_number,
              std::move(iso_sdu_)));
      iso_sdu_.clear();
    }
  } else {
    ERROR(id_, "Invalid connection handle returned from ISO manager");
  }
}

uint16_t LeController::HandleLeConnection(AddressWithType address, AddressWithType resolved_address,
                                          AddressWithType own_address, bluetooth::hci::Role role,
                                          uint16_t connection_interval, uint16_t connection_latency,
                                          uint16_t supervision_timeout,
                                          bool send_le_channel_selection_algorithm_event) {
  // Note: the HCI_LE_Connection_Complete event is not sent if the
  // HCI_LE_Enhanced_Connection_Complete event (see Section 7.7.65.10) is
  // unmasked.

  INFO(id_, "Creating LE connection with peer {}|{} and local address {}", address,
       resolved_address, own_address);

  uint16_t handle = connections_.CreateLeConnection(
          address, resolved_address, own_address, role,
          LeAclConnectionParameters{.conn_interval = connection_interval,
                                    .conn_subrate_factor = 1,
                                    .conn_peripheral_latency = connection_latency,
                                    .conn_supervision_timeout = supervision_timeout},
          default_subrate_parameters_, default_periodic_advertising_sync_transfer_parameters_);

  // Start the keepalive timer for the connection.
  CheckExpiringConnection(handle);

  if (IsLeEventUnmasked(SubeventCode::LE_ENHANCED_CONNECTION_COMPLETE_V1)) {
    AddressWithType peer_resolved_address = resolved_address;
    Address peer_resolvable_private_address;
    Address connection_address = address.GetAddress();
    AddressType peer_address_type = address.GetAddressType();
    if (peer_resolved_address != AddressWithType()) {
      peer_resolvable_private_address = address.GetAddress();
      peer_address_type = peer_resolved_address.GetAddressType();
      connection_address = peer_resolved_address.GetAddress();
    }
    Address local_resolved_address = own_address.GetAddress();
    if (local_resolved_address == GetAddress() || local_resolved_address == random_address_) {
      local_resolved_address = Address::kEmpty;
    }

    send_event_(bluetooth::hci::LeEnhancedConnectionCompleteV1Builder(
            ErrorCode::SUCCESS, handle, role, peer_address_type, connection_address,
            local_resolved_address, peer_resolvable_private_address, connection_interval,
            connection_latency, supervision_timeout,
            static_cast<bluetooth::hci::ClockAccuracy>(0x00)));
  } else if (IsLeEventUnmasked(SubeventCode::LE_CONNECTION_COMPLETE)) {
    send_event_(bluetooth::hci::LeConnectionCompleteBuilder(
            ErrorCode::SUCCESS, handle, role, address.GetAddressType(), address.GetAddress(),
            connection_interval, connection_latency, supervision_timeout,
            static_cast<bluetooth::hci::ClockAccuracy>(0x00)));
  }

  // Update the link layer with the new link.
  ASSERT(link_layer_add_link(ll_.get(), handle,
                             reinterpret_cast<const uint8_t (*)[6]>(address.GetAddress().data()),
                             static_cast<uint8_t>(role)));

  // Note: the HCI_LE_Connection_Complete event is immediately followed by
  // an HCI_LE_Channel_Selection_Algorithm event if the connection is created
  // using the LE_Extended_Create_Connection command (see Section 7.7.8.66).
  if (send_le_channel_selection_algorithm_event &&
      IsLeEventUnmasked(SubeventCode::LE_CHANNEL_SELECTION_ALGORITHM)) {
    // The selection channel algorithm probably will have no impact
    // on emulation.
    send_event_(bluetooth::hci::LeChannelSelectionAlgorithmBuilder(
            handle, bluetooth::hci::ChannelSelectionAlgorithm::ALGORITHM_1));
  }

  if (own_address.GetAddress() == initiator_.initiating_address) {
    initiator_.initiating_address = Address::kEmpty;
  }
  return handle;
}

// Handle CONNECT_IND PDUs for the legacy advertiser.
bool LeController::ProcessIncomingLegacyConnectRequest(
        model::packets::LeConnectView const& connect_ind) {
  if (!legacy_advertiser_.IsEnabled()) {
    return false;
  }
  if (!legacy_advertiser_.IsConnectable()) {
    DEBUG(id_,
          "LE Connect request ignored by legacy advertiser because it is not "
          "connectable");
    return false;
  }

  AddressWithType advertising_address{
          connect_ind.GetDestinationAddress(),
          static_cast<AddressType>(connect_ind.GetAdvertisingAddressType()),
  };

  AddressWithType initiating_address{
          connect_ind.GetSourceAddress(),
          static_cast<AddressType>(connect_ind.GetInitiatingAddressType()),
  };

  if (legacy_advertiser_.GetAdvertisingAddress() != advertising_address) {
    DEBUG(id_,
          "LE Connect request ignored by legacy advertiser because the "
          "advertising address {} does not match {}",
          advertising_address, legacy_advertiser_.GetAdvertisingAddress());
    return false;
  }

  // When an advertiser receives a connection request that contains a resolvable
  // private address for the initiator’s address (InitA field) and address
  // resolution is enabled, the Link Layer shall resolve the private address.
  // The advertising filter policy shall then determine if the
  // advertiser establishes a connection.
  AddressWithType resolved_initiating_address =
          ResolvePrivateAddress(initiating_address).value_or(initiating_address);

  if (resolved_initiating_address != initiating_address) {
    DEBUG(id_, "Resolved the initiating address {} to {}", initiating_address,
          resolved_initiating_address);
  }

  // When the Link Layer is [...] connectable directed advertising events the
  // advertising filter policy shall be ignored.
  if (legacy_advertiser_.IsDirected()) {
    if (resolved_initiating_address !=
        PeerDeviceAddress(legacy_advertiser_.peer_address, legacy_advertiser_.peer_address_type)) {
      DEBUG(id_,
            "LE Connect request ignored by legacy advertiser because the "
            "initiating address {} does not match the target address {}[{}]",
            resolved_initiating_address, legacy_advertiser_.peer_address,
            PeerAddressTypeToString(legacy_advertiser_.peer_address_type));
      return false;
    }
  } else {
    // Check if initiator address is in the filter accept list
    // for this advertiser.
    switch (legacy_advertiser_.advertising_filter_policy) {
      case bluetooth::hci::AdvertisingFilterPolicy::ALL_DEVICES:
      case bluetooth::hci::AdvertisingFilterPolicy::LISTED_SCAN:
        break;
      case bluetooth::hci::AdvertisingFilterPolicy::LISTED_CONNECT:
      case bluetooth::hci::AdvertisingFilterPolicy::LISTED_SCAN_AND_CONNECT:
        if (!LeFilterAcceptListContainsDevice(resolved_initiating_address)) {
          DEBUG(id_,
                "LE Connect request ignored by legacy advertiser because the "
                "initiating address {} is not in the filter accept list",
                resolved_initiating_address);
          return false;
        }
        break;
    }
  }

  INFO(id_,
       "Accepting LE Connect request to legacy advertiser from initiating "
       "address {}",
       resolved_initiating_address);

  (void)HandleLeConnection(
          initiating_address,
          resolved_initiating_address != initiating_address ? resolved_initiating_address
                                                            : AddressWithType{},
          advertising_address, bluetooth::hci::Role::PERIPHERAL, connect_ind.GetConnInterval(),
          connect_ind.GetConnPeripheralLatency(), connect_ind.GetConnSupervisionTimeout(), false);

  SendLeLinkLayerPacket(model::packets::LeConnectCompleteBuilder(
          advertising_address.GetAddress(), initiating_address.GetAddress(),
          static_cast<model::packets::AddressType>(initiating_address.GetAddressType()),
          static_cast<model::packets::AddressType>(advertising_address.GetAddressType()),
          connect_ind.GetConnInterval(), connect_ind.GetConnPeripheralLatency(),
          connect_ind.GetConnSupervisionTimeout()));

  legacy_advertiser_.Disable();
  return true;
}

// Handle CONNECT_IND PDUs for the selected extended advertiser.
bool LeController::ProcessIncomingExtendedConnectRequest(
        ExtendedAdvertiser& advertiser, model::packets::LeConnectView const& connect_ind) {
  if (!advertiser.IsEnabled()) {
    return false;
  }
  if (!advertiser.IsConnectable()) {
    DEBUG(id_,
          "LE Connect request ignored by extended advertiser {} because it is "
          "not connectable",
          advertiser.advertising_handle);
    return false;
  }

  AddressWithType advertising_address{
          connect_ind.GetDestinationAddress(),
          static_cast<AddressType>(connect_ind.GetAdvertisingAddressType()),
  };

  AddressWithType initiating_address{
          connect_ind.GetSourceAddress(),
          static_cast<AddressType>(connect_ind.GetInitiatingAddressType()),
  };

  if (advertiser.GetAdvertisingAddress() != advertising_address) {
    DEBUG(id_,
          "LE Connect request ignored by extended advertiser {} because the "
          "advertising address {} does not match {}",
          advertiser.advertising_handle, advertising_address, advertiser.GetAdvertisingAddress());
    return false;
  }

  // When an advertiser receives a connection request that contains a resolvable
  // private address for the initiator’s address (InitA field) and address
  // resolution is enabled, the Link Layer shall resolve the private address.
  // The advertising filter policy shall then determine if the
  // advertiser establishes a connection.
  AddressWithType resolved_initiating_address =
          ResolvePrivateAddress(initiating_address).value_or(initiating_address);

  if (resolved_initiating_address != initiating_address) {
    DEBUG(id_, "Resolved the initiating address {} to {}", initiating_address,
          resolved_initiating_address);
  }

  // When the Link Layer is [...] connectable directed advertising events the
  // advertising filter policy shall be ignored.
  if (advertiser.IsDirected()) {
    if (resolved_initiating_address !=
        PeerDeviceAddress(advertiser.peer_address, advertiser.peer_address_type)) {
      DEBUG(id_,
            "LE Connect request ignored by extended advertiser {} because the "
            "initiating address {} does not match the target address {}[{}]",
            advertiser.advertising_handle, resolved_initiating_address, advertiser.peer_address,
            PeerAddressTypeToString(advertiser.peer_address_type));
      return false;
    }
  } else {
    // Check if initiator address is in the filter accept list
    // for this advertiser.
    switch (advertiser.advertising_filter_policy) {
      case bluetooth::hci::AdvertisingFilterPolicy::ALL_DEVICES:
      case bluetooth::hci::AdvertisingFilterPolicy::LISTED_SCAN:
        break;
      case bluetooth::hci::AdvertisingFilterPolicy::LISTED_CONNECT:
      case bluetooth::hci::AdvertisingFilterPolicy::LISTED_SCAN_AND_CONNECT:
        if (!LeFilterAcceptListContainsDevice(resolved_initiating_address)) {
          DEBUG(id_,
                "LE Connect request ignored by extended advertiser {} because "
                "the initiating address {} is not in the filter accept list",
                advertiser.advertising_handle, resolved_initiating_address);
          return false;
        }
        break;
    }
  }

  INFO(id_,
       "Accepting LE Connect request to extended advertiser {} from initiating "
       "address {}",
       advertiser.advertising_handle, resolved_initiating_address);

  advertiser.Disable();

  uint16_t connection_handle = HandleLeConnection(
          initiating_address,
          resolved_initiating_address != initiating_address ? resolved_initiating_address
                                                            : AddressWithType{},
          advertising_address, bluetooth::hci::Role::PERIPHERAL, connect_ind.GetConnInterval(),
          connect_ind.GetConnPeripheralLatency(), connect_ind.GetConnSupervisionTimeout(), false);

  SendLeLinkLayerPacket(model::packets::LeConnectCompleteBuilder(
          advertising_address.GetAddress(), initiating_address.GetAddress(),
          static_cast<model::packets::AddressType>(initiating_address.GetAddressType()),
          static_cast<model::packets::AddressType>(advertising_address.GetAddressType()),
          connect_ind.GetConnInterval(), connect_ind.GetConnPeripheralLatency(),
          connect_ind.GetConnSupervisionTimeout()));

  // If the advertising set is connectable and a connection gets created, an
  // HCI_LE_Connection_Complete or HCI_LE_Enhanced_Connection_Complete
  // event shall be generated followed by an HCI_LE_Advertising_Set_Terminated
  // event with the Status parameter set to 0x00. The Controller should not send
  // any other events in between these two events

  if (IsLeEventUnmasked(SubeventCode::LE_ADVERTISING_SET_TERMINATED)) {
    send_event_(bluetooth::hci::LeAdvertisingSetTerminatedBuilder(
            ErrorCode::SUCCESS, advertiser.advertising_handle, connection_handle,
            advertiser.num_completed_extended_advertising_events));
  }

  return true;
}

void LeController::IncomingLeConnectPacket(model::packets::LinkLayerPacketView incoming) {
  auto connect = model::packets::LeConnectView::Decode(incoming);
  ASSERT(connect.has_value());

  if (ProcessIncomingLegacyConnectRequest(*connect)) {
    return;
  }

  for (auto& [_, advertiser] : extended_advertisers_) {
    if (ProcessIncomingExtendedConnectRequest(advertiser, *connect)) {
      return;
    }
  }
}

void LeController::IncomingLeConnectCompletePacket(model::packets::LinkLayerPacketView incoming) {
  auto complete = model::packets::LeConnectCompleteView::Decode(incoming);
  ASSERT(complete.has_value());

  AddressWithType initiating_address{
          incoming.GetDestinationAddress(),
          static_cast<bluetooth::hci::AddressType>(complete->GetInitiatingAddressType())};
  AddressWithType advertising_address{
          incoming.GetSourceAddress(),
          static_cast<bluetooth::hci::AddressType>(complete->GetAdvertisingAddressType())};

  if (initiator_.pending_connect_request != advertising_address &&
      initiator_.initiating_address != initiating_address.GetAddress()) {
    INFO(id_, "Ignoring unexpected LE Connect complete response {} -> {}", advertising_address,
         initiating_address);
    return;
  }

  INFO(id_, "Received LE Connect complete response with advertising address {}",
       advertising_address);

  AddressWithType resolved_advertising_address =
          advertising_address.IsRpa()
                  ? ResolvePrivateAddress(advertising_address).value_or(AddressWithType{})
                  : AddressWithType{};

  HandleLeConnection(advertising_address, resolved_advertising_address,
                     AddressWithType(incoming.GetDestinationAddress(),
                                     static_cast<bluetooth::hci::AddressType>(
                                             complete->GetInitiatingAddressType())),
                     bluetooth::hci::Role::CENTRAL, complete->GetConnInterval(),
                     complete->GetConnPeripheralLatency(), complete->GetConnSupervisionTimeout(),
                     ExtendedAdvertising());

  initiator_.pending_connect_request = {};
  initiator_.Disable();
}

void LeController::IncomingLeConnectionParameterRequest(
        LeAclConnection& connection, model::packets::LinkLayerPacketView incoming) {
  auto request = model::packets::LeConnectionParameterRequestView::Decode(incoming);
  ASSERT(request.has_value());

  if (IsLeEventUnmasked(SubeventCode::LE_REMOTE_CONNECTION_PARAMETER_REQUEST)) {
    send_event_(bluetooth::hci::LeRemoteConnectionParameterRequestBuilder(
            connection.handle, request->GetIntervalMin(), request->GetIntervalMax(),
            request->GetLatency(), request->GetTimeout()));
  } else {
    // If the request is being indicated to the Host and the event to the Host
    // is masked, then the Link Layer shall issue an LL_REJECT_EXT_IND PDU with
    // the ErrorCode set to Unsupported Remote Feature (0x1A).
    SendLeLinkLayerPacket(model::packets::LeConnectionParameterUpdateBuilder(
            request->GetDestinationAddress(), request->GetSourceAddress(),
            static_cast<uint8_t>(ErrorCode::UNSUPPORTED_REMOTE_OR_LMP_FEATURE), 0, 0, 0));
  }
}

void LeController::IncomingLeConnectionParameterUpdate(
        LeAclConnection& connection, model::packets::LinkLayerPacketView incoming) {
  auto update = model::packets::LeConnectionParameterUpdateView::Decode(incoming);
  ASSERT(update.has_value());
  ErrorCode status = static_cast<ErrorCode>(update->GetStatus());

  if (status == ErrorCode::SUCCESS) {
    // Update local connection parameters on success.
    // If this command completes successfully and the connection interval has changed, then the
    // subrating factor shall be set to 1 and the continuation number to 0.
    connection.parameters = LeAclConnectionParameters{
            .conn_interval = update->GetInterval(),
            .conn_subrate_factor = 1,
            .conn_continuation_number = 0,
            .conn_peripheral_latency = update->GetLatency(),
            .conn_supervision_timeout = update->GetTimeout(),
    };
  }

  if (IsLeEventUnmasked(SubeventCode::LE_CONNECTION_UPDATE_COMPLETE)) {
    send_event_(bluetooth::hci::LeConnectionUpdateCompleteBuilder(
            status, connection.handle, update->GetInterval(), update->GetLatency(),
            update->GetTimeout()));
  }
}

void LeController::IncomingLeEncryptConnection(LeAclConnection& connection,
                                               model::packets::LinkLayerPacketView incoming) {
  INFO(id_, "IncomingLeEncryptConnection");

  auto le_encrypt = model::packets::LeEncryptConnectionView::Decode(incoming);
  ASSERT(le_encrypt.has_value());

  connection.ltk = le_encrypt->GetLtk();

  if (IsEventUnmasked(EventCode::LE_META_EVENT)) {
    send_event_(bluetooth::hci::LeLongTermKeyRequestBuilder(
            connection.handle, le_encrypt->GetRand(), le_encrypt->GetEdiv()));
  }
}

void LeController::IncomingLeEncryptConnectionResponse(
        LeAclConnection& connection, model::packets::LinkLayerPacketView incoming) {
  INFO(id_, "IncomingLeEncryptConnectionResponse");

  ErrorCode status = ErrorCode::SUCCESS;
  auto response = model::packets::LeEncryptConnectionResponseView::Decode(incoming);
  ASSERT(response.has_value());

  bool success = true;
  if (response->GetStatus() != 0) {
    status = static_cast<ErrorCode>(response->GetStatus());
    success = false;
  } else if (connection.ltk.has_value() && response->GetLtk() != connection.ltk.value()) {
    status = ErrorCode::AUTHENTICATION_FAILURE;
    success = false;
  }

  if (connection.IsEncrypted()) {
    if (IsEventUnmasked(EventCode::ENCRYPTION_KEY_REFRESH_COMPLETE)) {
      send_event_(bluetooth::hci::EncryptionKeyRefreshCompleteBuilder(status, connection.handle));
    }
  } else if (success) {
    connection.Encrypt();
    if (IsEventUnmasked(EventCode::ENCRYPTION_CHANGE)) {
      send_event_(bluetooth::hci::EncryptionChangeBuilder(status, connection.handle,
                                                          bluetooth::hci::EncryptionEnabled::ON));
    }
  } else {
    if (IsEventUnmasked(EventCode::ENCRYPTION_CHANGE)) {
      send_event_(bluetooth::hci::EncryptionChangeBuilder(status, connection.handle,
                                                          bluetooth::hci::EncryptionEnabled::OFF));
    }
  }
}

void LeController::IncomingLeReadRemoteFeatures(LeAclConnection& /*connection*/,
                                                model::packets::LinkLayerPacketView incoming) {
  ErrorCode status = ErrorCode::SUCCESS;
  SendLeLinkLayerPacket(model::packets::LeReadRemoteFeaturesResponseBuilder(
          incoming.GetDestinationAddress(), incoming.GetSourceAddress(), GetLeSupportedFeatures(),
          static_cast<uint8_t>(status)));
}

void LeController::IncomingLeReadRemoteFeaturesResponse(
        LeAclConnection& connection, model::packets::LinkLayerPacketView incoming) {
  auto response = model::packets::LeReadRemoteFeaturesResponseView::Decode(incoming);
  ASSERT(response.has_value());
  ErrorCode status = static_cast<ErrorCode>(response->GetStatus());

  if (status == ErrorCode::SUCCESS) {
    connection.remote_supported_features = response->GetFeatures();
  }

  if (IsEventUnmasked(EventCode::LE_META_EVENT)) {
    send_event_(bluetooth::hci::LeReadRemoteFeaturesPage0CompleteBuilder(status, connection.handle,
                                                                         response->GetFeatures()));
  }
}

void LeController::ProcessIncomingLegacyScanRequest(AddressWithType scanning_address,
                                                    AddressWithType resolved_scanning_address,
                                                    AddressWithType advertising_address) {
  // Check if the advertising addresses matches the legacy
  // advertising address.
  if (!legacy_advertiser_.IsEnabled()) {
    return;
  }
  if (!legacy_advertiser_.IsScannable()) {
    DEBUG(id_,
          "LE Scan request ignored by legacy advertiser because it is not "
          "scannable");
    return;
  }

  if (advertising_address != legacy_advertiser_.advertising_address) {
    DEBUG(id_,
          "LE Scan request ignored by legacy advertiser because the advertising "
          "address {} does not match {}",
          advertising_address, legacy_advertiser_.GetAdvertisingAddress());
    return;
  }

  // Check if scanner address is in the filter accept list
  // for this advertiser.
  switch (legacy_advertiser_.advertising_filter_policy) {
    case bluetooth::hci::AdvertisingFilterPolicy::ALL_DEVICES:
    case bluetooth::hci::AdvertisingFilterPolicy::LISTED_CONNECT:
      break;
    case bluetooth::hci::AdvertisingFilterPolicy::LISTED_SCAN:
    case bluetooth::hci::AdvertisingFilterPolicy::LISTED_SCAN_AND_CONNECT:
      if (!LeFilterAcceptListContainsDevice(resolved_scanning_address)) {
        DEBUG(id_,
              "LE Scan request ignored by legacy advertiser because the scanning "
              "address {} is not in the filter accept list",
              resolved_scanning_address);
        return;
      }
      break;
  }

  INFO(id_,
       "Accepting LE Scan request to legacy advertiser from scanning address "
       "{}",
       resolved_scanning_address);

  // Generate the SCAN_RSP packet.
  // Note: If the advertiser processes the scan request, the advertiser’s
  // device address (AdvA field) in the SCAN_RSP PDU shall be the same as
  // the advertiser’s device address (AdvA field) in the SCAN_REQ PDU to
  // which it is responding.
  SendLeLinkLayerPacket(
          model::packets::LeScanResponseBuilder(
                  advertising_address.GetAddress(), scanning_address.GetAddress(),
                  static_cast<model::packets::AddressType>(advertising_address.GetAddressType()),
                  legacy_advertiser_.scan_response_data),
          properties_.le_advertising_physical_channel_tx_power);
}

void LeController::ProcessIncomingExtendedScanRequest(ExtendedAdvertiser const& advertiser,
                                                      AddressWithType scanning_address,
                                                      AddressWithType resolved_scanning_address,
                                                      AddressWithType advertising_address) {
  // Check if the advertising addresses matches the legacy
  // advertising address.
  if (!advertiser.IsEnabled()) {
    return;
  }
  if (!advertiser.IsScannable()) {
    DEBUG(id_,
          "LE Scan request ignored by extended advertiser {} because it is not "
          "scannable",
          advertiser.advertising_handle);
    return;
  }

  if (advertising_address != advertiser.advertising_address) {
    DEBUG(id_,
          "LE Scan request ignored by extended advertiser {} because the "
          "advertising address {} does not match {}",
          advertiser.advertising_handle, advertising_address, advertiser.GetAdvertisingAddress());
    return;
  }

  // Check if scanner address is in the filter accept list
  // for this advertiser.
  switch (advertiser.advertising_filter_policy) {
    case bluetooth::hci::AdvertisingFilterPolicy::ALL_DEVICES:
    case bluetooth::hci::AdvertisingFilterPolicy::LISTED_CONNECT:
      break;
    case bluetooth::hci::AdvertisingFilterPolicy::LISTED_SCAN:
    case bluetooth::hci::AdvertisingFilterPolicy::LISTED_SCAN_AND_CONNECT:
      if (!LeFilterAcceptListContainsDevice(resolved_scanning_address)) {
        DEBUG(id_,
              "LE Scan request ignored by extended advertiser {} because the "
              "scanning address {} is not in the filter accept list",
              advertiser.advertising_handle, resolved_scanning_address);
        return;
      }
      break;
  }

  // Check if the scanner address is the target address in the case of
  // scannable directed event types.
  if (advertiser.IsDirected() && advertiser.target_address != resolved_scanning_address) {
    DEBUG(id_,
          "LE Scan request ignored by extended advertiser {} because the "
          "scanning address {} does not match the target address {}",
          advertiser.advertising_handle, resolved_scanning_address, advertiser.GetTargetAddress());
    return;
  }

  INFO(id_,
       "Accepting LE Scan request to extended advertiser {} from scanning "
       "address {}",
       advertiser.advertising_handle, resolved_scanning_address);

  // Generate the SCAN_RSP packet.
  // Note: If the advertiser processes the scan request, the advertiser’s
  // device address (AdvA field) in the SCAN_RSP PDU shall be the same as
  // the advertiser’s device address (AdvA field) in the SCAN_REQ PDU to
  // which it is responding.
  SendLeLinkLayerPacket(
          model::packets::LeScanResponseBuilder(
                  advertising_address.GetAddress(), scanning_address.GetAddress(),
                  static_cast<model::packets::AddressType>(advertising_address.GetAddressType()),
                  advertiser.scan_response_data),
          advertiser.advertising_tx_power);
}

void LeController::IncomingLeScanPacket(model::packets::LinkLayerPacketView incoming) {
  auto scan_request = model::packets::LeScanView::Decode(incoming);
  ASSERT(scan_request.has_value());

  AddressWithType scanning_address{
          scan_request->GetSourceAddress(),
          static_cast<AddressType>(scan_request->GetScanningAddressType())};

  AddressWithType advertising_address{
          scan_request->GetDestinationAddress(),
          static_cast<AddressType>(scan_request->GetAdvertisingAddressType())};

  // Note: Vol 6, Part B § 6.2 Privacy in the Advertising State.
  //
  // When an advertiser receives a scan request that contains a resolvable
  // private address for the scanner’s device address (ScanA field) and
  // address resolution is enabled, the Link Layer shall resolve the private
  // address. The advertising filter policy shall then determine if
  // the advertiser processes the scan request.
  AddressWithType resolved_scanning_address =
          ResolvePrivateAddress(scanning_address).value_or(scanning_address);

  if (resolved_scanning_address != scanning_address) {
    DEBUG(id_, "Resolved the scanning address {} to {}", scanning_address,
          resolved_scanning_address);
  }

  ProcessIncomingLegacyScanRequest(scanning_address, resolved_scanning_address,
                                   advertising_address);
  for (auto& [_, advertiser] : extended_advertisers_) {
    ProcessIncomingExtendedScanRequest(advertiser, scanning_address, resolved_scanning_address,
                                       advertising_address);
  }
}

void LeController::IncomingLeScanResponsePacket(model::packets::LinkLayerPacketView incoming,
                                                uint8_t rssi) {
  auto scan_response = model::packets::LeScanResponseView::Decode(incoming);
  ASSERT(scan_response.has_value());

  if (!scanner_.IsEnabled()) {
    return;
  }

  AddressWithType advertising_address{
          scan_response->GetSourceAddress(),
          static_cast<AddressType>(scan_response->GetAdvertisingAddressType())};

  // If the advertiser processes the scan request, the advertiser’s device
  // address (AdvA field) in the scan response PDU shall be the same as the
  // advertiser’s device address (AdvA field) in the scan request PDU to which
  // it is responding.
  if (scanner_.pending_scan_requests.find(advertising_address) ==
      scanner_.pending_scan_requests.end()) {
    DEBUG(id_,
          "LE Scan response ignored by scanner because no request is currently "
          "pending for the advertising address {}",
          advertising_address);
    return;
  }

  AddressWithType resolved_advertising_address =
          ResolvePrivateAddress(advertising_address).value_or(advertising_address);

  if (advertising_address != resolved_advertising_address) {
    DEBUG(id_, "Resolved the advertising address {} to {}", advertising_address,
          resolved_advertising_address);
  }

  INFO(id_, "Accepting LE Scan response from advertising address {}", resolved_advertising_address);

  auto scan_request = scanner_.pending_scan_requests[advertising_address];
  scanner_.pending_scan_requests.erase(advertising_address);

  bool should_send_advertising_report = true;
  if (scanner_.filter_duplicates != bluetooth::hci::FilterDuplicates::DISABLED) {
    if (scanner_.IsPacketInHistory(incoming.bytes())) {
      should_send_advertising_report = false;
    } else {
      scanner_.AddPacketToHistory(incoming.bytes());
    }
  }

  // The scan response data of legacy advertising PDUs cannot exceed
  // 31 bytes; drop the report rather than generating an invalid event.
  if (LegacyAdvertising() && should_send_advertising_report &&
      IsLeEventUnmasked(SubeventCode::LE_ADVERTISING_REPORT) &&
      scan_response->GetScanResponseData().size() > kMaxLegacyAdvertisingDataLength) {
    WARNING(id_, "Dropping legacy scan response with {} bytes of scan response data",
            scan_response->GetScanResponseData().size());
  } else if (LegacyAdvertising() && should_send_advertising_report &&
             IsLeEventUnmasked(SubeventCode::LE_ADVERTISING_REPORT)) {
    bluetooth::hci::LeAdvertisingResponse response;
    response.event_type_ = bluetooth::hci::AdvertisingEventType::SCAN_RESPONSE;
    response.address_ = resolved_advertising_address.GetAddress();
    response.address_type_ = resolved_advertising_address.GetAddressType();
    response.advertising_data_ = scan_response->GetScanResponseData();
    response.rssi_ = rssi;
    send_event_(bluetooth::hci::LeAdvertisingReportBuilder({response}));
  }

  if (ExtendedAdvertising() && should_send_advertising_report &&
      IsLeEventUnmasked(SubeventCode::LE_EXTENDED_ADVERTISING_REPORT)) {
    bluetooth::hci::LeExtendedAdvertisingResponse response;
    response.address_ = resolved_advertising_address.GetAddress();
    response.address_type_ = static_cast<bluetooth::hci::DirectAdvertisingAddressType>(
            resolved_advertising_address.GetAddressType());
    response.connectable_ = scan_request.connectable;
    response.scannable_ = true;
    response.legacy_ = !scan_request.extended;
    response.scan_response_ = true;
    response.primary_phy_ = static_cast<bluetooth::hci::PrimaryPhyType>(scan_request.primary_phy);
    response.secondary_phy_ =
            static_cast<bluetooth::hci::SecondaryPhyType>(scan_request.secondary_phy);
    // TODO: SID should be set in scan response PDU
    response.advertising_sid_ = 0xFF;
    response.tx_power_ = 0x7F;
    response.rssi_ = rssi;
    response.direct_address_type_ =
            bluetooth::hci::DirectAdvertisingAddressType::NO_ADDRESS_PROVIDED;

    // Each extended advertising report can only pass 229 bytes of
    // advertising data (255 - size of report fields).
    // RootCanal must fragment the report as necessary.
    const size_t max_fragment_size = 229;
    size_t offset = 0;
    std::vector<uint8_t> advertising_data = scan_response->GetScanResponseData();

    do {
      size_t remaining_size = advertising_data.size() - offset;
      size_t fragment_size = std::min(max_fragment_size, remaining_size);
      response.data_status_ = remaining_size <= max_fragment_size
                                      ? bluetooth::hci::DataStatus::COMPLETE
                                      : bluetooth::hci::DataStatus::CONTINUING;
      response.advertising_data_ = std::vector(advertising_data.begin() + offset,
                                               advertising_data.begin() + offset + fragment_size);
      offset += fragment_size;
      send_event_(bluetooth::hci::LeExtendedAdvertisingReportBuilder({response}));
    } while (offset < advertising_data.size());
  }
}

void LeController::LeScanning() {
  if (!scanner_.IsEnabled()) {
    return;
  }

  std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();

  // Extended Scanning Timeout

  // Generate HCI Connection Complete or Enhanced HCI Connection Complete
  // events with Advertising Timeout error code when the advertising
  // type is ADV_DIRECT_IND and the connection failed to be established.

  if (scanner_.timeout.has_value() && !scanner_.periodical_timeout.has_value() &&
      now >= scanner_.timeout.value()) {
    // At the end of a single scan (Duration non-zero but Period zero),
    // an HCI_LE_Scan_Timeout event shall be generated.
    INFO(id_, "Extended Scan Timeout");
    scanner_.scan_enable = false;
    scanner_.pending_scan_requests.clear();
    scanner_.history.clear();
    if (IsLeEventUnmasked(SubeventCode::LE_SCAN_TIMEOUT)) {
      send_event_(bluetooth::hci::LeScanTimeoutBuilder());
    }
  }

  // End of duration with scan enabled
  if (scanner_.timeout.has_value() && scanner_.periodical_timeout.has_value() &&
      now >= scanner_.timeout.value()) {
    scanner_.timeout = {};
  }

  // End of period
  if (!scanner_.timeout.has_value() && scanner_.periodical_timeout.has_value() &&
      now >= scanner_.periodical_timeout.value()) {
    if (scanner_.filter_duplicates == FilterDuplicates::RESET_EACH_PERIOD) {
      scanner_.history.clear();
    }
    scanner_.timeout = now + scanner_.duration;
    scanner_.periodical_timeout = now + scanner_.period;
  }

  // Pending scan timeout.
  // Cancel pending scan requests. This may condition may be triggered
  // when the advertiser is stopped before sending the scan request.
#if __cplusplus >= 202002L
  std::erase_if(scanner_.pending_scan_requests,
                [=](const auto& item) { return now >= item.second.timeout; });
#else
  for (auto it = scanner_.pending_scan_requests.begin();
       it != scanner_.pending_scan_requests.end();) {
    if (now >= it->second.timeout) {
      it = scanner_.pending_scan_requests.erase(it);
    } else {
      ++it;
    }
  }
#endif  // __cplusplus >= 202002L
}

void LeController::LeSynchronization() {
  std::vector<uint16_t> removed_sync_handles;
  for (auto& [_, sync] : synchronized_) {
    if (sync.timeout <= std::chrono::steady_clock::now()) {
      INFO(id_, "Periodic advertising sync with handle 0x{:x} lost", sync.sync_handle);
      removed_sync_handles.push_back(sync.sync_handle);
      if (IsLeEventUnmasked(SubeventCode::LE_PERIODIC_ADVERTISING_SYNC_LOST)) {
        send_event_(bluetooth::hci::LePeriodicAdvertisingSyncLostBuilder(sync.sync_handle));
      }
      // Note: Losing synchronization with the Periodic Advertising train does not
      // terminate synchronization with the BIG (Core Spec Vol 6, Part B, 4.4.6).
    }
  }

  for (auto sync_handle : removed_sync_handles) {
    synchronized_.erase(sync_handle);
  }
}

void LeController::Tick() {
  RunPendingTasks();
  LeAdvertising();
  LeScanning();
  LeSynchronization();
  LeChannelSounding();
}

void LeController::Close() {
  DisconnectAll(ErrorCode::REMOTE_DEVICE_TERMINATED_CONNECTION_POWER_OFF);
}

void LeController::RegisterEventChannel(PacketSink<> const& send_event) {
  send_event_ = send_event;
}

void LeController::RegisterAclChannel(PacketSink<> const& send_acl) { send_acl_ = send_acl; }

void LeController::RegisterIsoChannel(PacketSink<> const& send_iso) { send_iso_ = send_iso; }

void LeController::RegisterRemoteChannel(PacketSink<Phy::Type, int8_t> const& send_to_remote) {
  send_to_remote_ = send_to_remote;
}

void LeController::ForwardToLl(bluetooth::hci::CommandView command) {
  auto packet = command.bytes().bytes();
  ASSERT(link_layer_ingest_hci(ll_.get(), packet.data(), packet.size()));
}

void LeController::SendDisconnectionCompleteEvent(uint16_t handle, ErrorCode reason) {
  if (IsEventUnmasked(EventCode::DISCONNECTION_COMPLETE)) {
    ScheduleTask(kNoDelayMs, [this, handle, reason]() {
      send_event_(bluetooth::hci::DisconnectionCompleteBuilder(ErrorCode::SUCCESS, handle, reason));
    });
  }
}

ErrorCode LeController::Disconnect(uint16_t handle, ErrorCode host_reason,
                                   ErrorCode controller_reason) {
  if (connections_.HasLeAclHandle(handle)) {
    auto connection = connections_.GetLeAclConnection(handle);
    INFO(id_, "Disconnecting LE-ACL connection with {}", connection.address);

    SendLeLinkLayerPacket(model::packets::DisconnectBuilder(connection.own_address.GetAddress(),
                                                            connection.address.GetAddress(),
                                                            static_cast<uint8_t>(host_reason)));

    connections_.Disconnect(handle, [this](TaskId task_id) { CancelScheduledTask(task_id); });
    SendDisconnectionCompleteEvent(handle, controller_reason);
    ASSERT(link_layer_remove_link(ll_.get(), handle, static_cast<uint8_t>(controller_reason)));
    return ErrorCode::SUCCESS;
  }

  return ErrorCode::UNKNOWN_CONNECTION;
}

ErrorCode LeController::ReadRemoteVersionInformation(uint16_t connection_handle) {
  if (connections_.HasLeAclHandle(connection_handle)) {
    auto const& connection = connections_.GetLeAclConnection(connection_handle);
    SendLeLinkLayerPacket(model::packets::ReadRemoteVersionInformationBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress()));
    return ErrorCode::SUCCESS;
  }

  return ErrorCode::UNKNOWN_CONNECTION;
}

ErrorCode LeController::LeConnectionUpdate(uint16_t handle, uint16_t interval_min,
                                           uint16_t interval_max, uint16_t latency,
                                           uint16_t supervision_timeout) {
  if (!connections_.HasLeAclHandle(handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(handle);

  if (connection.role == bluetooth::hci::Role::CENTRAL) {
    // As Central, it is allowed to directly send
    // LL_CONNECTION_PARAM_UPDATE_IND to update the parameters.
    SendLeLinkLayerPacket(LeConnectionParameterUpdateBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(),
            static_cast<uint8_t>(ErrorCode::SUCCESS), interval_max, latency, supervision_timeout));

    if (IsLeEventUnmasked(SubeventCode::LE_CONNECTION_UPDATE_COMPLETE)) {
      // TODO: should be delayed after the command status.
      send_event_(bluetooth::hci::LeConnectionUpdateCompleteBuilder(
              ErrorCode::SUCCESS, handle, interval_max, latency, supervision_timeout));
    }
  } else {
    // Send LL_CONNECTION_PARAM_REQ and wait for LL_CONNECTION_PARAM_RSP
    // in return.
    SendLeLinkLayerPacket(LeConnectionParameterRequestBuilder(
            connection.own_address.GetAddress(), connection.address.GetAddress(), interval_min,
            interval_max, latency, supervision_timeout));
  }

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeRemoteConnectionParameterRequestReply(
        uint16_t connection_handle, uint16_t interval_min, uint16_t interval_max,
        uint16_t supervision_timeout, uint16_t latency, uint16_t minimum_ce_length,
        uint16_t maximum_ce_length) {
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(connection_handle);

  if (interval_min < 6 || interval_max > 0xC80 || interval_min > interval_max ||
      interval_max < interval_min || latency > 0x1F3 || supervision_timeout < 0xA ||
      supervision_timeout > 0xC80 ||
      // The Supervision_Timeout in milliseconds (*10) shall be larger than (1 +
      // Connection_Latency) * Connection_Interval_Max (* 5/4) * 2
      supervision_timeout <= ((((1 + latency) * interval_max * 10) / 4) / 10)) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  if (minimum_ce_length > maximum_ce_length) {
    return ErrorCode::INVALID_HCI_COMMAND_PARAMETERS;
  }

  // Update local connection parameters.
  // If this command completes successfully and the connection interval has changed, then the
  // subrating factor shall be set to 1 and the continuation number to 0.
  connection.parameters = LeAclConnectionParameters{
          .conn_interval = interval_min,
          .conn_subrate_factor = 1,
          .conn_continuation_number = 0,
          .conn_peripheral_latency = latency,
          .conn_supervision_timeout = supervision_timeout,
  };

  SendLeLinkLayerPacket(LeConnectionParameterUpdateBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          static_cast<uint8_t>(ErrorCode::SUCCESS), interval_min, latency, supervision_timeout));

  if (IsLeEventUnmasked(SubeventCode::LE_CONNECTION_UPDATE_COMPLETE)) {
    // TODO: should be delayed after the command status.
    send_event_(bluetooth::hci::LeConnectionUpdateCompleteBuilder(
            ErrorCode::SUCCESS, connection.handle, interval_min, latency, supervision_timeout));
  }

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeRemoteConnectionParameterRequestNegativeReply(
        uint16_t connection_handle, bluetooth::hci::ErrorCode reason) {
  if (!connections_.HasLeAclHandle(connection_handle)) {
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto const& connection = connections_.GetLeAclConnection(connection_handle);
  SendLeLinkLayerPacket(LeConnectionParameterUpdateBuilder(connection.own_address.GetAddress(),
                                                           connection.address.GetAddress(),
                                                           static_cast<uint8_t>(reason), 0, 0, 0));

  return ErrorCode::SUCCESS;
}

bool LeController::HasLeAclConnection(uint16_t connection_handle) {
  return connections_.HasLeAclHandle(connection_handle);
}

std::optional<uint16_t> LeController::GetLeAclConnectionHandle(
        bluetooth::hci::Address local_address, bluetooth::hci::Address remote_address) const {
  return connections_.GetLeAclConnectionHandle(local_address, remote_address);
}

void LeController::HandleLeEnableEncryption(uint16_t handle, std::array<uint8_t, 8> rand,
                                            uint16_t ediv, std::array<uint8_t, kLtkSize> ltk) {
  // TODO: Block ACL traffic or at least guard against it
  if (!connections_.HasLeAclHandle(handle)) {
    return;
  }

  auto& connection = connections_.GetLeAclConnection(handle);
  connection.ltk = ltk;
  SendLeLinkLayerPacket(model::packets::LeEncryptConnectionBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(), rand, ediv, ltk));
}

ErrorCode LeController::LeEnableEncryption(uint16_t handle, std::array<uint8_t, 8> rand,
                                           uint16_t ediv, std::array<uint8_t, kLtkSize> ltk) {
  if (!connections_.HasLeAclHandle(handle)) {
    INFO(id_, "Unknown handle 0x{:04x}", handle);
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  ScheduleTask(kNoDelayMs, [this, handle, rand, ediv, ltk]() {
    HandleLeEnableEncryption(handle, rand, ediv, ltk);
  });
  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeLongTermKeyRequestReply(uint16_t handle,
                                                  std::array<uint8_t, kLtkSize> ltk) {
  if (!connections_.HasLeAclHandle(handle)) {
    INFO(id_, "Unknown handle {:04x}", handle);
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto& connection = connections_.GetLeAclConnection(handle);
  auto status = ErrorCode::SUCCESS;
  auto encryption_enabled = bluetooth::hci::EncryptionEnabled::ON;

  // The Long Term Key provided by the Host must match the Long Term Key used
  // by the peer Central to start the encryption procedure, otherwise the
  // session keys differ and the authentication of the encryption start
  // procedure fails on both sides.
  if (connection.ltk.has_value() && connection.ltk.value() != ltk) {
    INFO(id_, "Long Term Key mismatch for connection {:04x}", handle);
    status = ErrorCode::AUTHENTICATION_FAILURE;
    encryption_enabled = bluetooth::hci::EncryptionEnabled::OFF;
  }

  if (connection.IsEncrypted()) {
    if (IsEventUnmasked(EventCode::ENCRYPTION_KEY_REFRESH_COMPLETE)) {
      send_event_(bluetooth::hci::EncryptionKeyRefreshCompleteBuilder(status, handle));
    }
  } else {
    uint8_t key_size = (status == ErrorCode::SUCCESS) ? 0x10 : 0;
    if (status == ErrorCode::SUCCESS) {
      connection.Encrypt();
    }
    if (IsEventUnmasked(EventCode::ENCRYPTION_CHANGE_V2)) {
      send_event_(bluetooth::hci::EncryptionChangeV2Builder(status, handle, encryption_enabled,
                                                            key_size));
    } else if (IsEventUnmasked(EventCode::ENCRYPTION_CHANGE)) {
      send_event_(bluetooth::hci::EncryptionChangeBuilder(status, handle, encryption_enabled));
    }
  }
  SendLeLinkLayerPacket(model::packets::LeEncryptConnectionResponseBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          static_cast<uint8_t>(status), std::array<uint8_t, 8>(), uint16_t(), ltk));

  return ErrorCode::SUCCESS;
}

ErrorCode LeController::LeLongTermKeyRequestNegativeReply(uint16_t handle) {
  if (!connections_.HasLeAclHandle(handle)) {
    INFO(id_, "Unknown handle {:04x}", handle);
    return ErrorCode::UNKNOWN_CONNECTION;
  }

  auto const& connection = connections_.GetLeAclConnection(handle);
  SendLeLinkLayerPacket(model::packets::LeEncryptConnectionResponseBuilder(
          connection.own_address.GetAddress(), connection.address.GetAddress(),
          static_cast<uint8_t>(ErrorCode::PIN_OR_KEY_MISSING), std::array<uint8_t, 8>(), uint16_t(),
          std::array<uint8_t, 16>()));
  return ErrorCode::SUCCESS;
}

void LeController::DisconnectAll(ErrorCode reason) {
  for (auto connection_handle : connections_.GetLeAclHandles()) {
    auto const& connection = connections_.GetLeAclConnection(connection_handle);
    SendLeLinkLayerPacket(model::packets::DisconnectBuilder(connection.own_address.GetAddress(),
                                                            connection.address.GetAddress(),
                                                            static_cast<uint8_t>(reason)));
  }
}

void LeController::Reset() {
  // Explicitly Disconnect all existing links on reset.
  // No Disconnection Complete event should be generated from the link
  // disconnections, as only the HCI Command Complete event is expected for the
  // HCI Reset command.
  DisconnectAll(ErrorCode::REMOTE_USER_TERMINATED_CONNECTION);

  // DisconnectAll does not close the local connection contexts.
  connections_.Reset([this](TaskId task_id) { CancelScheduledTask(task_id); });

  host_supported_features_ = 0;
  le_host_support_ = false;
  secure_simple_pairing_host_support_ = false;
  secure_connections_host_support_ = false;
  le_host_supported_features_ = 0;
  connected_isochronous_stream_host_support_ = false;
  connection_subrating_host_support_ = false;
  random_address_ = Address::kEmpty;
  event_mask_ = 0x00001fffffffffff;
  event_mask_page_2_ = 0x0;
  le_event_mask_ = 0x01f;
  le_suggested_max_tx_octets_ = 0x001b;
  le_suggested_max_tx_time_ = 0x0148;
  resolvable_private_address_timeout_ = std::chrono::seconds(0x0384);
  le_periodic_advertiser_list_.clear();
  le_filter_accept_list_.clear();
  le_resolving_list_.clear();
  le_resolving_list_enabled_ = false;
  legacy_advertising_in_use_ = false;
  extended_advertising_in_use_ = false;
  legacy_advertiser_ = LegacyAdvertiser{};
  extended_advertisers_.clear();
  scanner_ = Scanner{};
  apcf_scanner_ = ApcfScanner{};
  initiator_ = Initiator{};
  synchronizing_ = {};
  synchronized_ = {};
  default_tx_phys_ = properties_.LeSupportedPhys();
  default_rx_phys_ = properties_.LeSupportedPhys();
  default_subrate_parameters_ = LeAclSubrateParameters{};
  le_cs_channel_classification_ = {0xfc, 0xff, 0x7f, 0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f};
  last_le_cs_set_channel_classification_time_ = std::chrono::steady_clock::time_point::min();

  ll_.reset(link_layer_create(controller_ops_));
}

void LeController::CheckExpiringConnection(uint16_t handle) {
  if (!connections_.HasLeAclHandle(handle)) {
    return;
  }

  auto& connection = connections_.GetLeAclConnection(handle);

  if (connection.HasExpired()) {
    Disconnect(handle, ErrorCode::CONNECTION_TIMEOUT, ErrorCode::CONNECTION_TIMEOUT);
    return;
  }

  if (connection.IsNearExpiring()) {
    SendLeLinkLayerPacket(model::packets::PingRequestBuilder(connection.own_address.GetAddress(),
                                                             connection.address.GetAddress()));
    ScheduleTask(std::chrono::duration_cast<milliseconds>(connection.TimeUntilExpired()),
                 [this, handle] { CheckExpiringConnection(handle); });
    return;
  }

  ScheduleTask(std::chrono::duration_cast<milliseconds>(connection.TimeUntilNearExpiring()),
               [this, handle] { CheckExpiringConnection(handle); });
}

void LeController::IncomingPingRequest(model::packets::LinkLayerPacketView incoming) {
  auto view = model::packets::PingRequestView::Decode(incoming);
  ASSERT(view.has_value());
  SendLeLinkLayerPacket(model::packets::PingResponseBuilder(incoming.GetDestinationAddress(),
                                                            incoming.GetSourceAddress()));
}

TaskId LeController::NextTaskId() {
  TaskId task_id = task_counter_++;
  while (task_id == kInvalidTaskId ||
         std::any_of(task_queue_.begin(), task_queue_.end(),
                     [=](Task const& task) { return task.task_id == task_id; })) {
    task_id = task_counter_++;
  }
  return task_id;
}

TaskId LeController::ScheduleTask(std::chrono::milliseconds delay, TaskCallback task_callback) {
  TaskId task_id = NextTaskId();
  task_queue_.emplace(std::chrono::steady_clock::now() + delay, std::move(task_callback), task_id);
  return task_id;
}

TaskId LeController::SchedulePeriodicTask(std::chrono::milliseconds delay,
                                          std::chrono::milliseconds period,
                                          TaskCallback task_callback) {
  TaskId task_id = NextTaskId();
  task_queue_.emplace(std::chrono::steady_clock::now() + delay, period, std::move(task_callback),
                      task_id);
  return task_id;
}

void LeController::CancelScheduledTask(TaskId task_id) {
  auto it = task_queue_.cbegin();
  for (; it != task_queue_.cend(); it++) {
    if (it->task_id == task_id) {
      task_queue_.erase(it);
      return;
    }
  }
}

void LeController::RunPendingTasks() {
  std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
  while (!task_queue_.empty()) {
    auto it = task_queue_.begin();
    if (it->time > now) {
      break;
    }

    Task task = *it;
    task_queue_.erase(it);
    task.callback();

    // Re-insert periodic tasks after updating the
    // time by the period.
    if (task.periodic) {
      task.time = now + task.period;
      task_queue_.insert(task);
    }
  }
}

// =============================================================================
//  Android Vendor Extension Commands
// =============================================================================

ErrorCode LeController::LeAddDeviceToFilterAcceptListWithProximityThreshold(
        FilterAcceptListAddressType address_type, Address address, int8_t path_loss_threshold,
        int8_t rssi_threshold) {
  if (FilterAcceptListBusy()) {
    INFO(id_,
         "device is currently advertising, scanning,"
         " or establishing an LE connection using the filter accept list");
    return ErrorCode::COMMAND_DISALLOWED;
  }

  for (auto& entry : le_filter_accept_list_) {
    if (entry.address_type == address_type && entry.address == address) {
      entry.path_loss_threshold = path_loss_threshold;
      entry.rssi_threshold = rssi_threshold;
      return ErrorCode::SUCCESS;
    }
  }

  if (le_filter_accept_list_.size() >= properties_.le_filter_accept_list_size) {
    INFO(id_, "filter accept list is full");
    return ErrorCode::MEMORY_CAPACITY_EXCEEDED;
  }

  le_filter_accept_list_.emplace_back(
          FilterAcceptListEntry{address_type, address, path_loss_threshold, rssi_threshold});
  return ErrorCode::SUCCESS;
}

}  // namespace rootcanal
