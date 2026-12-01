/*
 * Copyright 2026 The Android Open Source Project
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

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <vector>

#include "hci/address.h"
#include "model/controller/le_controller.h"
#include "packets/hci_packets.h"

namespace rootcanal {

using namespace bluetooth::hci;

class LeApcfTest : public ::testing::Test {
public:
  LeApcfTest() {
    properties_.le_apcf_filter_list_size = 2;
    properties_.le_apcf_num_of_tracked_advertisers = 4;
  }

  ~LeApcfTest() override = default;

protected:
  // Configure the filter with the selected index, the filter is required
  // to add entries to the feature filter lists.
  void AddFilter(uint8_t filter_index) {
    uint8_t spaces = 0;
    ASSERT_EQ(controller_.LeApcfAddFilteringParameters(filter_index, 0, 0, 0, 129,
                                                       DeliveryMode::IMMEDIATE, 0, 0, 0, 0, 0,
                                                       &spaces),
              ErrorCode::SUCCESS);
  }

  Address address_{0};
  ControllerProperties properties_{};
  LeController controller_{address_, properties_};
};

TEST_F(LeApcfTest, Enable) {
  ASSERT_EQ(controller_.LeApcfEnable(true), ErrorCode::SUCCESS);
  ASSERT_EQ(controller_.LeApcfEnable(false), ErrorCode::SUCCESS);
}

TEST_F(LeApcfTest, SetFilteringParametersLifecycle) {
  uint8_t spaces = 0;

  ASSERT_EQ(controller_.LeApcfAddFilteringParameters(0, 0, 0, 0, 129, DeliveryMode::IMMEDIATE, 0, 0,
                                                     0, 0, 0, &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 1u);

  // Duplicate filter_index.
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(0, 0, 0, 0, 129, DeliveryMode::IMMEDIATE, 0, 0,
                                                     0, 0, 0, &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);

  ASSERT_EQ(controller_.LeApcfAddFilteringParameters(1, 0, 0, 1, 129, DeliveryMode::IMMEDIATE, 0, 0,
                                                     0, 0, 0, &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 0u);

  EXPECT_EQ(controller_.LeApcfDeleteFilteringParameters(2, &spaces), ErrorCode::UNKNOWN_CONNECTION);

  ASSERT_EQ(controller_.LeApcfDeleteFilteringParameters(0, &spaces), ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 1u);
  EXPECT_EQ(controller_.LeApcfDeleteFilteringParameters(0, &spaces), ErrorCode::UNKNOWN_CONNECTION);

  ASSERT_EQ(controller_.LeApcfClearFilteringParameters(&spaces), ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 2u);
}

TEST_F(LeApcfTest, SetFilteringParametersValidation) {
  uint8_t spaces = 0;

  // Out-of-bounds filter_index.
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(2, 0, 0, 0, 129, DeliveryMode::IMMEDIATE, 0, 0,
                                                     0, 0, 0, &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);

  // Reserved feature_selection bit (bit 9).
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(0, 1u << 9, 0, 0, 129, DeliveryMode::IMMEDIATE,
                                                     0, 0, 0, 0, 0, &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);

  // Unsupported Transport Discovery Data feature.
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(
                    0, static_cast<uint16_t>(ApcfFeatureSelection::TRANSPORT_DISCOVERY_DATA), 0, 0,
                    129, DeliveryMode::IMMEDIATE, 0, 0, 0, 0, 0, &spaces),
            ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE);

  // Invalid filter_logic_type (> 0x01).
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(0, 0, 0, 2, 129, DeliveryMode::IMMEDIATE, 0, 0,
                                                     0, 0, 0, &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);

  // Batched delivery mode is unsupported (total_scan_results_storage = 0).
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(0, 0, 0, 0, 129, DeliveryMode::BATCHED, 0, 0,
                                                     0, 0, 0, &spaces),
            ErrorCode::UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE);

  // ONFOUND requires non-zero tracking entries within total tracking capacity.
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(0, 0, 0, 0, 129, DeliveryMode::ONFOUND, 1000,
                                                     1, 129, 10000, 0, &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(0, 0, 0, 0, 129, DeliveryMode::ONFOUND, 1000,
                                                     1, 129, 10000, 5, &spaces),
            ErrorCode::MEMORY_CAPACITY_EXCEEDED);

  ASSERT_EQ(controller_.LeApcfAddFilteringParameters(0, 0, 0, 0, 129, DeliveryMode::ONFOUND, 1000,
                                                     1, 129, 10000, 3, &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(1, 0, 0, 0, 129, DeliveryMode::ONFOUND, 1000,
                                                     1, 129, 10000, 2, &spaces),
            ErrorCode::MEMORY_CAPACITY_EXCEEDED);
  EXPECT_EQ(controller_.LeApcfAddFilteringParameters(1, 0, 0, 0, 129, DeliveryMode::ONFOUND, 1000,
                                                     1, 129, 10000, 1, &spaces),
            ErrorCode::SUCCESS);
}

TEST_F(LeApcfTest, BroadcasterAddressValidation) {
  uint8_t spaces = 0;
  AddFilter(0);

  // Invalid application address type (> 0x02).
  auto invalid_address_type = static_cast<ApcfApplicationAddressType>(0x03);
  EXPECT_EQ(controller_.LeApcfBroadcasterAddress(ApcfAction::ADD, 0, Address(),
                                                 invalid_address_type, &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(controller_.LeApcfBroadcasterAddress(ApcfAction::DELETE, 0, Address(),
                                                 invalid_address_type, &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(spaces, 16u);

  // Unknown filter_index.
  EXPECT_EQ(controller_.LeApcfBroadcasterAddress(ApcfAction::ADD, 1, Address(),
                                                 ApcfApplicationAddressType::PUBLIC, &spaces),
            ErrorCode::UNKNOWN_CONNECTION);

  for (auto address_type :
       {ApcfApplicationAddressType::PUBLIC, ApcfApplicationAddressType::RANDOM,
        ApcfApplicationAddressType::NOT_APPLICABLE}) {
    EXPECT_EQ(controller_.LeApcfBroadcasterAddress(ApcfAction::ADD, 0, Address(), address_type,
                                                   &spaces),
              ErrorCode::SUCCESS);
  }
  EXPECT_EQ(spaces, 13u);

  ASSERT_EQ(controller_.LeApcfBroadcasterAddress(ApcfAction::DELETE, 0, Address(),
                                                 ApcfApplicationAddressType::RANDOM, &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 14u);

  // The address type is ignored when the action is CLEAR.
  ASSERT_EQ(controller_.LeApcfBroadcasterAddress(ApcfAction::CLEAR, 0, Address(),
                                                 invalid_address_type, &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 16u);
}

TEST_F(LeApcfTest, ServiceUuidValidation) {
  uint8_t spaces = 0;
  AddFilter(0);

  // The payload contains a 16, 32, or 128 bit UUID and a mask of the same size.
  for (size_t size : {0, 2, 3, 6, 16, 33}) {
    EXPECT_EQ(controller_.LeApcfServiceUuid(ApcfAction::ADD, 0, std::vector<uint8_t>(size),
                                            &spaces),
              ErrorCode::INVALID_HCI_COMMAND_PARAMETERS)
            << "size=" << size;
    EXPECT_EQ(controller_.LeApcfServiceUuid(ApcfAction::DELETE, 0, std::vector<uint8_t>(size),
                                            &spaces),
              ErrorCode::INVALID_HCI_COMMAND_PARAMETERS)
            << "size=" << size;
  }
  EXPECT_EQ(spaces, 16u);

  for (size_t size : {4, 8, 32}) {
    EXPECT_EQ(controller_.LeApcfServiceUuid(ApcfAction::ADD, 0, std::vector<uint8_t>(size),
                                            &spaces),
              ErrorCode::SUCCESS)
            << "size=" << size;
  }
  EXPECT_EQ(spaces, 13u);

  ASSERT_EQ(controller_.LeApcfServiceUuid(ApcfAction::DELETE, 0, std::vector<uint8_t>(4), &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 14u);

  // The payload is empty when the action is CLEAR.
  EXPECT_EQ(controller_.LeApcfServiceUuid(ApcfAction::CLEAR, 0, std::vector<uint8_t>(3), &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(spaces, 14u);
  ASSERT_EQ(controller_.LeApcfServiceUuid(ApcfAction::CLEAR, 0, {}, &spaces), ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 16u);
}

TEST_F(LeApcfTest, ServiceSolicitationUuidValidation) {
  uint8_t spaces = 0;
  AddFilter(0);

  for (size_t size : {0, 2, 3, 6, 16, 33}) {
    EXPECT_EQ(controller_.LeApcfServiceSolicitationUuid(ApcfAction::ADD, 0,
                                                        std::vector<uint8_t>(size), &spaces),
              ErrorCode::INVALID_HCI_COMMAND_PARAMETERS)
            << "size=" << size;
  }

  for (size_t size : {4, 8, 32}) {
    EXPECT_EQ(controller_.LeApcfServiceSolicitationUuid(ApcfAction::ADD, 0,
                                                        std::vector<uint8_t>(size), &spaces),
              ErrorCode::SUCCESS)
            << "size=" << size;
  }
  EXPECT_EQ(spaces, 13u);

  // The payload is empty when the action is CLEAR.
  EXPECT_EQ(controller_.LeApcfServiceSolicitationUuid(ApcfAction::CLEAR, 0,
                                                      std::vector<uint8_t>(3), &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(spaces, 13u);
  ASSERT_EQ(controller_.LeApcfServiceSolicitationUuid(ApcfAction::CLEAR, 0, {}, &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 16u);
}

TEST_F(LeApcfTest, LocalNameValidation) {
  uint8_t spaces = 0;
  AddFilter(0);

  // The local name is not empty and at most 29 octets long.
  EXPECT_EQ(controller_.LeApcfLocalName(ApcfAction::ADD, 0, {}, &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(controller_.LeApcfLocalName(ApcfAction::ADD, 0, std::vector<uint8_t>(30, 'a'),
                                        &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(controller_.LeApcfLocalName(ApcfAction::DELETE, 0, {}, &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(spaces, 16u);

  ASSERT_EQ(controller_.LeApcfLocalName(ApcfAction::ADD, 0, std::vector<uint8_t>(1, 'a'), &spaces),
            ErrorCode::SUCCESS);
  ASSERT_EQ(controller_.LeApcfLocalName(ApcfAction::ADD, 0, std::vector<uint8_t>(29, 'a'),
                                        &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 14u);

  // The payload is empty when the action is CLEAR.
  EXPECT_EQ(controller_.LeApcfLocalName(ApcfAction::CLEAR, 0, std::vector<uint8_t>(30, 'a'),
                                        &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(spaces, 14u);
  ASSERT_EQ(controller_.LeApcfLocalName(ApcfAction::CLEAR, 0, {}, &spaces), ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 16u);
}

TEST_F(LeApcfTest, ManufacturerDataValidation) {
  uint8_t spaces = 0;
  AddFilter(0);

  // The payload contains at least the company identifier and its mask,
  // and the data and the mask have the same size.
  for (size_t size : {0, 2, 3, 5}) {
    EXPECT_EQ(controller_.LeApcfManufacturerData(ApcfAction::ADD, 0, std::vector<uint8_t>(size),
                                                 &spaces),
              ErrorCode::INVALID_HCI_COMMAND_PARAMETERS)
            << "size=" << size;
  }
  EXPECT_EQ(spaces, 16u);

  for (size_t size : {4, 6}) {
    EXPECT_EQ(controller_.LeApcfManufacturerData(ApcfAction::ADD, 0, std::vector<uint8_t>(size),
                                                 &spaces),
              ErrorCode::SUCCESS)
            << "size=" << size;
  }
  EXPECT_EQ(spaces, 14u);

  // The payload is empty when the action is CLEAR.
  EXPECT_EQ(controller_.LeApcfManufacturerData(ApcfAction::CLEAR, 0, std::vector<uint8_t>(3),
                                               &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(spaces, 14u);
  ASSERT_EQ(controller_.LeApcfManufacturerData(ApcfAction::CLEAR, 0, {}, &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 16u);
}

TEST_F(LeApcfTest, ServiceDataValidation) {
  uint8_t spaces = 0;
  AddFilter(0);

  // The data and the mask have the same size.
  for (size_t size : {1, 3}) {
    EXPECT_EQ(controller_.LeApcfServiceData(ApcfAction::ADD, 0, std::vector<uint8_t>(size),
                                            &spaces),
              ErrorCode::INVALID_HCI_COMMAND_PARAMETERS)
            << "size=" << size;
  }
  EXPECT_EQ(spaces, 16u);

  // The service data may be empty.
  for (size_t size : {0, 4}) {
    EXPECT_EQ(controller_.LeApcfServiceData(ApcfAction::ADD, 0, std::vector<uint8_t>(size),
                                            &spaces),
              ErrorCode::SUCCESS)
            << "size=" << size;
  }
  EXPECT_EQ(spaces, 14u);

  // The payload is empty when the action is CLEAR.
  EXPECT_EQ(controller_.LeApcfServiceData(ApcfAction::CLEAR, 0, std::vector<uint8_t>(3), &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(spaces, 14u);
  ASSERT_EQ(controller_.LeApcfServiceData(ApcfAction::CLEAR, 0, {}, &spaces), ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 16u);
}

TEST_F(LeApcfTest, AdTypeFilterValidation) {
  uint8_t spaces = 0;
  AddFilter(0);

  // The AD data mask has the same size as the AD data.
  EXPECT_EQ(controller_.LeApcfAdTypeFilter(ApcfAction::ADD, 0, 0x16, {0x01, 0x02}, {0xff},
                                           &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(controller_.LeApcfAdTypeFilter(ApcfAction::DELETE, 0, 0x16, {0x01}, {0xff, 0xff},
                                           &spaces),
            ErrorCode::INVALID_HCI_COMMAND_PARAMETERS);
  EXPECT_EQ(spaces, 16u);

  ASSERT_EQ(controller_.LeApcfAdTypeFilter(ApcfAction::ADD, 0, 0x16, {0x01, 0x02}, {0xff, 0xff},
                                           &spaces),
            ErrorCode::SUCCESS);
  ASSERT_EQ(controller_.LeApcfAdTypeFilter(ApcfAction::ADD, 0, 0x16, {}, {}, &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 14u);

  ASSERT_EQ(controller_.LeApcfAdTypeFilter(ApcfAction::CLEAR, 0, 0x16, {}, {}, &spaces),
            ErrorCode::SUCCESS);
  EXPECT_EQ(spaces, 16u);
}

}  // namespace rootcanal
