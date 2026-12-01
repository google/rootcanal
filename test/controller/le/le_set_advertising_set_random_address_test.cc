/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include "model/controller/le_controller.h"
#include "test_helpers.h"

namespace rootcanal {

using namespace bluetooth::hci;

class LeSetAdvertisingSetRandomAddressTest : public ::testing::Test {
public:
  LeSetAdvertisingSetRandomAddressTest() = default;
  ~LeSetAdvertisingSetRandomAddressTest() override = default;

protected:
  void SetUpAdvertisingSet(unsigned properties) {
    ASSERT_EQ(controller_.LeSetExtendedAdvertisingParameters(
                      0, MakeAdvertisingEventProperties(properties), 0x0800, 0x0800, 0x7,
                      OwnAddressType::RANDOM_DEVICE_ADDRESS,
                      PeerAddressType::PUBLIC_DEVICE_OR_IDENTITY_ADDRESS, Address::kEmpty,
                      AdvertisingFilterPolicy::ALL_DEVICES, 0x70, PrimaryPhyType::LE_1M, 0,
                      SecondaryPhyType::LE_2M, 0x0, false),
              ErrorCode::SUCCESS);
    ASSERT_EQ(controller_.LeSetAdvertisingSetRandomAddress(0, Address{1}), ErrorCode::SUCCESS);
  }

  Address address_{0};
  ControllerProperties properties_{};
  LeController controller_{address_, properties_};
};

TEST_F(LeSetAdvertisingSetRandomAddressTest, Success) {
  SetUpAdvertisingSet(CONNECTABLE);
  ASSERT_EQ(controller_.LeSetAdvertisingSetRandomAddress(0, Address{2}), ErrorCode::SUCCESS);
}

TEST_F(LeSetAdvertisingSetRandomAddressTest, UnknownAdvertisingHandle) {
  ASSERT_EQ(controller_.LeSetAdvertisingSetRandomAddress(1, Address{1}),
            ErrorCode::UNKNOWN_ADVERTISING_IDENTIFIER);
}

TEST_F(LeSetAdvertisingSetRandomAddressTest, ConnectableAdvertisingEnabled) {
  SetUpAdvertisingSet(CONNECTABLE);
  ASSERT_EQ(controller_.LeSetExtendedAdvertisingEnable(true, {MakeEnabledSet(0, 0, 0)}),
            ErrorCode::SUCCESS);

  ASSERT_EQ(controller_.LeSetAdvertisingSetRandomAddress(0, Address{2}),
            ErrorCode::COMMAND_DISALLOWED);
}

TEST_F(LeSetAdvertisingSetRandomAddressTest, NonConnectableAdvertisingEnabled) {
  SetUpAdvertisingSet(0);
  ASSERT_EQ(controller_.LeSetExtendedAdvertisingEnable(true, {MakeEnabledSet(0, 0, 0)}),
            ErrorCode::SUCCESS);

  // Only connectable advertising sets can't change their address while enabled.
  ASSERT_EQ(controller_.LeSetAdvertisingSetRandomAddress(0, Address{2}), ErrorCode::SUCCESS);
}

}  // namespace rootcanal
