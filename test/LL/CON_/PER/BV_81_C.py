# Copyright 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from rootcanal.bluetooth import Address
from rootcanal.packets import hci, llcp
from rootcanal.packets.hci import ErrorCode
from test.controller_test import ControllerTest


class Test(ControllerTest):

    # LL/CON/PER/BV-81-C [Peripheral Data Length Update – Initiating; LE 2M PHY]
    async def test(self):
        if not (
            self.controller.le_features.mask
            & hci.LLFeaturesBits.LE_DATA_PACKET_LENGTH_EXTENSION
        ):
            self.skipTest("LE Data Packet Length Extension not supported")
        if not (self.controller.le_features.mask & hci.LLFeaturesBits.LE_2M_PHY):
            self.skipTest("LE 2M PHY not supported")

        controller = self.controller
        peer_address = Address("22:33:44:55:66:77")
        supported_max_time = (
            17040
            if (controller.le_features.mask & hci.LLFeaturesBits.LE_CODED_PHY) != 0
            else 2120
        )

        # Prelude: Establish an ACL connection as Peripheral and switch to LE 2M PHY.
        acl_connection_handle = await self.establish_le_connection_peripheral(
            peer_address
        )
        await self.le_set_phy(
            acl_connection_handle, peer_address, hci.Role.PERIPHERAL, hci.PhyType.LE_2M
        )

        # 1. Upper Tester sends HCI_LE_Set_Data_Length.
        controller.send_cmd(
            hci.LeSetDataLength(
                connection_handle=acl_connection_handle,
                tx_octets=251,
                tx_time=2120,
            )
        )

        await self.expect_evt(
            hci.LeSetDataLengthComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
                connection_handle=acl_connection_handle,
            )
        )

        # 2. Lower Tester receives LL_LENGTH_REQ and replies with LL_LENGTH_RSP.
        await self.expect_llcp(
            source_address=controller.address,
            destination_address=peer_address,
            expected_pdu=llcp.LengthReq(
                max_rx_octets=251,
                max_rx_time=supported_max_time,
                max_tx_octets=251,
                max_tx_time=2120,
            ),
        )

        controller.send_llcp(
            source_address=peer_address,
            destination_address=controller.address,
            pdu=llcp.LengthRsp(
                max_rx_octets=251,
                max_rx_time=2120,
                max_tx_octets=251,
                max_tx_time=2120,
            ),
        )

        # 3. Upper Tester receives HCI_LE_Data_Length_Change.
        await self.expect_evt(
            hci.LeDataLengthChange(
                connection_handle=acl_connection_handle,
                max_tx_octets=251,
                max_tx_time=2120,
                max_rx_octets=251,
                max_rx_time=2120,
            )
        )
