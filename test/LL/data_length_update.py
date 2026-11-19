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

    CENTRAL_PEER_ADDRESS = Address("11:22:33:44:55:66")
    UNKNOWN_LE_HANDLE = 0x2FF
    SUPPORTED_MAX_OCTETS = 251
    SUPPORTED_MAX_TIME_UNCODED = 2120
    SUPPORTED_MAX_TIME_CODED = 17040
    MIN_OCTETS = 27
    MIN_TIME = 328
    # Bit 6 (0-indexed) corresponds to SubeventCode.LE_DATA_LENGTH_CHANGE (0x07).
    LE_DATA_LENGTH_CHANGE_MASK = 1 << (hci.SubeventCode.LE_DATA_LENGTH_CHANGE - 1)

    HOST_TX_OCTETS = 100
    HOST_TX_TIME = 1000
    REDUCED_OCTETS = 100
    REDUCED_TIME = 1000
    SUB_MIN_OCTETS = 10
    SUB_MIN_TIME = 100

    async def asyncSetUp(self):
        await super().asyncSetUp()
        if not (
            self.controller.le_features.mask
            & hci.LLFeaturesBits.LE_DATA_PACKET_LENGTH_EXTENSION
        ):
            self.skipTest("LE Data Packet Length Extension not supported")

    @property
    def supported_max_time(self) -> int:
        coded = (
            self.controller.le_features.mask & hci.LLFeaturesBits.LE_CODED_PHY
        ) != 0
        return (
            self.SUPPORTED_MAX_TIME_CODED if coded else self.SUPPORTED_MAX_TIME_UNCODED
        )

    # Verify LE Read Maximum Data Length reports the controller's supported bounds.
    async def test_le_read_maximum_data_length(self):
        self.controller.send_cmd(hci.LeReadMaximumDataLength())
        await self.expect_evt(
            hci.LeReadMaximumDataLengthComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
                le_maximum_data_length=hci.LeMaximumDataLength(
                    supported_max_tx_octets=self.SUPPORTED_MAX_OCTETS,
                    supported_max_tx_time=self.supported_max_time,
                    supported_max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                    supported_max_rx_time=self.supported_max_time,
                ),
            )
        )

    # Verify LE Set Data Length rejects unknown handles with 0x02 before range checks.
    async def test_unknown_connection_handle(self):
        for tx_octets, tx_time in [
            (self.HOST_TX_OCTETS, self.HOST_TX_TIME),
            (0, 0),
        ]:
            with self.subTest(tx_octets=tx_octets, tx_time=tx_time):
                self.controller.send_cmd(
                    hci.LeSetDataLength(
                        connection_handle=self.UNKNOWN_LE_HANDLE,
                        tx_octets=tx_octets,
                        tx_time=tx_time,
                    )
                )
                await self.expect_evt(
                    hci.LeSetDataLengthComplete(
                        status=ErrorCode.UNKNOWN_CONNECTION,
                        num_hci_command_packets=1,
                        connection_handle=self.UNKNOWN_LE_HANDLE,
                    )
                )

    # Verify LE Set Data Length rejects out-of-range TX_Octets and TX_Time.
    async def test_invalid_parameters(self):
        controller = self.controller
        acl_handle = await self.establish_le_connection_central(
            self.CENTRAL_PEER_ADDRESS
        )

        for tx_octets, tx_time in [
            (self.MIN_OCTETS - 1, self.MIN_TIME),
            (self.SUPPORTED_MAX_OCTETS + 1, self.MIN_TIME),
            (self.MIN_OCTETS, self.MIN_TIME - 1),
            (self.MIN_OCTETS, self.SUPPORTED_MAX_TIME_CODED + 1),
        ]:
            with self.subTest(tx_octets=tx_octets, tx_time=tx_time):
                controller.send_cmd(
                    hci.LeSetDataLength(
                        connection_handle=acl_handle,
                        tx_octets=tx_octets,
                        tx_time=tx_time,
                    )
                )
                await self.expect_evt(
                    hci.LeSetDataLengthComplete(
                        status=ErrorCode.INVALID_HCI_COMMAND_PARAMETERS,
                        num_hci_command_packets=1,
                        connection_handle=acl_handle,
                    )
                )

    # Verify shrinking TX limits after raising effective parameters updates TX only.
    async def test_follow_up_host_shrink(self):
        controller = self.controller
        acl_handle = await self.establish_le_connection_central(
            self.CENTRAL_PEER_ADDRESS
        )

        controller.send_cmd(
            hci.LeSetDataLength(
                connection_handle=acl_handle,
                tx_octets=self.SUPPORTED_MAX_OCTETS,
                tx_time=self.supported_max_time,
            )
        )
        await self.expect_evt(
            hci.LeSetDataLengthComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
                connection_handle=acl_handle,
            )
        )
        await self.expect_llcp(
            source_address=controller.address,
            destination_address=self.CENTRAL_PEER_ADDRESS,
            expected_pdu=llcp.LengthReq(
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
                max_tx_octets=self.SUPPORTED_MAX_OCTETS,
                max_tx_time=self.supported_max_time,
            ),
        )
        controller.send_llcp(
            source_address=self.CENTRAL_PEER_ADDRESS,
            destination_address=controller.address,
            pdu=llcp.LengthRsp(
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
                max_tx_octets=self.SUPPORTED_MAX_OCTETS,
                max_tx_time=self.supported_max_time,
            ),
        )
        await self.expect_evt(
            hci.LeDataLengthChange(
                connection_handle=acl_handle,
                max_tx_octets=self.SUPPORTED_MAX_OCTETS,
                max_tx_time=self.supported_max_time,
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
            )
        )

        controller.send_cmd(
            hci.LeSetDataLength(
                connection_handle=acl_handle,
                tx_octets=self.HOST_TX_OCTETS,
                tx_time=self.HOST_TX_TIME,
            )
        )
        await self.expect_evt(
            hci.LeSetDataLengthComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
                connection_handle=acl_handle,
            )
        )
        await self.expect_llcp(
            source_address=controller.address,
            destination_address=self.CENTRAL_PEER_ADDRESS,
            expected_pdu=llcp.LengthReq(
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
                max_tx_octets=self.HOST_TX_OCTETS,
                max_tx_time=self.HOST_TX_TIME,
            ),
        )
        controller.send_llcp(
            source_address=self.CENTRAL_PEER_ADDRESS,
            destination_address=controller.address,
            pdu=llcp.LengthRsp(
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
                max_tx_octets=self.SUPPORTED_MAX_OCTETS,
                max_tx_time=self.supported_max_time,
            ),
        )
        await self.expect_evt(
            hci.LeDataLengthChange(
                connection_handle=acl_handle,
                max_tx_octets=self.HOST_TX_OCTETS,
                max_tx_time=self.HOST_TX_TIME,
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
            )
        )

    # Verify repeated identical effective values do not emit duplicate events.
    async def test_idempotent_exchange_suppresses_duplicate_event(self):
        controller = self.controller
        acl_handle = await self.establish_le_connection_central(
            self.CENTRAL_PEER_ADDRESS
        )

        for _ in range(2):
            controller.send_llcp(
                source_address=self.CENTRAL_PEER_ADDRESS,
                destination_address=controller.address,
                pdu=llcp.LengthReq(
                    max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                    max_rx_time=self.supported_max_time,
                    max_tx_octets=self.SUPPORTED_MAX_OCTETS,
                    max_tx_time=self.supported_max_time,
                ),
            )
            await self.expect_llcp(
                source_address=controller.address,
                destination_address=self.CENTRAL_PEER_ADDRESS,
                expected_pdu=llcp.LengthRsp(
                    max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                    max_rx_time=self.supported_max_time,
                    max_tx_octets=self.MIN_OCTETS,
                    max_tx_time=self.MIN_TIME,
                ),
            )
        await self.expect_evt(
            hci.LeDataLengthChange(
                connection_handle=acl_handle,
                max_tx_octets=self.MIN_OCTETS,
                max_tx_time=self.MIN_TIME,
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
            )
        )

        # Reducing to 100/1000 emits once; repeating suppresses duplicate event.
        for _ in range(2):
            controller.send_llcp(
                source_address=self.CENTRAL_PEER_ADDRESS,
                destination_address=controller.address,
                pdu=llcp.LengthReq(
                    max_rx_octets=self.REDUCED_OCTETS,
                    max_rx_time=self.REDUCED_TIME,
                    max_tx_octets=self.REDUCED_OCTETS,
                    max_tx_time=self.REDUCED_TIME,
                ),
            )
            await self.expect_llcp(
                source_address=controller.address,
                destination_address=self.CENTRAL_PEER_ADDRESS,
                expected_pdu=llcp.LengthRsp(
                    max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                    max_rx_time=self.supported_max_time,
                    max_tx_octets=self.MIN_OCTETS,
                    max_tx_time=self.MIN_TIME,
                ),
            )
        await self.expect_evt(
            hci.LeDataLengthChange(
                connection_handle=acl_handle,
                max_tx_octets=self.MIN_OCTETS,
                max_tx_time=self.MIN_TIME,
                max_rx_octets=self.REDUCED_OCTETS,
                max_rx_time=self.REDUCED_TIME,
            )
        )

        # Confirm no duplicate LE Data Length Change event is queued.
        controller.send_cmd(hci.LeReadSuggestedDefaultDataLength())
        await self.expect_evt(
            hci.LeReadSuggestedDefaultDataLengthComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
                tx_octets=self.MIN_OCTETS,
                tx_time=self.MIN_TIME,
            )
        )

    # Verify sub-minimum peer values are clamped to 27 octets and 328 us.
    async def test_clamps_sub_minimum_peer_values(self):
        controller = self.controller
        acl_handle = await self.establish_le_connection_central(
            self.CENTRAL_PEER_ADDRESS
        )

        controller.send_llcp(
            source_address=self.CENTRAL_PEER_ADDRESS,
            destination_address=controller.address,
            pdu=llcp.LengthReq(
                max_rx_octets=self.REDUCED_OCTETS,
                max_rx_time=self.REDUCED_TIME,
                max_tx_octets=self.REDUCED_OCTETS,
                max_tx_time=self.REDUCED_TIME,
            ),
        )
        await self.expect_llcp(
            source_address=controller.address,
            destination_address=self.CENTRAL_PEER_ADDRESS,
            expected_pdu=llcp.LengthRsp(
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
                max_tx_octets=self.MIN_OCTETS,
                max_tx_time=self.MIN_TIME,
            ),
        )
        await self.expect_evt(
            hci.LeDataLengthChange(
                connection_handle=acl_handle,
                max_tx_octets=self.MIN_OCTETS,
                max_tx_time=self.MIN_TIME,
                max_rx_octets=self.REDUCED_OCTETS,
                max_rx_time=self.REDUCED_TIME,
            )
        )

        controller.send_llcp(
            source_address=self.CENTRAL_PEER_ADDRESS,
            destination_address=controller.address,
            pdu=llcp.LengthReq(
                max_rx_octets=self.SUB_MIN_OCTETS,
                max_rx_time=self.SUB_MIN_TIME,
                max_tx_octets=self.SUB_MIN_OCTETS,
                max_tx_time=self.SUB_MIN_TIME,
            ),
        )
        await self.expect_llcp(
            source_address=controller.address,
            destination_address=self.CENTRAL_PEER_ADDRESS,
            expected_pdu=llcp.LengthRsp(
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
                max_tx_octets=self.MIN_OCTETS,
                max_tx_time=self.MIN_TIME,
            ),
        )
        await self.expect_evt(
            hci.LeDataLengthChange(
                connection_handle=acl_handle,
                max_tx_octets=self.MIN_OCTETS,
                max_tx_time=self.MIN_TIME,
                max_rx_octets=self.MIN_OCTETS,
                max_rx_time=self.MIN_TIME,
            )
        )

    # Verify masking LE Data Length Change suppresses the HCI event.
    async def test_le_event_mask_suppresses_data_length_change(self):
        controller = self.controller
        await self.establish_le_connection_central(self.CENTRAL_PEER_ADDRESS)

        controller.send_cmd(
            hci.LeSetEventMask(
                le_event_mask=0xFFFFFFFFFFFFFFFF & ~self.LE_DATA_LENGTH_CHANGE_MASK
            )
        )
        await self.expect_evt(
            hci.LeSetEventMaskComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
            )
        )

        controller.send_llcp(
            source_address=self.CENTRAL_PEER_ADDRESS,
            destination_address=controller.address,
            pdu=llcp.LengthReq(
                max_rx_octets=self.REDUCED_OCTETS,
                max_rx_time=self.REDUCED_TIME,
                max_tx_octets=self.REDUCED_OCTETS,
                max_tx_time=self.REDUCED_TIME,
            ),
        )
        await self.expect_llcp(
            source_address=controller.address,
            destination_address=self.CENTRAL_PEER_ADDRESS,
            expected_pdu=llcp.LengthRsp(
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
                max_tx_octets=self.MIN_OCTETS,
                max_tx_time=self.MIN_TIME,
            ),
        )

        # Confirm no LE Data Length Change event was queued ahead of the next command.
        controller.send_cmd(hci.LeReadSuggestedDefaultDataLength())
        await self.expect_evt(
            hci.LeReadSuggestedDefaultDataLengthComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
                tx_octets=self.MIN_OCTETS,
                tx_time=self.MIN_TIME,
            )
        )

    # Verify Suggested Default Data Length seeds connInitialMaxTx* for new links.
    async def test_suggested_default_data_length(self):
        controller = self.controller

        # 1. Default values after reset are 27 octets / 328 us.
        controller.send_cmd(hci.LeReadSuggestedDefaultDataLength())
        await self.expect_evt(
            hci.LeReadSuggestedDefaultDataLengthComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
                tx_octets=self.MIN_OCTETS,
                tx_time=self.MIN_TIME,
            )
        )

        # 2. Out-of-range values are rejected with Invalid HCI Command Parameters.
        for tx_octets, tx_time in [
            (self.MIN_OCTETS - 1, self.MIN_TIME),
            (self.SUPPORTED_MAX_OCTETS + 1, self.MIN_TIME),
            (self.MIN_OCTETS, self.MIN_TIME - 1),
            (self.MIN_OCTETS, self.SUPPORTED_MAX_TIME_CODED + 1),
        ]:
            with self.subTest(tx_octets=tx_octets, tx_time=tx_time):
                controller.send_cmd(
                    hci.LeWriteSuggestedDefaultDataLength(
                        tx_octets=tx_octets,
                        tx_time=tx_time,
                    )
                )
                await self.expect_evt(
                    hci.LeWriteSuggestedDefaultDataLengthComplete(
                        status=ErrorCode.INVALID_HCI_COMMAND_PARAMETERS,
                        num_hci_command_packets=1,
                    )
                )

        # 3. Valid suggested defaults are stored and read back.
        controller.send_cmd(
            hci.LeWriteSuggestedDefaultDataLength(
                tx_octets=self.SUPPORTED_MAX_OCTETS,
                tx_time=self.SUPPORTED_MAX_TIME_UNCODED,
            )
        )
        await self.expect_evt(
            hci.LeWriteSuggestedDefaultDataLengthComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
            )
        )
        controller.send_cmd(hci.LeReadSuggestedDefaultDataLength())
        await self.expect_evt(
            hci.LeReadSuggestedDefaultDataLengthComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
                tx_octets=self.SUPPORTED_MAX_OCTETS,
                tx_time=self.SUPPORTED_MAX_TIME_UNCODED,
            )
        )

        # 4. New connections inherit connInitialMaxTx* from suggested defaults.
        acl_handle = await self.establish_le_connection_central(
            self.CENTRAL_PEER_ADDRESS
        )
        controller.send_llcp(
            source_address=self.CENTRAL_PEER_ADDRESS,
            destination_address=controller.address,
            pdu=llcp.LengthReq(
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.SUPPORTED_MAX_TIME_UNCODED,
                max_tx_octets=self.SUPPORTED_MAX_OCTETS,
                max_tx_time=self.SUPPORTED_MAX_TIME_UNCODED,
            ),
        )
        await self.expect_llcp(
            source_address=controller.address,
            destination_address=self.CENTRAL_PEER_ADDRESS,
            expected_pdu=llcp.LengthRsp(
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.supported_max_time,
                max_tx_octets=self.SUPPORTED_MAX_OCTETS,
                max_tx_time=self.SUPPORTED_MAX_TIME_UNCODED,
            ),
        )
        await self.expect_evt(
            hci.LeDataLengthChange(
                connection_handle=acl_handle,
                max_tx_octets=self.SUPPORTED_MAX_OCTETS,
                max_tx_time=self.SUPPORTED_MAX_TIME_UNCODED,
                max_rx_octets=self.SUPPORTED_MAX_OCTETS,
                max_rx_time=self.SUPPORTED_MAX_TIME_UNCODED,
            )
        )
