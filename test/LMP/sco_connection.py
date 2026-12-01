# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from rootcanal.bluetooth import Address
from rootcanal.controller import Phy
from rootcanal.packets import hci
from rootcanal.packets import ll
from rootcanal.packets.hci import ErrorCode
from test.controller_test import ControllerTest

NO_EDR_ESCO = (
    hci.SynchronousPacketTypeBits.NO_2_EV3_ALLOWED
    | hci.SynchronousPacketTypeBits.NO_3_EV3_ALLOWED
    | hci.SynchronousPacketTypeBits.NO_2_EV5_ALLOWED
    | hci.SynchronousPacketTypeBits.NO_3_EV5_ALLOWED
)

SCO_PACKET_TYPES = (
    hci.SynchronousPacketTypeBits.HV1_ALLOWED
    | hci.SynchronousPacketTypeBits.HV2_ALLOWED
    | hci.SynchronousPacketTypeBits.HV3_ALLOWED
    | NO_EDR_ESCO
)

ESCO_AND_SCO_PACKET_TYPES = (
    hci.SynchronousPacketTypeBits.HV1_ALLOWED
    | hci.SynchronousPacketTypeBits.HV2_ALLOWED
    | hci.SynchronousPacketTypeBits.HV3_ALLOWED
    | hci.SynchronousPacketTypeBits.EV3_ALLOWED
    | NO_EDR_ESCO
)


class Test(ControllerTest):
    """SCO and eSCO parameter negotiation tests for the BR/EDR controller.

    Verify that initiating or accepting a synchronous connection request
    negotiates SCO or eSCO link parameters appropriately, including falling
    back to SCO when the responder restricts packet types to SCO-only
    (HV1/HV2/HV3) with NO_RETRANSMISSION or DO_NOT_CARE retransmission effort.
    """

    peer_address = Address("11:22:33:44:55:66")

    # When the peer initiates a synchronous connection offering both eSCO and
    # SCO packet types (with OPTIMIZED_FOR_POWER retransmission effort) and the
    # local Host accepts with SCO-only packet types and NO_RETRANSMISSION, the
    # controller negotiates a SCO link with no retransmission.
    async def test_accept_esco_request_with_sco_parameters_no_retransmission(
        self,
    ):
        controller = self.controller
        peer_address = self.peer_address
        await self.establish_acl_connection_peripheral(peer_address)

        controller.send_ll(
            ll.ScoConnectionRequest(
                source_address=peer_address,
                destination_address=controller.address,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0x0007,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.OPTIMIZED_FOR_POWER,
                packet_type=ESCO_AND_SCO_PACKET_TYPES,
                class_of_device=0,
            ),
            phy=Phy.BrEdr,
        )

        await self.expect_evt(
            hci.ConnectionRequest(
                bd_addr=peer_address,
                class_of_device=0,
                link_type=hci.ConnectionRequestLinkType.ESCO,
            )
        )

        controller.send_cmd(
            hci.AcceptSynchronousConnection(
                bd_addr=peer_address,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0xFFFF,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.NO_RETRANSMISSION,
                packet_type=SCO_PACKET_TYPES,
            )
        )

        await self.expect_evt(
            hci.AcceptSynchronousConnectionStatus(
                status=ErrorCode.SUCCESS, num_hci_command_packets=1
            )
        )

        await self.expect_ll(
            ll.ScoConnectionResponse(
                source_address=controller.address,
                destination_address=peer_address,
                status=ErrorCode.SUCCESS,
                transmission_interval=6,
                retransmission_window=0,
                rx_packet_length=30,
                tx_packet_length=30,
                air_mode=hci.ScoAirMode.CVSD,
                extended=0,
            )
        )

        await self.expect_evt(
            hci.SynchronousConnectionComplete(
                status=ErrorCode.SUCCESS,
                connection_handle=self.Any,
                bd_addr=peer_address,
                link_type=hci.ScoLinkType.SCO,
                transmission_interval_slots=0,
                retransmission_window_slots=0,
                rx_packet_length=0,
                tx_packet_length=0,
                air_mode=hci.ScoAirMode.CVSD,
            )
        )

    # When the peer initiates a synchronous connection offering both eSCO and
    # SCO packet types (with OPTIMIZED_FOR_POWER retransmission effort) and the
    # local Host accepts with SCO-only packet types and DO_NOT_CARE
    # retransmission effort, the controller falls back to NO_RETRANSMISSION and
    # negotiates a SCO link.
    async def test_accept_esco_request_with_sco_parameters_do_not_care(self):
        controller = self.controller
        peer_address = self.peer_address
        await self.establish_acl_connection_peripheral(peer_address)

        controller.send_ll(
            ll.ScoConnectionRequest(
                source_address=peer_address,
                destination_address=controller.address,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0x0007,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.OPTIMIZED_FOR_POWER,
                packet_type=ESCO_AND_SCO_PACKET_TYPES,
                class_of_device=0,
            ),
            phy=Phy.BrEdr,
        )

        await self.expect_evt(
            hci.ConnectionRequest(
                bd_addr=peer_address,
                class_of_device=0,
                link_type=hci.ConnectionRequestLinkType.ESCO,
            )
        )

        controller.send_cmd(
            hci.AcceptSynchronousConnection(
                bd_addr=peer_address,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0xFFFF,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.DO_NOT_CARE,
                packet_type=SCO_PACKET_TYPES,
            )
        )

        await self.expect_evt(
            hci.AcceptSynchronousConnectionStatus(
                status=ErrorCode.SUCCESS, num_hci_command_packets=1
            )
        )

        await self.expect_ll(
            ll.ScoConnectionResponse(
                source_address=controller.address,
                destination_address=peer_address,
                status=ErrorCode.SUCCESS,
                transmission_interval=6,
                retransmission_window=0,
                rx_packet_length=30,
                tx_packet_length=30,
                air_mode=hci.ScoAirMode.CVSD,
                extended=0,
            )
        )

        await self.expect_evt(
            hci.SynchronousConnectionComplete(
                status=ErrorCode.SUCCESS,
                connection_handle=self.Any,
                bd_addr=peer_address,
                link_type=hci.ScoLinkType.SCO,
                transmission_interval_slots=0,
                retransmission_window_slots=0,
                rx_packet_length=0,
                tx_packet_length=0,
                air_mode=hci.ScoAirMode.CVSD,
            )
        )

    # When the peer initiates a SCO-only connection request and the local Host
    # accepts with general eSCO + SCO packet types and OPTIMIZED_FOR_POWER
    # retransmission effort, the controller negotiates a SCO link with no
    # retransmission.
    async def test_accept_sco_request_with_esco_parameters(self):
        controller = self.controller
        peer_address = self.peer_address
        await self.establish_acl_connection_peripheral(peer_address)

        controller.send_ll(
            ll.ScoConnectionRequest(
                source_address=peer_address,
                destination_address=controller.address,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0xFFFF,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.NO_RETRANSMISSION,
                packet_type=SCO_PACKET_TYPES,
                class_of_device=0,
            ),
            phy=Phy.BrEdr,
        )

        await self.expect_evt(
            hci.ConnectionRequest(
                bd_addr=peer_address,
                class_of_device=0,
                link_type=hci.ConnectionRequestLinkType.SCO,
            )
        )

        controller.send_cmd(
            hci.AcceptSynchronousConnection(
                bd_addr=peer_address,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0x000A,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.OPTIMIZED_FOR_POWER,
                packet_type=ESCO_AND_SCO_PACKET_TYPES,
            )
        )

        await self.expect_evt(
            hci.AcceptSynchronousConnectionStatus(
                status=ErrorCode.SUCCESS, num_hci_command_packets=1
            )
        )

        await self.expect_ll(
            ll.ScoConnectionResponse(
                source_address=controller.address,
                destination_address=peer_address,
                status=ErrorCode.SUCCESS,
                transmission_interval=6,
                retransmission_window=0,
                rx_packet_length=30,
                tx_packet_length=30,
                air_mode=hci.ScoAirMode.CVSD,
                extended=0,
            )
        )

        await self.expect_evt(
            hci.SynchronousConnectionComplete(
                status=ErrorCode.SUCCESS,
                connection_handle=self.Any,
                bd_addr=peer_address,
                link_type=hci.ScoLinkType.SCO,
                transmission_interval_slots=0,
                retransmission_window_slots=0,
                rx_packet_length=0,
                tx_packet_length=0,
                air_mode=hci.ScoAirMode.CVSD,
            )
        )

    # When the local Host initiates a synchronous connection offering both
    # eSCO and SCO packet types (with OPTIMIZED_FOR_POWER retransmission effort)
    # and the peer responds with a negotiated SCO link (extended=0), the
    # controller completes the connection as a SCO link.
    async def test_initiate_esco_request_fallback_to_sco(self):
        controller = self.controller
        peer_address = self.peer_address
        acl_connection_handle = await self.establish_acl_connection_peripheral(peer_address)

        controller.send_cmd(
            hci.SetupSynchronousConnection(
                connection_handle=acl_connection_handle,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0x0007,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.OPTIMIZED_FOR_POWER,
                packet_type=ESCO_AND_SCO_PACKET_TYPES,
            )
        )

        await self.expect_evt(
            hci.SetupSynchronousConnectionStatus(
                status=ErrorCode.SUCCESS, num_hci_command_packets=1
            )
        )

        await self.expect_ll(
            ll.ScoConnectionRequest(
                source_address=controller.address,
                destination_address=peer_address,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0x0007,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.OPTIMIZED_FOR_POWER,
                packet_type=ESCO_AND_SCO_PACKET_TYPES,
                class_of_device=0,
            )
        )

        controller.send_ll(
            ll.ScoConnectionResponse(
                source_address=peer_address,
                destination_address=controller.address,
                status=ErrorCode.SUCCESS,
                transmission_interval=6,
                retransmission_window=0,
                rx_packet_length=30,
                tx_packet_length=30,
                air_mode=hci.ScoAirMode.CVSD,
                extended=0,
            ),
            phy=Phy.BrEdr,
        )

        await self.expect_evt(
            hci.SynchronousConnectionComplete(
                status=ErrorCode.SUCCESS,
                connection_handle=self.Any,
                bd_addr=peer_address,
                link_type=hci.ScoLinkType.SCO,
                transmission_interval_slots=0,
                retransmission_window_slots=0,
                rx_packet_length=0,
                tx_packet_length=0,
                air_mode=hci.ScoAirMode.CVSD,
            )
        )
