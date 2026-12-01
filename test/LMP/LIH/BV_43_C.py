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


class Test(ControllerTest):

    # LMP/LIH/BV-43-C [Accept HV1 SCO Request]
    #
    # Verify that the IUT can accept a SCO connection request with HV1 packets
    # initiated by the Lower Tester.
    async def test(self):
        # Test parameters.
        controller = self.controller
        peer_address = Address("11:22:33:44:55:66")

        # Initial Condition: an ACL connection has been established,
        # the IUT is the Peripheral.
        await self.establish_acl_connection_peripheral(peer_address)

        hv1_only = (
            hci.SynchronousPacketTypeBits.HV1_ALLOWED
            | hci.SynchronousPacketTypeBits.NO_2_EV3_ALLOWED
            | hci.SynchronousPacketTypeBits.NO_3_EV3_ALLOWED
            | hci.SynchronousPacketTypeBits.NO_2_EV5_ALLOWED
            | hci.SynchronousPacketTypeBits.NO_3_EV5_ALLOWED
        )

        # 1. The Lower Tester sends an LMP_SCO_link_req PDU to the IUT with
        #    HV1 packet type (modeled as ll.ScoConnectionRequest).
        controller.send_ll(
            ll.ScoConnectionRequest(
                source_address=peer_address,
                destination_address=controller.address,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0xFFFF,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.NO_RETRANSMISSION,
                packet_type=hv1_only,
                class_of_device=0,
            ),
            phy=Phy.BrEdr,
        )

        # 2. The IUT sends an HCI_Connection_Request event to the Upper Tester
        #    with Link_Type set to 0x00 (SCO).
        await self.expect_evt(
            hci.ConnectionRequest(
                bd_addr=peer_address,
                class_of_device=0,
                link_type=hci.ConnectionRequestLinkType.SCO,
            )
        )

        # 3. The Upper Tester sends an HCI_Accept_Synchronous_Connection_Request
        #    command to the IUT accepting HV1 packets and receives a successful
        #    HCI_Command_Status event in response.
        controller.send_cmd(
            hci.AcceptSynchronousConnection(
                bd_addr=peer_address,
                transmit_bandwidth=8000,
                receive_bandwidth=8000,
                max_latency=0xFFFF,
                voice_setting=0x0060,
                retransmission_effort=hci.RetransmissionEffort.NO_RETRANSMISSION,
                packet_type=hv1_only,
            )
        )

        await self.expect_evt(
            hci.AcceptSynchronousConnectionStatus(
                status=ErrorCode.SUCCESS, num_hci_command_packets=1
            )
        )

        # 4. The IUT responds to the Lower Tester with an LMP_accepted PDU
        #    (modeled as ll.ScoConnectionResponse with T_SCO=2, packet_length=10).
        await self.expect_ll(
            ll.ScoConnectionResponse(
                source_address=controller.address,
                destination_address=peer_address,
                status=ErrorCode.SUCCESS,
                transmission_interval=2,
                retransmission_window=0,
                rx_packet_length=10,
                tx_packet_length=10,
                air_mode=hci.ScoAirMode.CVSD,
                extended=0,
            )
        )

        # 5. The IUT sends a successful HCI_Synchronous_Connection_Complete
        #    event to the Upper Tester with Link_Type set to 0x00 (SCO).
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
