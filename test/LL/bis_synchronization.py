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

import asyncio
from rootcanal.bluetooth import Address
from rootcanal.controller import generate_rpa
from rootcanal.packets import hci
from rootcanal.packets import ll
from rootcanal.packets.hci import ErrorCode
from test.controller_test import ControllerTest


class Test(ControllerTest):

    Sync_Timeout = 0x0100
    BIG_Sync_Timeout = 0x0100
    BIS_Indices = [1]
    Broadcast_Code = [0x00] * 16
    Encryption = hci.Enable.DISABLED

    Periodic_Sync_Options = hci.PeriodicAdvertisingOptions(
        use_periodic_advertiser_list=False,
        disable_reporting=False,
        enable_duplicate_filtering=False,
    )

    async def enable_extended_scanning(self):
        controller = self.controller
        controller.send_cmd(
            hci.LeSetExtendedScanParameters(
                own_address_type=hci.OwnAddressType.PUBLIC_DEVICE_ADDRESS,
                scanning_filter_policy=hci.LeScanningFilterPolicy.ACCEPT_ALL,
                scanning_phys=0x01,
                scanning_phy_parameters=[
                    hci.ScanningPhyParameters(
                        le_scan_type=hci.LeScanType.ACTIVE,
                        le_scan_interval=0x0010,
                        le_scan_window=0x0010,
                    )
                ],
            )
        )
        await self.expect_cmd_complete(hci.LeSetExtendedScanParametersComplete)

        controller.send_cmd(
            hci.LeSetExtendedScanEnable(
                enable=hci.Enable.ENABLED,
                filter_duplicates=hci.FilterDuplicates.DISABLED,
                duration=0,
                period=0,
            )
        )
        await self.expect_cmd_complete(hci.LeSetExtendedScanEnableComplete)

    async def add_peer_to_resolving_list(self, peer_identity: Address, peer_irk: bytes):
        controller = self.controller
        controller.send_cmd(
            hci.LeAddDeviceToResolvingList(
                peer_identity_address_type=hci.PeerAddressType.PUBLIC_DEVICE_OR_IDENTITY_ADDRESS,
                peer_identity_address=peer_identity,
                peer_irk=peer_irk,
                local_irk=bytes([0xAA] * 16),
            )
        )
        await self.expect_cmd_complete(hci.LeAddDeviceToResolvingListComplete)

        controller.send_cmd(
            hci.LeSetAddressResolutionEnable(
                address_resolution_enable=hci.Enable.ENABLED
            )
        )
        await self.expect_cmd_complete(hci.LeSetAddressResolutionEnableComplete)

    async def establish_periodic_sync(
        self,
        sync_address: Address,
        adv_address: Address,
        sid: int,
        ll_address_type: ll.AddressType = ll.AddressType.PUBLIC,
        sync_timeout: int | None = None,
    ) -> int:
        controller = self.controller
        if sync_timeout is None:
            sync_timeout = self.Sync_Timeout

        controller.send_ll(
            ll.LeExtendedAdvertisingPdu(
                source_address=adv_address,
                advertising_address_type=ll_address_type,
                target_address_type=ll.AddressType.PUBLIC,
                connectable=False,
                scannable=False,
                directed=False,
                sid=sid,
                tx_power=0x7F,
                primary_phy=ll.PhyType.LE_1M,
                secondary_phy=ll.PhyType.LE_1M,
                periodic_advertising_interval=0x0100,
                advertising_data=[],
            )
        )
        await self.expect_evt(hci.LeExtendedAdvertisingReport, timeout=3.0)

        controller.send_cmd(
            hci.LePeriodicAdvertisingCreateSync(
                options=self.Periodic_Sync_Options,
                advertising_sid=sid,
                advertiser_address_type=hci.AdvertiserAddressType.PUBLIC_DEVICE_OR_IDENTITY_ADDRESS,
                advertiser_address=sync_address,
                skip=0,
                sync_timeout=sync_timeout,
                sync_cte_type=0x00,
            )
        )
        await self.expect_evt(
            hci.LePeriodicAdvertisingCreateSyncStatus(
                status=ErrorCode.SUCCESS, num_hci_command_packets=1
            )
        )

        controller.send_ll(
            ll.LePeriodicAdvertisingPdu(
                source_address=adv_address,
                advertising_address_type=ll_address_type,
                sid=sid,
                tx_power=0x7F,
                advertising_interval=0x0100,
                big_info=ll.BigInfo(
                    num_bis=0,
                    nse=0,
                    iso_interval=0,
                    bn=0,
                    pto=0,
                    irc=0,
                    max_pdu=0,
                    sdu_interval=0,
                    max_sdu=0,
                    phy=0,
                    framing=0,
                    encryption=0,
                ),
                advertising_data=[],
            )
        )

        sync_established = await self.expect_evt(
            hci.LePeriodicAdvertisingSyncEstablishedV1
        )
        self.assertEqual(sync_established.status, ErrorCode.SUCCESS)
        return sync_established.sync_handle

    async def send_big_info(
        self,
        adv_address: Address,
        sync_handle: int,
        sid: int,
        ll_address_type: ll.AddressType = ll.AddressType.PUBLIC,
    ):
        self.controller.send_ll(
            ll.LePeriodicAdvertisingPdu(
                source_address=adv_address,
                advertising_address_type=ll_address_type,
                sid=sid,
                tx_power=0x7F,
                advertising_interval=0x0100,
                big_info=ll.BigInfo(
                    num_bis=1,
                    nse=2,
                    iso_interval=0x10,
                    bn=1,
                    pto=0,
                    irc=2,
                    max_pdu=251,
                    sdu_interval=10000,
                    max_sdu=251,
                    phy=1,
                    framing=hci.Enable.DISABLED,
                    encryption=hci.Enable.DISABLED,
                ),
                advertising_data=[],
            )
        )

        periodic_report = hci.LePeriodicAdvertisingReportV1(
            sync_handle=sync_handle,
            tx_power=0x7F,
            rssi=self.Any,
            cte_type=hci.CteType.NO_CONSTANT_TONE_EXTENSION,
            data_status=hci.DataStatus.COMPLETE,
            data=[],
        )
        big_info_report = hci.LeBigInfoAdvertisingReport(
            sync_handle=sync_handle,
            num_bis=1,
            nse=2,
            iso_interval=0x10,
            bn=1,
            pto=0,
            irc=2,
            max_pdu=251,
            sdu_interval=10000,
            max_sdu=251,
            phy=hci.SecondaryPhyType.LE_1M,
            framing=hci.Enable.DISABLED,
            encryption=hci.Enable.DISABLED,
        )

        matched_periodic = False
        matched_big_info = False
        while not (matched_periodic and matched_big_info):
            evt = await self.expect_evt([periodic_report, big_info_report])
            if isinstance(evt, hci.LePeriodicAdvertisingReportV1):
                matched_periodic = True
            elif isinstance(evt, hci.LeBigInfoAdvertisingReport):
                matched_big_info = True

    async def synchronize_pa_and_big(
        self,
        sync_address: Address,
        adv_address: Address,
        big_handle: int,
        sid: int,
        ll_address_type: ll.AddressType = ll.AddressType.PUBLIC,
        sync_timeout: int | None = None,
    ) -> tuple[int, int]:
        controller = self.controller
        sync_handle = await self.establish_periodic_sync(
            sync_address=sync_address,
            adv_address=adv_address,
            sid=sid,
            ll_address_type=ll_address_type,
            sync_timeout=sync_timeout,
        )
        await self.send_big_info(
            adv_address=adv_address,
            sync_handle=sync_handle,
            sid=sid,
            ll_address_type=ll_address_type,
        )

        controller.send_cmd(
            hci.LeBigCreateSync(
                big_handle=big_handle,
                sync_handle=sync_handle,
                encryption=self.Encryption,
                broadcast_code=self.Broadcast_Code,
                mse=0,
                big_sync_timeout=self.BIG_Sync_Timeout,
                bis=self.BIS_Indices,
            )
        )
        await self.expect_evt(
            hci.LeBigCreateSyncStatus(
                status=ErrorCode.SUCCESS, num_hci_command_packets=1
            )
        )

        big_sync_established = await self.expect_evt(
            hci.LeBigSyncEstablished(
                status=ErrorCode.SUCCESS,
                big_handle=big_handle,
                transport_latency_big=self.Any,
                nse=self.Any,
                bn=self.Any,
                pto=self.Any,
                irc=self.Any,
                max_pdu=self.Any,
                iso_interval=self.Any,
                connection_handle=[self.Any],
            )
        )
        bis_connection_handle = big_sync_established.connection_handle[0]

        controller.send_cmd(
            hci.LeSetupIsoDataPath(
                connection_handle=bis_connection_handle,
                data_path_direction=hci.DataPathDirection.OUTPUT,
                data_path_id=0,
                codec_id=0,
                controller_delay=0,
                codec_configuration=[],
            )
        )
        await self.expect_evt(
            hci.LeSetupIsoDataPathComplete(
                status=ErrorCode.SUCCESS,
                num_hci_command_packets=1,
                connection_handle=bis_connection_handle,
            )
        )

        return sync_handle, bis_connection_handle

    # Verify that LE BIG Create Sync with an unknown Sync_Handle is rejected
    # with Unknown Advertising Identifier.
    async def test_big_create_sync_unknown_sync_handle(self):
        controller = self.controller
        controller.send_cmd(
            hci.LeBigCreateSync(
                big_handle=0x01,
                sync_handle=0x0042,
                encryption=self.Encryption,
                broadcast_code=self.Broadcast_Code,
                mse=0,
                big_sync_timeout=self.BIG_Sync_Timeout,
                bis=self.BIS_Indices,
            )
        )
        await self.expect_evt(
            hci.LeBigCreateSyncStatus(
                status=ErrorCode.UNKNOWN_ADVERTISING_IDENTIFIER,
                num_hci_command_packets=1,
            )
        )

    # Verify that BIS PDUs are matched by (advertiser_address, advertising_sid)
    # rather than the receiver's local BIG_Handle, and that foreign PDUs from a
    # different advertising SID, different advertiser, or unsynchronized BIS_ID
    # are ignored.
    async def test_bis_pdu_filtering_and_mismatched_big_handle(self):
        controller = self.controller
        peer_address = Address("22:22:22:22:22:22")
        other_address = Address("66:55:44:33:22:11")
        advertising_sid = 0x01
        big_handle = 0x05

        await self.enable_extended_scanning()
        _, bis_connection_handle = await self.synchronize_pa_and_big(
            sync_address=peer_address,
            adv_address=peer_address,
            big_handle=big_handle,
            sid=advertising_sid,
        )

        # Foreign BIS PDUs: wrong advertising SID (matching the local big_handle),
        # wrong advertiser address, and unsynchronized bis_id. If any were
        # forwarded, expect_iso below would fail on sequence number mismatch.
        for src, sid, bis_id in [
            (peer_address, big_handle, 1),
            (other_address, advertising_sid, 1),
            (peer_address, advertising_sid, 2),
        ]:
            controller.send_ll(
                ll.LeBroadcastIsochronousPdu(
                    source_address=src,
                    destination_address=controller.address,
                    advertising_address_type=ll.AddressType.PUBLIC,
                    advertising_sid=sid,
                    bis_id=bis_id,
                    sequence_number=99,
                    data=b"\xff\xff\xff\xff",
                )
            )

        controller.send_ll(
            ll.LeBroadcastIsochronousPdu(
                source_address=peer_address,
                destination_address=controller.address,
                advertising_address_type=ll.AddressType.PUBLIC,
                advertising_sid=advertising_sid,
                bis_id=1,
                sequence_number=7,
                data=b"\x01\x02\x03\x04",
            )
        )
        await self.expect_iso(
            hci.IsoWithoutTimestamp(
                connection_handle=bis_connection_handle,
                pb_flag=hci.IsoPacketBoundaryFlag.COMPLETE_SDU,
                packet_sequence_number=7,
                iso_sdu_length=4,
                packet_status_flag=hci.IsoPacketStatusFlag.VALID,
                payload=b"\x01\x02\x03\x04",
            )
        )

    # Verify that a broadcaster advertising with a Resolvable Private Address
    # can synchronize a BIG and continue delivering BIS PDUs across RPA rotation.
    async def test_bis_reception_with_resolvable_private_address(self):
        controller = self.controller
        if not controller.le_features.ll_privacy:
            self.skipTest("LL privacy not supported")

        peer_identity = Address("22:33:44:55:66:77")
        peer_irk = bytes([0x11] * 16)
        initial_rpa = generate_rpa(peer_irk)
        rotated_rpa = generate_rpa(peer_irk)
        advertising_sid = 0x03

        await self.add_peer_to_resolving_list(peer_identity, peer_irk)
        await self.enable_extended_scanning()
        _, bis_connection_handle = await self.synchronize_pa_and_big(
            sync_address=peer_identity,
            adv_address=initial_rpa,
            big_handle=0x07,
            sid=advertising_sid,
            ll_address_type=ll.AddressType.RANDOM,
        )

        # A PUBLIC address whose top two bits match an RPA must not be resolved
        # through the resolving list.
        controller.send_ll(
            ll.LeBroadcastIsochronousPdu(
                source_address=initial_rpa,
                destination_address=controller.address,
                advertising_address_type=ll.AddressType.PUBLIC,
                advertising_sid=advertising_sid,
                bis_id=1,
                sequence_number=99,
                data=b"\xff\xff\xff\xff",
            )
        )

        for seq, source_rpa in enumerate([initial_rpa, rotated_rpa], start=10):
            controller.send_ll(
                ll.LeBroadcastIsochronousPdu(
                    source_address=source_rpa,
                    destination_address=controller.address,
                    advertising_address_type=ll.AddressType.RANDOM,
                    advertising_sid=advertising_sid,
                    bis_id=1,
                    sequence_number=seq,
                    data=b"\x0a\x0b\x0c\x0d",
                )
            )
            await self.expect_iso(
                hci.IsoWithoutTimestamp(
                    connection_handle=bis_connection_handle,
                    pb_flag=hci.IsoPacketBoundaryFlag.COMPLETE_SDU,
                    packet_sequence_number=seq,
                    iso_sdu_length=4,
                    packet_status_flag=hci.IsoPacketStatusFlag.VALID,
                    payload=b"\x0a\x0b\x0c\x0d",
                )
            )

    # Verify that after periodic advertising sync times out:
    # 1. BIS PDUs for BIG 1 continue to be received.
    # 2. A second periodic advertising train can reuse the freed sync_handle.
    # 3. A duplicate LE BIG Create Sync on a re-established PA sync for BIG 1
    #    is rejected with Command Disallowed.
    # 4. LL_BIG_TERMINATE_IND for BIG 1 terminates BIG 1 without disturbing BIG 2.
    async def test_bis_reception_and_sync_handle_reuse_after_pa_sync_loss(self):
        controller = self.controller
        peer1 = Address("22:22:22:22:22:22")
        peer2 = Address("33:33:33:33:33:33")

        await self.enable_extended_scanning()

        sync_handle1, bis1 = await self.synchronize_pa_and_big(
            sync_address=peer1,
            adv_address=peer1,
            big_handle=0x01,
            sid=0x01,
            sync_timeout=0x000A,
        )

        # Let periodic advertising supervision timeout expire (100ms).
        await asyncio.sleep(0.25)
        await self.expect_evt(
            hci.LePeriodicAdvertisingSyncLost(sync_handle=sync_handle1),
            timeout=5.0,
        )

        # BIG 1 still receives BIS PDUs after PA sync loss (Core Spec Vol 6,
        # Part B, Section 4.4.6).
        controller.send_ll(
            ll.LeBroadcastIsochronousPdu(
                source_address=peer1,
                destination_address=controller.address,
                advertising_address_type=ll.AddressType.PUBLIC,
                advertising_sid=0x01,
                bis_id=1,
                sequence_number=1,
                data=b"\x01\x02\x03\x04",
            )
        )
        await self.expect_iso(
            hci.IsoWithoutTimestamp(
                connection_handle=bis1,
                pb_flag=hci.IsoPacketBoundaryFlag.COMPLETE_SDU,
                packet_sequence_number=1,
                iso_sdu_length=4,
                packet_status_flag=hci.IsoPacketStatusFlag.VALID,
                payload=b"\x01\x02\x03\x04",
            )
        )

        # A second advertiser's PA train reuses the freed sync_handle.
        sync_handle2, bis2 = await self.synchronize_pa_and_big(
            sync_address=peer2,
            adv_address=peer2,
            big_handle=0x02,
            sid=0x02,
        )
        self.assertEqual(sync_handle2, sync_handle1)

        # Duplicate LE BIG Create Sync on the same active sync_handle is
        # rejected with Command Disallowed.
        controller.send_cmd(
            hci.LeBigCreateSync(
                big_handle=0x03,
                sync_handle=sync_handle2,
                encryption=self.Encryption,
                broadcast_code=self.Broadcast_Code,
                mse=0,
                big_sync_timeout=self.BIG_Sync_Timeout,
                bis=self.BIS_Indices,
            )
        )
        await self.expect_evt(
            hci.LeBigCreateSyncStatus(
                status=ErrorCode.COMMAND_DISALLOWED, num_hci_command_packets=1
            )
        )

        # Re-establishing PA sync for peer1 and retrying LE BIG Create Sync for
        # the already-synchronized BIG is rejected with Command Disallowed.
        reestablished_sync_handle = await self.establish_periodic_sync(
            sync_address=peer1, adv_address=peer1, sid=0x01
        )
        await self.send_big_info(
            adv_address=peer1, sync_handle=reestablished_sync_handle, sid=0x01
        )
        controller.send_cmd(
            hci.LeBigCreateSync(
                big_handle=0x03,
                sync_handle=reestablished_sync_handle,
                encryption=self.Encryption,
                broadcast_code=self.Broadcast_Code,
                mse=0,
                big_sync_timeout=self.BIG_Sync_Timeout,
                bis=self.BIS_Indices,
            )
        )
        await self.expect_evt(
            hci.LeBigCreateSyncStatus(
                status=ErrorCode.COMMAND_DISALLOWED, num_hci_command_packets=1
            )
        )

        # Terminate the re-established PA sync so BIG 1 has no active PA sync,
        # then verify LL_BIG_TERMINATE_IND terminates BIG 1 while BIG 2 stays up.
        controller.send_cmd(
            hci.LePeriodicAdvertisingTerminateSync(
                sync_handle=reestablished_sync_handle
            )
        )
        await self.expect_cmd_complete(hci.LePeriodicAdvertisingTerminateSyncComplete)

        # Mismatched (address, sid) LL_BIG_TERMINATE_IND does not terminate
        # either BIG.
        controller.send_ll(
            ll.LlBigTerminateInd(
                source_address=peer1,
                destination_address=Address("00:00:00:00:00:00"),
                advertising_address_type=ll.AddressType.PUBLIC,
                sid=0x02,
                instant=0x0000,
                reason=int(ErrorCode.REMOTE_USER_TERMINATED_CONNECTION),
            )
        )

        controller.send_ll(
            ll.LlBigTerminateInd(
                source_address=peer1,
                destination_address=Address("00:00:00:00:00:00"),
                advertising_address_type=ll.AddressType.PUBLIC,
                sid=0x01,
                instant=0x0000,
                reason=int(ErrorCode.REMOTE_USER_TERMINATED_CONNECTION),
            )
        )
        await self.expect_evt(
            hci.LeBigSyncLost(
                big_handle=0x01,
                reason=ErrorCode.REMOTE_USER_TERMINATED_CONNECTION,
            ),
            timeout=1.0,
        )

        controller.send_ll(
            ll.LeBroadcastIsochronousPdu(
                source_address=peer2,
                destination_address=controller.address,
                advertising_address_type=ll.AddressType.PUBLIC,
                advertising_sid=0x02,
                bis_id=1,
                sequence_number=2,
                data=b"\x05\x06\x07\x08",
            )
        )
        await self.expect_iso(
            hci.IsoWithoutTimestamp(
                connection_handle=bis2,
                pb_flag=hci.IsoPacketBoundaryFlag.COMPLETE_SDU,
                packet_sequence_number=2,
                iso_sdu_length=4,
                packet_status_flag=hci.IsoPacketStatusFlag.VALID,
                payload=b"\x05\x06\x07\x08",
            )
        )

    # Verify that LL_BIG_TERMINATE_IND from a rotated RPA still terminates a
    # synchronized BIG after periodic advertising sync has been terminated.
    async def test_ll_big_terminate_ind_with_rpa_after_pa_sync_loss(self):
        controller = self.controller
        if not controller.le_features.ll_privacy:
            self.skipTest("LL privacy not supported")

        peer_identity = Address("44:44:44:44:44:44")
        peer_irk = bytes([0x33] * 16)
        initial_rpa = generate_rpa(peer_irk)
        rotated_rpa = generate_rpa(peer_irk)

        await self.add_peer_to_resolving_list(peer_identity, peer_irk)
        await self.enable_extended_scanning()

        sync_handle, _ = await self.synchronize_pa_and_big(
            sync_address=peer_identity,
            adv_address=initial_rpa,
            big_handle=0x04,
            sid=0x03,
            ll_address_type=ll.AddressType.RANDOM,
        )

        controller.send_cmd(
            hci.LePeriodicAdvertisingTerminateSync(sync_handle=sync_handle)
        )
        await self.expect_cmd_complete(hci.LePeriodicAdvertisingTerminateSyncComplete)

        controller.send_ll(
            ll.LlBigTerminateInd(
                source_address=rotated_rpa,
                destination_address=Address("00:00:00:00:00:00"),
                advertising_address_type=ll.AddressType.RANDOM,
                sid=0x03,
                instant=0x0000,
                reason=int(ErrorCode.REMOTE_USER_TERMINATED_CONNECTION),
            )
        )
        await self.expect_evt(
            hci.LeBigSyncLost(
                big_handle=0x04,
                reason=ErrorCode.REMOTE_USER_TERMINATED_CONNECTION,
            ),
            timeout=1.0,
        )

    # Verify that re-establishing periodic advertising sync on a train whose BIG
    # is no longer advertised (num_bis == 0) terminates the still-synchronized BIG.
    async def test_big_terminated_by_periodic_advertising_without_big_info(self):
        controller = self.controller
        peer_address = Address("55:55:55:55:55:55")

        await self.enable_extended_scanning()
        sync_handle, _ = await self.synchronize_pa_and_big(
            sync_address=peer_address,
            adv_address=peer_address,
            big_handle=0x06,
            sid=0x04,
        )

        controller.send_cmd(
            hci.LePeriodicAdvertisingTerminateSync(sync_handle=sync_handle)
        )
        await self.expect_cmd_complete(hci.LePeriodicAdvertisingTerminateSyncComplete)

        # Re-establish PA sync (the first periodic PDU establishes PA sync).
        reestablished_sync_handle = await self.establish_periodic_sync(
            sync_address=peer_address,
            adv_address=peer_address,
            sid=0x04,
        )

        # The next periodic advertising PDU carries num_bis == 0, signaling that
        # the broadcaster terminated the BIG.
        controller.send_ll(
            ll.LePeriodicAdvertisingPdu(
                source_address=peer_address,
                advertising_address_type=ll.AddressType.PUBLIC,
                sid=0x04,
                tx_power=0x7F,
                advertising_interval=0x0100,
                big_info=ll.BigInfo(
                    num_bis=0,
                    nse=0,
                    iso_interval=0,
                    bn=0,
                    pto=0,
                    irc=0,
                    max_pdu=0,
                    sdu_interval=0,
                    max_sdu=0,
                    phy=0,
                    framing=0,
                    encryption=0,
                ),
                advertising_data=[],
            )
        )

        periodic_report = hci.LePeriodicAdvertisingReportV1(
            sync_handle=reestablished_sync_handle,
            tx_power=0x7F,
            rssi=self.Any,
            cte_type=hci.CteType.NO_CONSTANT_TONE_EXTENSION,
            data_status=hci.DataStatus.COMPLETE,
            data=[],
        )
        big_sync_lost = hci.LeBigSyncLost(
            big_handle=0x06,
            reason=ErrorCode.REMOTE_USER_TERMINATED_CONNECTION,
        )

        while True:
            evt = await self.expect_evt([periodic_report, big_sync_lost])
            if isinstance(evt, hci.LeBigSyncLost):
                break

    def tearDown(self):
        try:
            while True:
                self.controller.ll_queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
        super().tearDown()
