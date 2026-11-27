"""Verification test suite for Temic DQ200G2 (0CW, SW 09xx-19xx) support.

Layers covered offline (zero risk to car):
  1. FRF extraction & SHA-256 verification against FL_0CW300041G_1003_ODUV_sw.frf.
  2. Prepare pipeline round-trip (JAMCRC -> LZSS -> dq200mqb_gen2 rolling cipher -> decrypt -> decompress).
  3. Calibration mutation + JAMCRC recalculation (CRC32(full_block) == 0xFFFFFFFF).
  4. BinFileHandler (--output_bin / --input_bin) & boxcode/project-ID checks.
  5. SA2 Seed/Key execution sanity check.
  6. Safety guard refusing ASW/CAL flash without DRIVER (block 2).
  7. Full E2E UDS state-machine verification against a stateful mock DQ200G2 TCU,
     including dynamic clamping of TransferData chunks to maxNumberOfBlockLength - 2
     and full on-the-wire decrypt+decompress verification of received payloads.
  8. Non-destructive probe_tcu E2E verification (zero erase/write/download requests).
"""

import hashlib
import queue
import struct
import unittest
from pathlib import Path
from unittest import mock
import zlib

from sa2_seed_key.sa2_seed_key import Sa2SeedKey
from udsoncan.connections import BaseConnection

import extractodx
from lib import binfile, constants, dsg_checksum, dsg_flash_utils, extract_flash, flash_uds
from lib.modules import dq200mqb_gen2, dq250mqb


STOCK_FRF = (
    Path(__file__).resolve().parents[2]
    / "stock"
    / "tcu-0CW300041G_1003"
    / "FL_0CW300041G_1003_ODUV_sw.frf"
)

EXPECTED_SHA256 = {
    "FD_2": "7c8d7dcb48917a59bfd50b0b5ed1746232d6320055536712550444ef4ca3a144",
    "FD_3": "5a57f26a3c9044e183e69a7f7d14e27210f05c40a528414ec78c2616cb626e7c",
    "FD_4": "a3c97d498d849e4be0effd2e73208d79179c0983e7ed4dd2273406d8c69da0bb",
}


class MockDQ200G2Connection(BaseConnection):
    """Stateful UDS mock emulating a Temic DQ200G2 (0CW300041G) bootloader."""

    def __init__(self, max_block_length: int = 0x0202, seed: bytes = b"\x12\x34\x56\x78"):
        super().__init__("MockDQ200G2")
        self.rxqueue: queue.Queue[bytes] = queue.Queue()
        self.opened = False
        self.max_block_length = max_block_length
        self.seed = seed
        self.expected_key = (
            Sa2SeedKey(dq200mqb_gen2.dsg_sa2_script, int.from_bytes(seed, "big"))
            .execute()
            .to_bytes(4, "big")
        )
        self.session = 0x01
        self.sa2_unlocked = False
        self.driver_loaded = False
        self.erased_blocks: list[int] = []
        self.current_block_id: int | None = None
        self.current_expected_len: int = 0
        self.current_buf = bytearray()
        self.received_blocks: dict[int, bytes] = {}
        self.received_check_memory: dict[int, bytes] = {}
        self.transfer_chunk_sizes: dict[int, list[int]] = {}
        self.history: list[bytes] = []

    def open(self):
        self.opened = True
        return self

    def close(self):
        self.opened = False

    def is_open(self):
        return self.opened

    def empty_rxqueue(self):
        while not self.rxqueue.empty():
            self.rxqueue.get()

    def specific_wait_frame(self, timeout=4):
        return self.rxqueue.get(block=True, timeout=timeout)

    def specific_send(self, payload: bytes):
        self.history.append(bytes(payload))
        sid = payload[0]

        # OBD-II Mode 04 clear DTCs (sent on separate conn2 with txid=0x700)
        if payload == b"\x04":
            self.rxqueue.put(b"\x44")
            self.rxqueue.put(b"\x44")
            return

        # 0x10 DiagnosticSessionControl
        if sid == 0x10:
            sub = payload[1]
            self.session = sub
            self.rxqueue.put(bytes([0x50, sub, 0x00, 0x32, 0x01, 0xF4]))
            return

        # 0x3E TesterPresent
        if sid == 0x3E:
            self.rxqueue.put(bytes([0x7E, payload[1] & 0x7F]))
            return

        # 0x22 ReadDataByIdentifier
        if sid == 0x22:
            did = (payload[1] << 8) | payload[2]
            did_map = {
                0xF190: b"XW8AD4NE9JH008917",
                0xF187: b"0CW300041G ",
                0xF189: b"1003",
                0xF191: b"0AM927769E ",
                0xF19E: b"EV_TCMDQ200021",
                0xF1A2: b"001001",
                0xF197: b"GSG DQ200G2_M",
            }
            if did in did_map:
                self.rxqueue.put(bytes([0x62, payload[1], payload[2]]) + did_map[did])
            else:
                self.rxqueue.put(bytes([0x7F, 0x22, 0x31]))  # RequestOutOfRange
            return

        # 0x27 SecurityAccess (lvl 17 = 0x11 / 0x12)
        if sid == 0x27:
            sub = payload[1]
            if sub == 0x11:
                self.rxqueue.put(bytes([0x67, 0x11]) + self.seed)
                return
            if sub == 0x12:
                if payload[2:] == self.expected_key:
                    self.sa2_unlocked = True
                    self.rxqueue.put(bytes([0x67, 0x12]))
                else:
                    self.rxqueue.put(bytes([0x7F, 0x27, 0x35]))  # InvalidKey
                return

        # 0x2E WriteDataByIdentifier (F15A fingerprint)
        if sid == 0x2E:
            assert self.sa2_unlocked, "Fingerprint written before SA2 unlock"
            self.rxqueue.put(bytes([0x6E, payload[1], payload[2]]))
            return

        # 0x31 RoutineControl
        if sid == 0x31:
            sub = payload[1]
            rid = (payload[2] << 8) | payload[3]
            data = payload[4:]
            if rid == 0x0203:  # Check Programming Preconditions
                self.rxqueue.put(bytes([0x71, sub, 0x02, 0x03]))
                return
            if rid == 0xFF00:  # EraseMemory
                assert self.sa2_unlocked, "Erase before SA2 unlock"
                assert self.driver_loaded, "Erase attempted before RAM Flash Driver (FD_2) loaded!"
                block_id = data[1]
                self.erased_blocks.append(block_id)
                self.rxqueue.put(bytes([0x71, sub, 0xFF, 0x00, 0x00]))
                return
            if rid == 0x0202:  # CheckMemory
                block_id = data[1]
                crc_bytes = data[4:8]
                self.received_check_memory[block_id] = crc_bytes
                if block_id == 0x30:
                    # Validate Driver CRC32 just like the real TC1782 bootloader
                    raw = self.received_blocks[0x30]
                    dec = dq200mqb_gen2.dsg_crypto.decrypt(raw)
                    uncomp = extractodx.decompress_raw_lzss10(dec, 0xC00)
                    expected_crc = struct.pack(">I", zlib.crc32(uncomp) & 0xFFFFFFFF)
                    assert crc_bytes == expected_crc, f"Driver CRC mismatch: {crc_bytes.hex()} != {expected_crc.hex()}"
                    self.driver_loaded = True
                else:
                    assert crc_bytes == b"\x00\x00\x00\x00", f"Expected 00000000 for block 0x{block_id:02X}, got {crc_bytes.hex()}"
                self.rxqueue.put(bytes([0x71, sub, 0x02, 0x02, 0x00]))
                return
            if rid == 0xFF01:  # CheckProgrammingDependencies
                self.rxqueue.put(bytes([0x71, sub, 0xFF, 0x01, 0x00]))
                return

        # 0x34 RequestDownload
        if sid == 0x34:
            assert self.sa2_unlocked, "RequestDownload before SA2 unlock"
            dfi = payload[1]
            alfid = payload[2]
            assert dfi == 0x11, f"Expected DFI=0x11, got 0x{dfi:02X}"
            assert alfid == 0x41, f"Expected ALFID=0x41, got 0x{alfid:02X}"
            block_id = payload[3]
            mem_size = struct.unpack(">I", payload[4:8])[0]
            if block_id != 0x30:
                assert block_id in self.erased_blocks, f"Download to 0x{block_id:02X} without prior erase"
            self.current_block_id = block_id
            self.current_expected_len = mem_size
            self.current_buf = bytearray()
            self.transfer_chunk_sizes[block_id] = []
            # LengthFormatIdentifier = 0x20 (2 bytes for maxNumberOfBlockLength)
            self.rxqueue.put(
                bytes([0x74, 0x20]) + struct.pack(">H", self.max_block_length)
            )
            return

        # 0x36 TransferData
        if sid == 0x36:
            bsc = payload[1]
            chunk = payload[2:]
            assert len(payload) <= self.max_block_length, (
                f"TransferData frame {len(payload)} B exceeded ECU maxNumberOfBlockLength {self.max_block_length} B!"
            )
            assert self.current_block_id is not None
            self.transfer_chunk_sizes[self.current_block_id].append(len(chunk))
            self.current_buf.extend(chunk)
            self.rxqueue.put(bytes([0x76, bsc]))
            return

        # 0x37 RequestTransferExit
        if sid == 0x37:
            assert self.current_block_id is not None
            self.received_blocks[self.current_block_id] = bytes(self.current_buf)
            self.current_block_id = None
            self.rxqueue.put(bytes([0x77]))
            return

        # 0x11 ECUReset
        if sid == 0x11:
            sub = payload[1]
            self.session = 0x01
            self.sa2_unlocked = False
            self.driver_loaded = False
            self.rxqueue.put(bytes([0x51, sub]))
            return

        raise AssertionError(f"Unexpected UDS payload: {payload.hex()}")


class DQ200MQBGen2TestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not STOCK_FRF.exists():
            raise unittest.SkipTest(f"Stock FRF not found at {STOCK_FRF}")
        cls.flash_info = dq200mqb_gen2.dsg_flash_info
        cls.frf_raw_blocks, cls.boxcodes = extract_flash.extract_flash_from_frf(
            STOCK_FRF.read_bytes(), cls.flash_info, is_dsg=True
        )

    def _fresh_blocks(self, block_nums=(2, 3, 4)) -> dict[str, constants.BlockData]:
        blocks = {}
        for num in block_nums:
            fn = self.flash_info.block_names_frf[num]
            blocks[fn] = constants.BlockData(num, bytearray(self.frf_raw_blocks[fn]))
        return blocks

    def test_01_frf_extraction_sha256_and_metadata(self):
        self.assertEqual(set(self.frf_raw_blocks.keys()), {"FD_2", "FD_3", "FD_4"})
        for name, expected_hash in EXPECTED_SHA256.items():
            actual = hashlib.sha256(self.frf_raw_blocks[name]).hexdigest()
            self.assertEqual(actual, expected_hash, f"SHA-256 mismatch for {name}")
            block_num = int(name.split("_")[1])
            self.assertEqual(
                len(self.frf_raw_blocks[name]), self.flash_info.block_lengths[block_num]
            )

        # Verify CAL boxcode & project ID offsets match the real binary
        cal = self.frf_raw_blocks["FD_4"]
        asw = self.frf_raw_blocks["FD_3"]
        b_start, b_end = self.flash_info.box_code_location[4]
        self.assertEqual(cal[b_start:b_end].decode().strip(), "0CW300041G")
        v3_s, v3_e = self.flash_info.software_version_location[3]
        v4_s, v4_e = self.flash_info.software_version_location[4]
        self.assertEqual(asw[v3_s:v3_e].decode(), "U10")
        self.assertEqual(cal[v4_s:v4_e].decode(), "U10")

    def test_02_prepare_roundtrip_all_blocks_byte_identical(self):
        prepared = dsg_flash_utils.prepare_blocks(
            self.flash_info, self._fresh_blocks((4, 2, 3))  # deliberately unsorted
        )
        # Must be sorted DRIVER(2) -> ASW(3) -> CAL(4)
        self.assertEqual([b.block_number for b in prepared.values()], [2, 3, 4])

        # Verify external UDS checksums
        self.assertEqual(prepared["FD_2"].uds_checksum, bytes.fromhex("76916A3E"))
        self.assertEqual(prepared["FD_3"].uds_checksum, bytes.fromhex("00000000"))
        self.assertEqual(prepared["FD_4"].uds_checksum, bytes.fromhex("00000000"))
        self.assertFalse(prepared["FD_2"].should_erase)
        self.assertTrue(prepared["FD_3"].should_erase)
        self.assertTrue(prepared["FD_4"].should_erase)

        # Decrypt + decompress every prepared block and assert exact byte-for-byte match
        for name, pblock in prepared.items():
            dec = self.flash_info.crypto.decrypt(pblock.block_encrypted_bytes)
            uncomp = extractodx.decompress_raw_lzss10(
                dec, self.flash_info.block_lengths[pblock.block_number]
            )
            self.assertEqual(bytes(uncomp), bytes(self.frf_raw_blocks[name]))

    def test_03_cal_mutation_recalculates_valid_jamcrc(self):
        blocks = self._fresh_blocks((2, 4))
        cal_bytes = blocks["FD_4"].block_bytes
        original_crc = cal_bytes[-4:]
        # Mutate a byte in CAL body
        cal_bytes[0x0046] ^= 0x55

        prepared = dsg_flash_utils.prepare_blocks(self.flash_info, blocks)
        dec = self.flash_info.crypto.decrypt(prepared["FD_4"].block_encrypted_bytes)
        uncomp = bytes(extractodx.decompress_raw_lzss10(dec, 0x20000))

        self.assertEqual(uncomp[0x0046], self.frf_raw_blocks["FD_4"][0x0046] ^ 0x55)
        self.assertNotEqual(uncomp[-4:], bytes(original_crc))
        state, _ = dsg_checksum.validate(uncomp, blocknum=4, should_fix=False)
        self.assertEqual(state, constants.ChecksumState.VALID_CHECKSUM)
        self.assertEqual(zlib.crc32(uncomp) & 0xFFFFFFFF, 0xFFFFFFFF)

    def test_04_binfile_handler_roundtrip(self):
        handler = binfile.BinFileHandler(self.flash_info)
        blocks = self._fresh_blocks((2, 3, 4))
        packed = handler.bin_from_blocks(blocks)
        self.assertEqual(len(packed), self.flash_info.binfile_size)
        restored = handler.blocks_from_data(bytes(packed))
        self.assertEqual(set(restored.keys()), {"FD_2", "FD_3", "FD_4"})
        for name in ("FD_2", "FD_3", "FD_4"):
            self.assertEqual(bytes(restored[name].block_bytes), bytes(self.frf_raw_blocks[name]))

    def test_05_sa2_seed_key_execution(self):
        seed = 0x12345678
        k_200 = Sa2SeedKey(dq200mqb_gen2.dsg_sa2_script, seed).execute()
        k_250 = Sa2SeedKey(dq250mqb.dsg_sa2_script, seed).execute()
        self.assertIsInstance(k_200, int)
        self.assertGreaterEqual(k_200, 0)
        self.assertLessEqual(k_200, 0xFFFFFFFF)
        # 1-byte diff in SA2 script (0x50 vs 0x38) must produce a different key
        self.assertNotEqual(k_200, k_250)

    def test_06_safety_guard_refuses_cal_without_driver(self):
        with self.assertRaises(ValueError) as ctx:
            dsg_flash_utils.flash_bin(
                self.flash_info, self._fresh_blocks((4,)), interface="TEST"
            )
        self.assertIn("DRIVER", str(ctx.exception))

    def test_07_e2e_uds_flash_with_dynamic_max_block_length(self):
        # Mock enforces maxNumberOfBlockLength = 0x0202 (514 B -> max payload 512 B),
        # deliberately smaller than block_transfer_sizes (0x4B0 / 0x800).
        mock_conn = MockDQ200G2Connection(max_block_length=0x0202)
        blocks = self._fresh_blocks((2, 4))
        blocks["FD_4"].block_bytes[0x0046] ^= 0xAA  # simulate tuned CAL

        with (
            mock.patch.object(flash_uds, "connection_setup", return_value=mock_conn),
            mock.patch.object(flash_uds.time, "sleep"),
        ):
            dsg_flash_utils.flash_bin(self.flash_info, blocks, interface="TEST")

        # Verify full UDS sequence & wire integrity
        self.assertEqual(mock_conn.erased_blocks, [0x51])  # only CAL erased, NEVER Driver!
        self.assertEqual(set(mock_conn.received_blocks.keys()), {0x30, 0x51})
        self.assertEqual(mock_conn.received_check_memory[0x30], bytes.fromhex("76916A3E"))
        self.assertEqual(mock_conn.received_check_memory[0x51], bytes.fromhex("00000000"))

        # Verify dynamic clamping honored 512 B payload cap on every single TransferData frame
        self.assertTrue(all(sz <= 512 for sz in mock_conn.transfer_chunk_sizes[0x30]))
        self.assertTrue(all(sz <= 512 for sz in mock_conn.transfer_chunk_sizes[0x51]))
        self.assertGreater(len(mock_conn.transfer_chunk_sizes[0x30]), 3)

        # Decrypt & decompress wire-captured CAL and verify exact content + JAMCRC
        dec_cal = self.flash_info.crypto.decrypt(mock_conn.received_blocks[0x51])
        wire_cal = bytes(extractodx.decompress_raw_lzss10(dec_cal, 0x20000))
        self.assertEqual(wire_cal[0x0046], self.frf_raw_blocks["FD_4"][0x0046] ^ 0xAA)
        self.assertEqual(zlib.crc32(wire_cal) & 0xFFFFFFFF, 0xFFFFFFFF)

    def test_08_e2e_non_destructive_probe(self):
        mock_conn = MockDQ200G2Connection()
        with mock.patch.object(flash_uds, "connection_setup", return_value=mock_conn):
            res = flash_uds.probe_tcu(self.flash_info, interface="TEST", test_sa2=True)

        self.assertTrue(res["preconditions_ok"])
        self.assertTrue(res["sa2_tested"])
        self.assertTrue(res["sa2_ok"])
        self.assertEqual(res["ecu_info"]["VW Spare Part Number"].strip(), "0CW300041G")

        # Assert ZERO write / erase / download commands were ever transmitted
        forbidden_sids = {0x2E, 0x34, 0x36, 0x37}
        sent_sids = {p[0] for p in mock_conn.history}
        self.assertTrue(sent_sids.isdisjoint(forbidden_sids))
        self.assertEqual(mock_conn.erased_blocks, [])
        # Ended with Hard Reset (11 01)
        self.assertEqual(mock_conn.history[-1], b"\x11\x01")


if __name__ == "__main__":
    unittest.main()
