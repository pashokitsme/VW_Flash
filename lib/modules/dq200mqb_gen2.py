from lib.constants import ControlModuleIdentifier, FlashInfo
from lib.crypto import dsg

# Temic DQ200G2 (0CW, MQB, Infineon TriCore TC1782, SW 09xx-19xx).
# Verified offline against FL_0CW300041G_1003_ODUV_sw.frf (HW 0AM927769E, EV_TCMDQ200021).
dsg_control_module_identifier = ControlModuleIdentifier(0x7E9, 0x7E1)

# Upper cap per TransferData frame; flash_uds dynamically clamps this to
# (maxNumberOfBlockLength - 2) returned by the TCU in RequestDownload (0x74).
block_transfer_sizes_dsg = {2: 0x4B0, 3: 0x800, 4: 0x800}

# Both ASW (0xFFFE8) and CAL (0x1FFF0) carry the project tag "U10".
software_version_location_dsg = {
    2: [0x0, 0x0],
    3: [0xFFFE8, 0xFFFEB],
    4: [0x1FFF0, 0x1FFF3],
}

# Part number string (e.g. "0CW300041G ") at 0x1FFE0..0x1FFEB in CAL.
box_code_location_dsg = {2: [0x0, 0x0], 3: [0x0, 0x0], 4: [0x1FFE0, 0x1FFEB]}

block_identifiers_dsg = {2: 0x30, 3: 0x50, 4: 0x51}

# External UDS 0x0202 checksums from ODX:
# - Block 2 (Driver) uses CRC32 of the uncompressed driver (recomputed dynamically in dsg_flash_utils).
# - Blocks 3 (ASW) and 4 (CAL) pass 00000000 externally and are validated via trailing 4-byte JAMCRC.
block_checksums_dsg = {
    2: bytes.fromhex("76916A3E"),
    3: bytes.fromhex("00000000"),
    4: bytes.fromhex("00000000"),
}

block_lengths_dsg = {
    2: 0xC00,  # DRIVER (3072 B, TC1782 HIS Flash Driver loaded at PSPR 0xD4003000)
    3: 0x100000,  # ASW (1 MiB)
    4: 0x20000,  # CAL (128 KiB)
}

# SA2 Security Access Level 17 script from FL_0CW300041G_1003_ODUV_sw.odx
dsg_sa2_script = bytes.fromhex(
    "68028149680593A55A55AA4A0587810595268249845AA5AA558703F780504C"
)
block_names_frf_dsg = {2: "FD_2", 3: "FD_3", 4: "FD_4"}

# Contiguous layout for --output_bin / --input_bin round-trips (non-overlapping).
dsg_binfile_offsets = {
    2: 0x0,  # DRIVER (0x00000..0x00C00)
    4: 0x20000,  # CAL    (0x20000..0x40000)
    3: 0x40000,  # ASW    (0x40000..0x140000)
}

dsg_binfile_size = 0x140000

dsg_project_name = "U"

dsg_crypto = dsg.DSG(key_file="dq200mqb_gen2_key.bin")

# Conversion dict for block name to number
block_name_to_int = {"DRIVER": 2, "ASW": 3, "CAL": 4}

dsg_flash_info = FlashInfo(
    None,
    block_lengths_dsg,
    dsg_sa2_script,
    block_names_frf_dsg,
    block_identifiers_dsg,
    block_checksums_dsg,
    dsg_control_module_identifier,
    software_version_location_dsg,
    box_code_location_dsg,
    block_transfer_sizes_dsg,
    dsg_binfile_offsets,
    dsg_binfile_size,
    dsg_project_name,
    dsg_crypto,
    block_name_to_int,
    None,
    None,
)
