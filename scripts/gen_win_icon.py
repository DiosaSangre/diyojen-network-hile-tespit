#!/usr/bin/env python3
"""Generate a Windows x86_64 COFF .syso resource file (RT_ICON + RT_GROUP_ICON + RT_MANIFEST)
from a PNG logo so Go's native Windows cross-compiler embeds the application icon without windres."""
import io
import struct
import sys
from pathlib import Path
from PIL import Image

MANIFEST_XML = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="amd64" name="DiyojenNetwork.HileTespit" type="win32"/>
  <description>Diyojen Network Hile Tespit - Minecraft 1.21.11 AAC Tarayici</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </windowsSettings>
  </application>
</assembly>
"""

def png_to_ico_entries(png_path: Path, sizes=(256, 128, 64, 48, 32, 16)):
    img = Image.open(png_path).convert("RGBA")
    ico_buf = io.BytesIO()
    img.save(ico_buf, format="ICO", sizes=[(s, s) for s in sizes])
    ico_data = ico_buf.getvalue()

    reserved, img_type, count = struct.unpack_from("<HHH", ico_data, 0)
    assert reserved == 0 and img_type == 1 and count > 0

    entries = []
    for i in range(count):
        off = 6 + i * 16
        w, h, color_cnt, resv, planes, bit_cnt, bytes_in_res, img_off = struct.unpack_from("<BBBBHHII", ico_data, off)
        blob = ico_data[img_off : img_off + bytes_in_res]
        entries.append((w, h, color_cnt, resv, planes, bit_cnt, blob))
    return ico_data, entries

def build_rsrc_and_relocs(entries):
    # Resources grouped by (type_id -> [(res_id, data_bytes), ...])
    # Must be sorted by type_id ascending, then res_id ascending per PE spec!
    rt_icons = [(i + 1, e[6]) for i, e in enumerate(entries)]

    # Build GRPICONDIR (6 bytes) + N * GRPICONDIRENTRY (14 bytes)
    grp = bytearray(struct.pack("<HHH", 0, 1, len(entries)))
    for i, (w, h, cc, resv, planes, bpp, blob) in enumerate(entries):
        grp += struct.pack("<BBBBHHIH", w, h, cc, resv, planes or 1, bpp or 32, len(blob), i + 1)

    types = [
        (3, rt_icons),             # RT_ICON
        (14, [(1, bytes(grp))]),   # RT_GROUP_ICON
        (24, [(1, MANIFEST_XML)]), # RT_MANIFEST
    ]

    # Layout sizes
    def dir_size(n):
        return 16 + n * 8

    # Level 1: root directory
    root_off = 0
    cursor = dir_size(len(types))

    # Level 2: one directory per type
    type_dir_offs = {}
    for tid, items in types:
        type_dir_offs[tid] = cursor
        cursor += dir_size(len(items))

    # Level 3: one language directory (1 entry: 0x0409) per item
    lang_dir_offs = {}
    for tid, items in types:
        for rid, _ in items:
            lang_dir_offs[(tid, rid)] = cursor
            cursor += dir_size(1)

    # Data entries (16 bytes each)
    data_entry_offs = {}
    for tid, items in types:
        for rid, _ in items:
            data_entry_offs[(tid, rid)] = cursor
            cursor += 16

    # Align raw payload blobs to 4 bytes
    def align4(x):
        return (x + 3) & ~3

    cursor = align4(cursor)
    blob_offs = {}
    for tid, items in types:
        for rid, blob in items:
            blob_offs[(tid, rid)] = cursor
            cursor = align4(cursor + len(blob))

    rsrc = bytearray(cursor)
    relocs = []

    # Write Level 1
    struct.pack_into("<IIHHHH", rsrc, root_off, 0, 0, 0, 0, 0, len(types))
    for i, (tid, _) in enumerate(types):
        struct.pack_into("<II", rsrc, root_off + 16 + i * 8, tid, 0x80000000 | type_dir_offs[tid])

    # Write Level 2
    for tid, items in types:
        off = type_dir_offs[tid]
        struct.pack_into("<IIHHHH", rsrc, off, 0, 0, 0, 0, 0, len(items))
        for i, (rid, _) in enumerate(items):
            struct.pack_into("<II", rsrc, off + 16 + i * 8, rid, 0x80000000 | lang_dir_offs[(tid, rid)])

    # Write Level 3
    for tid, items in types:
        for rid, _ in items:
            off = lang_dir_offs[(tid, rid)]
            struct.pack_into("<IIHHHH", rsrc, off, 0, 0, 0, 0, 0, 1)
            struct.pack_into("<II", rsrc, off + 16, 0x0409, data_entry_offs[(tid, rid)])

    # Write Data Entries + Blobs + Relocations (IMAGE_REL_AMD64_ADDR32NB = 3)
    for tid, items in types:
        for rid, blob in items:
            de_off = data_entry_offs[(tid, rid)]
            b_off = blob_offs[(tid, rid)]
            struct.pack_into("<IIII", rsrc, de_off, b_off, len(blob), 0, 0)
            relocs.append((de_off, 0, 3))
            rsrc[b_off : b_off + len(blob)] = blob

    return bytes(rsrc), relocs

def write_coff_syso(out_path: Path, rsrc: bytes, relocs):
    raw_data_ptr = 20 + 40
    reloc_ptr = raw_data_ptr + len(rsrc)
    sym_ptr = reloc_ptr + len(relocs) * 10

    out = bytearray()
    # COFF File Header (20 bytes)
    out += struct.pack("<HHIIIHH",
        0x8664,       # IMAGE_FILE_MACHINE_AMD64
        1,            # NumberOfSections
        0,            # TimeDateStamp
        sym_ptr,      # PointerToSymbolTable
        1,            # NumberOfSymbols
        0,            # SizeOfOptionalHeader
        0,            # Characteristics
    )
    # Section Header (40 bytes)
    out += struct.pack("<8sIIIIIIHHI",
        b".rsrc\x00\x00\x00",
        len(rsrc),    # VirtualSize
        0,            # VirtualAddress
        len(rsrc),    # SizeOfRawData
        raw_data_ptr, # PointerToRawData
        reloc_ptr,    # PointerToRelocations
        0,            # PointerToLinenumbers
        len(relocs),  # NumberOfRelocations
        0,            # NumberOfLinenumbers
        0x40000040,   # IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
    )
    out += rsrc
    for r_va, sym_idx, r_type in relocs:
        out += struct.pack("<IIH", r_va, sym_idx, r_type)

    # Symbol table: 1 section symbol ".rsrc" (18 bytes) + empty string table size (4 bytes)
    out += struct.pack("<8sIHHBB", b".rsrc\x00\x00\x00", 0, 1, 0, 3, 0)
    out += struct.pack("<I", 4)
    out_path.write_bytes(out)

def main():
    png_path = Path(sys.argv[1])
    ico_out = Path(sys.argv[2])
    syso_out = Path(sys.argv[3])

    ico_data, entries = png_to_ico_entries(png_path)
    ico_out.write_bytes(ico_data)
    rsrc, relocs = build_rsrc_and_relocs(entries)
    write_coff_syso(syso_out, rsrc, relocs)
    print(f"Generated {ico_out} ({len(ico_data)} bytes) and {syso_out} ({syso_out.stat().st_size} bytes, {len(entries)} icon sizes)")

if __name__ == "__main__":
    main()
