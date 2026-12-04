#! /bin/sh
# This file is part of elfutils.
#
# This file is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# elfutils is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

. $srcdir/test-subr.sh

# testfile-loclist-block-length.bz2 is a hand-built ELF64 relocatable file
# with a DWARF 5 unit: one subprogram with pc range [0x1000,0x2000) and one
# variable whose DW_AT_location is section offset 1 of .debug_loclists.
# Byte 0 of .debug_loclists is a DW_LLE_end_of_list padding byte.  The entry
# at offset 1 is DW_LLE_offset_pair [0,0), a 10-byte ULEB128 block length of
# 2^64 - 14, the block DW_OP_lit1 DW_OP_stack_value, and DW_LLE_end_of_list.
# The block starts at file offset 78, so the block length moves the read
# position back to file offset 64, the padding byte.  Query address 0x1000 is
# outside [0,0), so the entry is skipped.  The entry's block length must be
# rejected as invalid DWARF before it is skipped.
#
# To regenerate, save the following Python 3 script as gen.py, run
# "python3 gen.py testfile-loclist-block-length", then run
# "bzip2 -9 testfile-loclist-block-length".
#
#   import struct, sys
#   MASK64 = (1 << 64) - 1
#   LOC = 64
#   ENTRY = 1
#   def uleb(v):
#       out = b""
#       while True:
#           b = v & 0x7f
#           v >>= 7
#           if v:
#               out += bytes([b | 0x80])
#           else:
#               return out + bytes([b])
#   def uleb10(v):
#       out = b""
#       for i in range(10):
#           out += bytes([(v & 0x7f) | (0x80 if i < 9 else 0)])
#           v >>= 7
#       return out
#   block_start = LOC + ENTRY + 3 + 10
#   head = bytes([0x04, 0x00, 0x00]) + uleb10((LOC - block_start) & MASK64)
#   assert block_start == 78
#   loclists = b"\x00" + head + b"\x31\x9f" + b"\x00"
#   die = (uleb(1) + b"t.c\x00"
#          + uleb(2) + b"f\x00" + struct.pack("<QQ", 0x1000, 0x1000)
#          + uleb(3) + b"v\x00" + struct.pack("<I", ENTRY)
#          + b"\x00" + b"\x00")
#   body = struct.pack("<HBBI", 5, 1, 8, 0) + die
#   info = struct.pack("<I", len(body)) + body
#   abbrev = (uleb(1) + uleb(0x11) + b"\x01" + uleb(0x03) + uleb(0x08) + b"\x00\x00"
#             + uleb(2) + uleb(0x2e) + b"\x01" + uleb(0x03) + uleb(0x08)
#             + uleb(0x11) + uleb(0x01) + uleb(0x12) + uleb(0x07) + b"\x00\x00"
#             + uleb(3) + uleb(0x34) + b"\x00" + uleb(0x03) + uleb(0x08)
#             + uleb(0x02) + uleb(0x17) + b"\x00\x00"
#             + b"\x00")
#   names = [".debug_loclists", ".debug_info", ".debug_abbrev", ".shstrtab"]
#   shstr = b"\x00"
#   name_off = {}
#   for n in names:
#       name_off[n] = len(shstr)
#       shstr += n.encode() + b"\x00"
#   out = bytearray(64)
#   loc_at = len(out); out += loclists
#   while len(out) % 8: out += b"\x00"
#   info_at = len(out); out += info
#   abbrev_at = len(out); out += abbrev
#   shstr_at = len(out); out += shstr
#   while len(out) % 8: out += b"\x00"
#   shoff = len(out)
#   def sh(name, typ, off, size, align=1):
#       return struct.pack("<IIQQQQIIQQ", name, typ, 0, 0, off, size, 0, 0, align, 0)
#   out += (bytes(64)
#           + sh(name_off[".debug_loclists"], 1, loc_at, len(loclists))
#           + sh(name_off[".debug_info"], 1, info_at, len(info))
#           + sh(name_off[".debug_abbrev"], 1, abbrev_at, len(abbrev))
#           + sh(name_off[".shstrtab"], 3, shstr_at, len(shstr)))
#   ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
#   out[0:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, 1, 62, 1, 0, 0,
#                           shoff, 0, 64, 0, 0, 64, 5, 4)
#   open(sys.argv[1], "wb").write(bytes(out))

testfiles testfile-loclist-block-length

testrun_compare ${abs_top_builddir}/tests/loclist-block-length testfile-loclist-block-length <<\EOF
dwarf_getlocation_addr: -1
error: invalid DWARF
EOF
