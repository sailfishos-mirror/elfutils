/* Initialization of LoongArch specific backend library.
   Copyright (C) 2022 Hengqi Chen
   Copyright (C) 2023 OpenAnolis community LoongArch SIG.
   Copyright (C) 2023 Loongson Technology Corporation Limited.
   This file is part of elfutils.

   This file is free software; you can redistribute it and/or modify
   it under the terms of either

     * the GNU Lesser General Public License as published by the Free
       Software Foundation; either version 3 of the License, or (at
       your option) any later version

   or

     * the GNU General Public License as published by the Free
       Software Foundation; either version 2 of the License, or (at
       your option) any later version

   or both in parallel, as here.

   elfutils is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   General Public License for more details.

   You should have received copies of the GNU General Public License and
   the GNU Lesser General Public License along with this program.  If
   not, see <http://www.gnu.org/licenses/>.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#define BACKEND		loongarch_
#define RELOC_PREFIX	R_LARCH_
#include "libebl_CPU.h"
#include "libebl_PERF_FLAGS.h"

/* This defines the common reloc hooks based on loongarch_reloc.def.  */
#include "common-reloc.c"


Ebl *
loongarch_init (Elf *elf __attribute__ ((unused)),
	        GElf_Half machine __attribute__ ((unused)),
	        Ebl *eh)
{
  loongarch_init_reloc (eh);
  HOOK (eh, reloc_simple_type);
  HOOK (eh, machine_flag_check);
  HOOK (eh, register_info);
  HOOK (eh, core_note);
  HOOK (eh, abi_cfi);
  /* Only the 32 GPRs and 32 FPRs have DWARF register numbers allocated, and
     participate in unwinding.
     See "DWARF for the LoongArch(tm) Architecture", v20230425:
     https://github.com/loongson/la-abi-specs/blob/v2.50/ladwarf.adoc  */
  eh->frame_nregs = 64;
  HOOK (eh, check_special_symbol);
  HOOK (eh, set_initial_registers_tid);
  HOOK (eh, return_value_location);
  HOOK (eh, unwind);
  HOOK (eh, set_initial_registers_sample);
  eh->sp_dwarf_index = LOONGARCH_SP_DWARF_INDEX;
  eh->sp_perf_index = LOONGARCH_SP_PERF_INDEX;
  HOOK (eh, sample_sp_pc);
  /* sample_perf_regs_mapping is default ver: after reusing r0's DWARF
     register slot for PC, the DWARF register mapping happens to match the
     perf one  */
  eh->perf_frame_regs_mask = PERF_FRAME_REGISTERS_LOONGARCH;
  eh->unwind_frame_nregs = 13; /* see libebl_PERF_FLAGS.h for the list.  */

  return eh;
}
