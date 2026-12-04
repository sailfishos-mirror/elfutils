/* Conversion functions for versioning information.
   Copyright (C) 2006, 2007 Red Hat, Inc.
   Copyright (C) 2023, 2026 Mark J. Wielaard <mark@klomp.org>
   This file is part of elfutils.
   Written by Ulrich Drepper <drepper@redhat.com>, 2006.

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

#include <gelf.h>

#include "libelfP.h"


static void
elf_cvt_gnuhash (void *d, const void *s, size_t len, int encode)
{
  char *dest = d;
  const char *src = s;
  size_t size = len;

  /* First four control words, 32 bits.  */
  for (unsigned int cnt = 0; cnt < 4; ++cnt)
    {
      if (len < 4)
	goto done;
      STORE (32, dest + cnt * sizeof (Elf32_Word),
	     bswap_32 (FETCH (32, src + cnt * sizeof (Elf32_Word))));
      len -= 4;
    }

  Elf32_Word bitmask_words = (encode
			      ? FETCH (32, src + 2 * sizeof (Elf32_Word))
			      : FETCH (32, dest + 2 * sizeof (Elf32_Word)));

  /* Now the 64 bit words.  */
  dest += 4 * sizeof (Elf32_Word);
  src += 4 * sizeof (Elf32_Word);
  for (unsigned int cnt = 0; cnt < bitmask_words; ++cnt)
    {
      if (len < 8)
	goto done;
      STORE (64, dest + cnt * sizeof (Elf64_Xword),
	     bswap_64 (FETCH (64, src + cnt * sizeof (Elf64_Xword))));
      len -= 8;
    }

  /* The rest are 32 bit words again.  */
  src += bitmask_words * sizeof (Elf64_Xword);
  dest += bitmask_words * sizeof (Elf64_Xword);
  while (len >= 4)
    {
      STORE (32, dest, bswap_32 (FETCH (32, src)));
      dest += 4;
      src += 4;
      len -= 4;
    }

 done:
  /* If there are any bytes left, we weren't able to convert the
     partial structures, just copy them over. */
  if (len > 0)
    memmove (d + size - len, s + size - len, len);
}
