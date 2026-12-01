/* Conversion functions for versioning information.
   Copyright (C) 1998, 1999, 2000, 2002, 2003, 2015 Red Hat, Inc.
   Copyright (C) 2022, 2026 Mark J. Wielaard <mark@klomp.org>
   This file is part of elfutils.
   Written by Ulrich Drepper <drepper@redhat.com>, 1998.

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
elf_cvt_Verdef (void *dest, const void *src, size_t len, int encode)
{
  /* We have two different record types: ElfXX_Verndef and ElfXX_Verdaux.
     To recognize them we have to walk the data structure and convert
     them one after the other.  The ENCODE parameter specifies whether
     we are encoding or decoding.  When we are encoding we can immediately
     use the data in the buffer; if not, we have to decode the data before
     using it.  */
  size_t def_offset = 0;
  char *ddest;
  const char *dsrc;

  /* We rely on the types being all the same size.  */
  eu_static_assert (sizeof (GElf_Verdef) == sizeof (Elf32_Verdef));
  eu_static_assert (sizeof (GElf_Verdaux) == sizeof (Elf32_Verdaux));
  eu_static_assert (sizeof (GElf_Verdef) == sizeof (Elf64_Verdef));
  eu_static_assert (sizeof (GElf_Verdaux) == sizeof (Elf64_Verdaux));

  if (len == 0)
    return;

  /* Below we rely on the next field offsets to be correct, start by
     copying over all data as is in case some data isn't translated.
     We don't want to leave (undefined) garbage in the dest buffer.  */
  memmove (dest, src, len);

  do
    {
      size_t aux_offset;
      const char *asrc;

      /* Test for correct offset.  */
      if (def_offset > len
	  || len - def_offset < sizeof (GElf_Verdef))
	return;

      /* Work the tree from the first record.  */
      ddest = (char *) dest + def_offset;
      dsrc = (const char *) src + def_offset;

      /* Decode first if necessary.  */
      if (! encode)
	{
	  STORE (16, ddest + offsetof (GElf_Verdef, vd_version),
		 bswap_16 (FETCH (16,
				  dsrc + offsetof (GElf_Verdef, vd_version))));
	  STORE (16, ddest + offsetof (GElf_Verdef, vd_flags),
		 bswap_16 (FETCH (16,
				  dsrc + offsetof (GElf_Verdef, vd_flags))));
	  STORE (16, ddest + offsetof (GElf_Verdef, vd_ndx),
		 bswap_16 (FETCH (16,
				  dsrc + offsetof (GElf_Verdef, vd_ndx))));
	  STORE (16, ddest + offsetof (GElf_Verdef, vd_cnt),
		 bswap_16 (FETCH (16,
				  dsrc + offsetof (GElf_Verdef, vd_cnt))));
	  STORE (32, ddest + offsetof (GElf_Verdef, vd_hash),
		 bswap_32 (FETCH (32,
				  dsrc + offsetof (GElf_Verdef, vd_hash))));
	  STORE (32, ddest + offsetof (GElf_Verdef, vd_aux),
		 bswap_32 (FETCH (32,
				  dsrc + offsetof (GElf_Verdef, vd_aux))));
	  STORE (32, ddest + offsetof (GElf_Verdef, vd_next),
		 bswap_32 (FETCH (32,
				  dsrc + offsetof (GElf_Verdef, vd_next))));

	  if (FETCH (32, ddest + offsetof (GElf_Verdef, vd_aux))
	      > len - def_offset)
	    return;
	  aux_offset = def_offset;
	  aux_offset += FETCH (32, ddest + offsetof (GElf_Verdef, vd_aux));
	}
      else
	{
	  if (FETCH (32, dsrc + offsetof (GElf_Verdef, vd_aux))
	      > len - def_offset)
	    return;
	  aux_offset = def_offset;
	  aux_offset += FETCH (32, dsrc + offsetof (GElf_Verdef, vd_aux));
	}

      /* Handle all the auxiliary records belonging to this definition.  */
      do
	{
	  char *adest;

	  /* Test for correct offset.  */
	  if (aux_offset > len
	      || len - aux_offset < sizeof (GElf_Verdaux))
	    return;

	  adest = (char *) dest + aux_offset;
	  asrc = (const char *) src + aux_offset;

	  if (encode)
	    {
	      if (FETCH (32, asrc + offsetof (GElf_Verdaux, vda_next))
		  > len - aux_offset)
		return;
	      aux_offset += FETCH (32,
				   asrc + offsetof (GElf_Verdaux, vda_next));
	    }

	  STORE (32, adest + offsetof (GElf_Verdaux, vda_name),
		 bswap_32 (FETCH (32,
				  asrc + offsetof (GElf_Verdaux, vda_name))));
	  STORE (32, adest + offsetof (GElf_Verdaux, vda_next),
		 bswap_32 (FETCH (32,
				  asrc + offsetof (GElf_Verdaux, vda_next))));

	  if (! encode)
	    {
	      if (FETCH (32, adest + offsetof (GElf_Verdaux, vda_next))
		  > len - aux_offset)
		return;
	      aux_offset += FETCH (32,
				   adest + offsetof (GElf_Verdaux, vda_next));
	    }
	}
      while (FETCH (32, asrc + offsetof (GElf_Verdaux, vda_next)) != 0);

      /* Encode now if necessary.  */
      if (encode)
	{
	  if (FETCH (32, dsrc + offsetof (GElf_Verdef, vd_next))
	      > len - def_offset)
	    return;
	  def_offset += FETCH (32, dsrc + offsetof (GElf_Verdef, vd_next));

	  STORE (16, ddest + offsetof (GElf_Verdef, vd_version),
		 bswap_16 (FETCH (16,
				  dsrc + offsetof (GElf_Verdef, vd_version))));
	  STORE (16, ddest + offsetof (GElf_Verdef, vd_flags),
		 bswap_16 (FETCH (16,
				  dsrc + offsetof (GElf_Verdef, vd_flags))));
	  STORE (16, ddest + offsetof (GElf_Verdef, vd_ndx),
		 bswap_16 (FETCH (16,
				  dsrc + offsetof (GElf_Verdef, vd_ndx))));
	  STORE (16, ddest + offsetof (GElf_Verdef, vd_cnt),
		 bswap_16 (FETCH (16,
				  dsrc + offsetof (GElf_Verdef, vd_cnt))));
	  STORE (32, ddest + offsetof (GElf_Verdef, vd_hash),
		 bswap_32 (FETCH (32,
				  dsrc + offsetof (GElf_Verdef, vd_hash))));
	  STORE (32, ddest + offsetof (GElf_Verdef, vd_aux),
		 bswap_32 (FETCH (32,
				  dsrc + offsetof (GElf_Verdef, vd_aux))));
	  STORE (32, ddest + offsetof (GElf_Verdef, vd_next),
		 bswap_32 (FETCH (32,
				  dsrc + offsetof (GElf_Verdef, vd_next))));
	}
      else
	{
	  if (FETCH (32, ddest + offsetof (GElf_Verdef, vd_next))
	      > len - def_offset)
	    return;
	  def_offset += FETCH (32, ddest + offsetof (GElf_Verdef, vd_next));
	}
    }
  while (FETCH (32, dsrc + offsetof (GElf_Verdef, vd_next)) != 0);
}


static void
elf_cvt_Verneed (void *dest, const void *src, size_t len, int encode)
{
  /* We have two different record types: ElfXX_Verndef and ElfXX_Verdaux.
     To recognize them we have to walk the data structure and convert
     them one after the other.  The ENCODE parameter specifies whether
     we are encoding or decoding.  When we are encoding we can immediately
     use the data in the buffer; if not, we have to decode the data before
     using it.  */
  size_t need_offset = 0;
  char *ndest;
  const char *nsrc;

  /* We rely on the types being all the same size.  */
  eu_static_assert (sizeof (GElf_Verneed) == sizeof (Elf32_Verneed));
  eu_static_assert (sizeof (GElf_Vernaux) == sizeof (Elf32_Vernaux));
  eu_static_assert (sizeof (GElf_Verneed) == sizeof (Elf64_Verneed));
  eu_static_assert (sizeof (GElf_Vernaux) == sizeof (Elf64_Vernaux));

  if (len == 0)
    return;

  /* Below we rely on the next field offsets to be correct, start by
     copying over all data as is in case some data isn't translated.
     We don't want to leave (undefined) garbage in the dest buffer.  */
  memmove (dest, src, len);

  do
    {
      size_t aux_offset;
      const char *asrc;

      /* Test for correct offset.  */
      if (need_offset > len
	  || len - need_offset < sizeof (GElf_Verneed))
	return;

      /* Work the tree from the first record.  */
      ndest = (char *) dest + need_offset;
      nsrc = (const char *) src + need_offset;

      /* Decode first if necessary.  */
      if (! encode)
	{
	  STORE (16, ndest + offsetof (GElf_Verneed, vn_version),
		 bswap_16 (FETCH (16,
				  nsrc + offsetof (GElf_Verneed, vn_version))));
	  STORE (16, ndest + offsetof (GElf_Verneed, vn_cnt),
		 bswap_16 (FETCH (16,
				  nsrc + offsetof (GElf_Verneed, vn_cnt))));
	  STORE (32, ndest + offsetof (GElf_Verneed, vn_file),
		 bswap_32 (FETCH (32,
				  nsrc + offsetof (GElf_Verneed, vn_file))));
	  STORE (32, ndest + offsetof (GElf_Verneed, vn_aux),
		 bswap_32 (FETCH (32,
				  nsrc + offsetof (GElf_Verneed, vn_aux))));
	  STORE (32, ndest + offsetof (GElf_Verneed, vn_next),
		 bswap_32 (FETCH (32,
				  nsrc + offsetof (GElf_Verneed, vn_next))));

	  if (FETCH (32, ndest + offsetof (GElf_Verneed, vn_aux))
	      > len - need_offset)
	    return;
	  aux_offset = need_offset;
	  aux_offset += FETCH (32, ndest + offsetof (GElf_Verneed, vn_aux));
	}
      else
	{
	  if (FETCH (32, nsrc + offsetof (GElf_Verneed, vn_aux))
	      > len - need_offset)
	    return;
	  aux_offset = need_offset;
	  aux_offset += FETCH (32, nsrc + offsetof (GElf_Verneed, vn_aux));
	}

      /* Handle all the auxiliary records belonging to this requirement.  */
      do
	{
	  char *adest;

	  /* Test for correct offset.  */
	  if (aux_offset > len
	      || len - aux_offset < sizeof (GElf_Vernaux))
	    return;

	  adest = (char *) dest + aux_offset;
	  asrc = (const char *) src + aux_offset;

	  if (encode)
	    {
	      if (FETCH (32, asrc + offsetof (GElf_Vernaux, vna_next))
		  > len - aux_offset)
		return;
	      aux_offset += FETCH (32,
				   asrc + offsetof (GElf_Vernaux, vna_next));
	    }

	  STORE (32, adest + offsetof (GElf_Vernaux, vna_hash),
		 bswap_32 (FETCH (32,
				  asrc + offsetof (GElf_Vernaux, vna_hash))));
	  STORE (16, adest + offsetof (GElf_Vernaux, vna_flags),
		 bswap_16 (FETCH (16,
				  asrc + offsetof (GElf_Vernaux, vna_flags))));
	  STORE (16, adest + offsetof (GElf_Vernaux, vna_other),
		 bswap_16 (FETCH (16,
				  asrc + offsetof (GElf_Vernaux, vna_other))));
	  STORE (32, adest + offsetof (GElf_Vernaux, vna_name),
		 bswap_32 (FETCH (32,
				  asrc + offsetof (GElf_Vernaux, vna_name))));
	  STORE (32, adest + offsetof (GElf_Vernaux, vna_next),
		 bswap_32 (FETCH (32,
				  asrc + offsetof (GElf_Vernaux, vna_next))));

	  if (! encode)
	    {
	      if (FETCH (32, adest + offsetof (GElf_Vernaux, vna_next))
		  > len - aux_offset)
		return;
	      aux_offset += FETCH (32,
				   adest + offsetof (GElf_Vernaux, vna_next));
	    }
	}
      while (FETCH (32, asrc + offsetof (GElf_Vernaux, vna_next)) != 0);

      /* Encode now if necessary.  */
      if (encode)
	{
	  if (FETCH (32, nsrc + offsetof (GElf_Verneed, vn_next))
	      > len - need_offset)
	    return;
	  need_offset += FETCH (32, nsrc + offsetof (GElf_Verneed, vn_next));

	  STORE (16, ndest + offsetof (GElf_Verneed, vn_version),
		 bswap_16 (FETCH (16,
				  nsrc + offsetof (GElf_Verneed, vn_version))));
	  STORE (16, ndest + offsetof (GElf_Verneed, vn_cnt),
		 bswap_16 (FETCH (16,
				  nsrc + offsetof (GElf_Verneed, vn_cnt))));
	  STORE (32, ndest + offsetof (GElf_Verneed, vn_file),
		 bswap_32 (FETCH (32,
				  nsrc + offsetof (GElf_Verneed, vn_file))));
	  STORE (32, ndest + offsetof (GElf_Verneed, vn_aux),
		 bswap_32 (FETCH (32,
				  nsrc + offsetof (GElf_Verneed, vn_aux))));
	  STORE (32, ndest + offsetof (GElf_Verneed, vn_next),
		 bswap_32 (FETCH (32,
				  nsrc + offsetof (GElf_Verneed, vn_next))));
	}
      else
	{
	  if (FETCH (32, ndest + offsetof (GElf_Verneed, vn_next))
	      > len - need_offset)
	    return;
	  need_offset += FETCH (32, ndest + offsetof (GElf_Verneed, vn_next));
	}
    }
  while (FETCH (32, nsrc + offsetof (GElf_Verneed, vn_next)) != 0);
}
