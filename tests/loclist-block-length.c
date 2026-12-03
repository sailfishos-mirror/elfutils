/* This file is part of elfutils.
   This file is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   elfutils is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.  */

#include <config.h>
#include <dwarf.h>
#include ELFUTILS_HEADER(dw)
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

/* The variable's single .debug_loclists entry does not cover address
   0x1000, so dwarf_getlocation_addr skips it.  Its block length runs
   past the end of the section.  That must be rejected before the entry
   is skipped, instead of moving the read position back before the
   entry.  See run-loclist-block-length.sh for the input file.  */

int
main (int argc, char **argv)
{
  if (argc != 2)
    {
      fprintf (stderr, "Usage: %s FILE\n", argv[0]);
      return 2;
    }

  int fd = open (argv[1], O_RDONLY);
  if (fd < 0)
    {
      perror (argv[1]);
      return 2;
    }

  Dwarf *dbg = dwarf_begin (fd, DWARF_C_READ);
  if (dbg == NULL)
    {
      fprintf (stderr, "dwarf_begin: %s\n", dwarf_errmsg (-1));
      return 2;
    }

  /* The compile unit DIE follows the 12-byte DWARF 5 unit header.  Its
     child is the subprogram, and the subprogram's child is the variable.  */
  Dwarf_Die cudie, funcdie, vardie;
  if (dwarf_offdie (dbg, 12, &cudie) == NULL
      || dwarf_child (&cudie, &funcdie) != 0
      || dwarf_child (&funcdie, &vardie) != 0)
    {
      fprintf (stderr, "DIE lookup: %s\n", dwarf_errmsg (-1));
      return 2;
    }

  Dwarf_Attribute attr;
  if (dwarf_attr (&vardie, DW_AT_location, &attr) == NULL)
    {
      fprintf (stderr, "dwarf_attr: %s\n", dwarf_errmsg (-1));
      return 2;
    }

  Dwarf_Op *expr[1];
  size_t exprlen[1];
  int res = dwarf_getlocation_addr (&attr, 0x1000, expr, exprlen, 1);
  printf ("dwarf_getlocation_addr: %d\n", res);
  if (res < 0)
    printf ("error: %s\n", dwarf_errmsg (-1));

  dwarf_end (dbg);
  close (fd);
  return 0;
}
