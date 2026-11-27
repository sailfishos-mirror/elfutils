#!/usr/bin/env bash
# Copyright (C) 2026 Red Hat, Inc.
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

. $srcdir/debuginfod-subr.sh

# for test case debugging, uncomment:
set -x
unset VALGRIND_CMD

########################################################################
# Test that a server which failed to resolve or connect is skipped for
# a while, instead of costing a timeout on every query.
# set base to a unique multiple of 100 not used in any other
# 'run-debuginfod-*' test
base=15000
get_ports

export DEBUGINFOD_CACHE_PATH=${PWD}/.client_cache
tempfiles $DEBUGINFOD_CACHE_PATH
# Nothing is listening here, so connection attempts are refused.  A
# reserved, blackholed address such as TEST-NET-1 (192.0.2.1, RFC 5737)
# would also do and wouldn't need get_ports, but it would make the test
# wait for the connect timeout (or depend on a default route), and a
# proxy in the environment could intercept it.
export DEBUGINFOD_URLS="http://127.0.0.1:$PORT1"
export DEBUGINFOD_TIMEOUT=1
buildid=0123456789abcdef0123456789abcdef01234567

# The first query fails, and remembers that the server is unreachable.
if env LD_LIBRARY_PATH=$ldpath ${abs_builddir}/../debuginfod/debuginfod-find \
       debuginfo $buildid; then
  echo "first query unexpectedly succeeded"
  exit 1
fi
if ! compgen -G "$DEBUGINFOD_CACHE_PATH/unreachable.*" > /dev/null; then
  echo "no unreachable marker created"
  exit 1
fi

# The next query skips the server instead of trying to connect again.
env LD_LIBRARY_PATH=$ldpath DEBUGINFOD_VERBOSE=1 \
    ${abs_builddir}/../debuginfod/debuginfod-find debuginfo $buildid 2>&1 \
  | grep -q "recently unreachable, skipping"

# With $DEBUGINFOD_UNREACHABLE_TTL disabled, the server is queried again.
if env LD_LIBRARY_PATH=$ldpath DEBUGINFOD_UNREACHABLE_TTL=0 \
       DEBUGINFOD_VERBOSE=1 \
       ${abs_builddir}/../debuginfod/debuginfod-find debuginfo $buildid 2>&1 \
     | grep -q "recently unreachable, skipping"; then
  echo "server skipped although DEBUGINFOD_UNREACHABLE_TTL=0"
  exit 1
fi

exit 0
