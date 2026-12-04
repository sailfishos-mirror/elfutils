#!/bin/bash

# Create directory `./corpus` and put binary files containing raw .debug_line
# sections of binaries this script can find in the subtree of CWD.

rm -Ir corpus
mkdir -p corpus

for i in $(find . -type f -executable -exec file --mime-type {} + |\
           awk -F: '$0 ~ "application/x-executable" {print $1}'); do
    objcopy --dump-section .debug_line=corpus/$(basename "$i").fuzz "$i"
done

