#!/bin/sh
set -eu
out=${1:-receipts-v1.tsv}
printf '# Produced by fixtures/legacy/write-v1.sh; v1 had no boot nonce or lease epoch.\n' > "$out"
printf '1\t1\t7\t0000000000000abc\tworker-old\tclaimed\n' >> "$out"
printf '1\t2\t7\t0000000000000abc\tworker-old\tdelivered:12\n' >> "$out"
printf '1\t3\t8\t0000000000000def\tworker-next\tclosed\n' >> "$out"
