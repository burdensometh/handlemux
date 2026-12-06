#!/bin/sh
# Generate a v1 sample where one socket cookie is reused across accept
# generations.  A migration must key identity by (generation, cookie), so the
# two abc groups become distinct hmx2 identities.
set -eu
out=${1:-receipts-v1-crossgen.tsv}
printf '# Produced by fixtures/legacy/write-v1-crossgen.sh; same cookie across generations must not merge.\n' > "$out"
printf '1\t1\t7\t0000000000000abc\tworker-old\tclaimed\n' >> "$out"
printf '1\t2\t7\t0000000000000abc\tworker-old\tdelivered:12\n' >> "$out"
printf '1\t3\t9\t0000000000000abc\tworker-next\tclaimed\n' >> "$out"
printf '1\t4\t9\t0000000000000abc\tworker-next\tclosed\n' >> "$out"
printf '1\t5\t8\t0000000000000def\tworker-next\tclosed\n' >> "$out"
