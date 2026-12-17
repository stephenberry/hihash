#!/bin/sh
# Downloads the word and URL lists the `compare` benchmark draws string keys from, into
# bench/data/ (gitignored). They are the lists foldhash's benchmarks use, pinned to one commit:
#   google-10000-english.txt  from https://github.com/first20hours/google-10000-english
#   urls-10000.txt            a sample of https://github.com/ada-url/url-various-datasets (top100)
set -eu
cd "$(dirname "$0")/../bench"
mkdir -p data
base="https://raw.githubusercontent.com/orlp/foldhash/77d8e3dae0d43abe65753e888b9e74efbe4ee3f7/benches"
for file in google-10000-english.txt urls-10000.txt; do
    if [ ! -s "data/$file" ]; then
        curl --fail --silent --show-error --location --output "data/$file" "$base/$file"
    fi
done
echo "bench/data/ is ready"
