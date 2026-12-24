#!/bin/sh
# @file fetch.sh
# @brief Downloads the tools shellwatch is compared with, at pinned versions and SHA-256 sums, and unpacks them
#        under bin/cmp. Nothing is installed and nothing is run.
# @author Santiago Caicedo
#
# Usage: test/corpus/compare/fetch.sh [directory]

set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
dest=${1:-$root/bin/cmp}
mkdir -p "$dest/dl"
dest=$(CDPATH='' cd -- "$dest" && pwd)
dl=$dest/dl

# get URL FILE SHA256 downloads a file, unless it is already there, and checks it.
get() {
	if [ ! -f "$dl/$2" ]; then
		curl -fsSL --retry 3 -o "$dl/$2.part" "$1"
		mv "$dl/$2.part" "$dl/$2"
	fi
	echo "$3  $dl/$2" | sha256sum -c - >/dev/null || {
		echo "$2 does not have the expected SHA-256 sum" >&2
		exit 1
	}
}

# unpack ARCHIVE DIRECTORY replaces a directory with what an archive holds, without its top directory.
unpack() {
	rm -rf "$2"
	mkdir -p "$2"
	tar -xzf "$1" -C "$2" --strip-components=1 --no-same-owner
}

# Falco 0.45.2, which brings the stable rules 5.2.0.
get https://download.falco.org/packages/bin/x86_64/falco-0.45.2-x86_64.tar.gz falco-0.45.2-x86_64.tar.gz \
	b2e9961e51601095765c6c644329673e6af2f06c02357d0e77da0f680e4910da
unpack "$dl/falco-0.45.2-x86_64.tar.gz" "$dest/falco"

# The rules of lower maturity that Falco publishes and does not ship, at the commit of falco-rules-5.2.0.
rules=https://raw.githubusercontent.com/falcosecurity/rules/80880bd59906ee9619dedc6cd60f6603252052f6/rules
get $rules/falco-incubating_rules.yaml falco-incubating_rules.yaml \
	47bf87041e2f39ca336e7acf1ae4e6183771a92e81031f367d01f2b49cabe1ac
get $rules/falco-sandbox_rules.yaml falco-sandbox_rules.yaml \
	f05ad34f07c43930932ea6dd84c08a37bc8e5ba9f88901ca091ff1b52b3f33d3
mkdir -p "$dest/falco/extra-rules"
cp "$dl/falco-incubating_rules.yaml" "$dl/falco-sandbox_rules.yaml" "$dest/falco/extra-rules/"

# Tetragon 1.8.0.
get https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz tetragon-v1.8.0-amd64.tar.gz \
	e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59
unpack "$dl/tetragon-v1.8.0-amd64.tar.gz" "$dest/tetragon"

# Example policies of the Tetragon repository, at v1.8.0, unmodified: examples/tracingpolicy/.
policies=https://raw.githubusercontent.com/cilium/tetragon/v1.8.0/examples/tracingpolicy
mkdir -p "$dest/tetragon/policies"
while read -r name sum; do
	get "$policies/$name.yaml" "$name.yaml" "$sum"
	cp "$dl/$name.yaml" "$dest/tetragon/policies/"
done <<'POLICIES'
tcp-connect 768dc369a7c4f1c07a0eb2b7121b1667a3cf341e33a8a0d34631486441d9cd76
tcp-accept 460454d1813e9b96a6bd496c7250d104b3c9e39d2079d219404aa1420661c7a3
tcp-listen 95e0379f1cc0100c0a1bdca140bf4ac13a8ac5416e9830557bda30ddcc50cf43
security-socket-connect 421e685f595717a17cc8ab1e2088bcad1fd8bfccdaafde2b26f7d8961ba71d59
POLICIES

# Tracee 0.24.1, taken from its official image (aquasec/tracee:0.24.1, linux/amd64) and not from the release
# archive: the signatures in that archive are a plugin that the program next to them cannot load.
# The image is read from the registry, so no container engine is needed; every layer is named by its digest.
layers='f637881d1138581d892d9eb942c56e0ccc7758fe3bdc0f1e6cd66059fdfd8185
5441cce885e81aaef20453ac5dc7b022b4dbfdf4a4b3def7c65e5570e06b36ff
2297d7bc0ce21e9af184668094a4b5deb99c0250db1176068da5ff0ab280e3e2
5231bf08b5922d4fed85292cbc2c4925f8925cfae9eaca0fdebf379309fe2e82
66cd4222139d9e7df59805ab4e305c0a50c6fb4f30ecc59f46bf4aaa64c54eb9
c155a885dd1c2ad72ca720b3bc024d57a04c351067a409cc5ac86e5fa1709c64
f6ee7dde737bcd8bbaefb1c10ed60e8ff9a2b9442636955654ba395af4b84b18
a5d395a0fee9eeba483be108a52ea310576f046e48f7bf0fc98e909d22b172a5
55803a7cc2af1cf03135893e738211113ab37c15bb5ceb8c325c74c38cd37095
7896cf58ab9dee251cf8c904c458917ada8221ffc416ff9304aac0de777b1627
6421944a60f7cb03a27c375fa0e58a6719d6f013cf3d6e98f29116bca0431c31
9f212585759d49f98410a0df2f9bb582fb889a1ae860beb6cfb7560a381ceeb3'
token=$(curl -fsSL "https://auth.docker.io/token?service=registry.docker.io&scope=repository:aquasec/tracee:pull" |
	sed -n 's/.*"token" *: *"\([^"]*\)".*/\1/p')
rm -rf "$dest/tracee"
mkdir -p "$dest/tracee"
for layer in $layers; do
	file=tracee-layer-$layer.tar.gz
	if [ ! -f "$dl/$file" ]; then
		curl -fsSL --retry 3 -H "Authorization: Bearer $token" -o "$dl/$file.part" \
			"https://registry-1.docker.io/v2/aquasec/tracee/blobs/sha256:$layer"
		mv "$dl/$file.part" "$dl/$file"
	fi
	get "" "$file" "$layer"
	tar -xzf "$dl/$file" -C "$dest/tracee" --no-same-owner --exclude='dev/*'
done

echo "the tools are in $dest"
