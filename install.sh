#!/bin/sh
# Install venus-s2-tools in /data/venus-s2-tools on a GX, or update it there:
#   curl -fsSL https://raw.githubusercontent.com/victronenergy/venus-s2-tools/main/install.sh | sh
# Another branch, tag or commit: ... | sh -s <ref>
set -eu
repo=${REPO:-victronenergy/venus-s2-tools}
ref=${1:-main}
dest=${DEST:-/data/venus-s2-tools}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() {  # <owner/repo> <ref> <folder>
	mkdir -p "$3"
	curl -fsSL "https://codeload.github.com/$1/tar.gz/$2" | tar -xzf - -C "$3" --strip-components=1
}

# The commit the ref points to now, so that all downloads match and VERSION names it
sha=$(curl -fsSL -H 'Accept: application/vnd.github.sha' "https://api.github.com/repos/$repo/commits/$ref")
fetch "$repo" "$sha" "$tmp/src"

# GitHub's archives leave submodules empty: fetch each at the commit the repo pins it to.
curl -fsSL "https://api.github.com/repos/$repo/git/trees/$sha?recursive=1" | python3 -c '
import configparser, json, sys
urls = configparser.ConfigParser()
urls.read(sys.argv[1])
pinned = {e["path"]: e["sha"] for e in json.load(sys.stdin)["tree"] if e["type"] == "commit"}
for s in urls.sections():
    url = urls[s]["url"].removeprefix("https://github.com/").removesuffix(".git")
    print(urls[s]["path"], url, pinned[urls[s]["path"]])
' "$tmp/src/.gitmodules" | while read -r path sub pin; do
	fetch "$sub" "$pin" "$tmp/src/$path"
done

# Venus OS has no install command; the Makefile only uses "install -d <folders>" and
# "install -m <mode> <files> <folder>".
if ! command -v install >/dev/null; then
	mkdir "$tmp/bin"
	cat > "$tmp/bin/install" <<'EOF'
#!/bin/sh
[ "$1" = -d ] && shift && exec mkdir -p "$@"
mode=$2; shift 2
for dir; do :; done
cp "$@"
while [ $# -gt 1 ]; do chmod "$mode" "$dir/${1##*/}"; shift; done
EOF
	chmod +x "$tmp/bin/install"
	PATH=$tmp/bin:$PATH
fi

rm -rf "$dest/ext"
make -s -C "$tmp/src" install DESTDIR= bindir="$dest"
echo "$sha" > "$dest/VERSION"
echo "Installed venus-s2-tools $ref ($sha) in $dest"
