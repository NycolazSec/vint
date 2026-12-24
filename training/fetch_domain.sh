#!/bin/sh
# Download the networking / system administration / defensive security
# sources whose licence was checked on 22-23 Dec 2026 (see
# corpus-domain/SOURCES.yaml). Raw files go to corpus-domain/src/; nothing
# here is redistributed. Run it again to resume: finished steps are skipped.
#
#   training/fetch_domain.sh > runs/fetch_domain.log 2>&1
cd "$(dirname "$0")/.." || exit 1
SRC=corpus-domain/src
mkdir -p "$SRC/deb"
touch corpus-domain/.metadata_never_index
log() { echo "$(date '+%F %T') $*"; }

# sparse <name> <github repo> <branch> <path>...: shallow clone of some folders.
sparse() {
  name=$1 repo=$2 branch=$3; shift 3
  [ -f "$SRC/$name/.fetched" ] && return 0
  log "clone $repo ($*)"
  rm -rf "$SRC/$name"
  git clone -q --depth 1 --filter=blob:none --sparse --branch "$branch" \
    "https://github.com/$repo" "$SRC/$name" &&
    git -C "$SRC/$name" sparse-checkout set --no-cone "$@" &&
    touch "$SRC/$name/.fetched" || log "FAILED $repo"
}

# get <file> <url>: plain download.
get() {
  [ -s "$SRC/$1" ] && return 0
  log "download $2"
  curl -fsSL --retry 3 -o "$SRC/$1.part" "$2" && mv "$SRC/$1.part" "$SRC/$1" || log "FAILED $2"
}

# deb <package> <pool dir>: newest .deb of a Debian package (man pages only are used).
deb() {
  pkg=$1 dir=$2
  ls "$SRC/deb/${pkg}_"*.deb > /dev/null 2>&1 && return 0
  file=$(curl -fsSL "https://deb.debian.org/debian/pool/main/$dir/" |
    grep -oE "\"${pkg}_[^\"]*_(all|amd64)\\.deb\"" | tr -d '"' | sort -V | tail -1)
  [ -n "$file" ] || { log "FAILED no .deb for $pkg"; return 0; }
  log "download $file"
  curl -fsSL --retry 3 -o "$SRC/deb/$file" "https://deb.debian.org/debian/pool/main/$dir/$file" ||
    log "FAILED $file"
}

sparse mdn_en mdn/content main /files/en-us/web/http/ /files/en-us/web/security/ /files/en-us/glossary/
sparse mdn_fr mdn/translated-content main /files/fr/web/http/ /files/fr/web/security/ /files/fr/glossary/
sparse apache apache/httpd 2.4.x /docs/manual/
sparse owasp OWASP/CheatSheetSeries master /cheatsheets/
sparse systemsapproach SystemsApproach/book master '/*.rst'
sparse cnp3 cnp3/ebook master '/*.rst' '/principles/' '/protocols/' '/exercises/'
sparse frr FRRouting/frr master /doc/user/
sparse prometheus prometheus/docs main /docs/ /content/
sparse k8s kubernetes/website main /content/en/docs/ /content/fr/docs/
sparse winserver MicrosoftDocs/windowsserverdocs main /WindowsServerDocs/networking/ /WindowsServerDocs/security/ /WindowsServerDocs/administration/
sparse freebsd freebsd/freebsd-doc main /documentation/content/en/books/handbook/

get cwec_latest.xml.zip https://cwe.mitre.org/data/xml/cwec_latest.xml.zip
get capec_latest.xml https://capec.mitre.org/data/xml/capec_latest.xml
get enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
get FranceTerme.xml http://www.franceterme.culture.gouv.fr/public/FranceTerme.xml

deb manpages m/manpages
deb manpages-fr m/manpages-l10n
deb openssh-client o/openssh
deb openssh-server o/openssh
deb nftables n/nftables
deb iptables i/iptables
deb tcpdump t/tcpdump
deb systemd s/systemd

log "fetch done"
