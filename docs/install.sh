#!/bin/sh
# Installs or upgrades dnstree the way this system prefers: Homebrew, a
# Debian, RPM or Alpine package, go install, or a plain binary.
#
#   curl -sSfL https://rafaeljusto.github.io/dnstree/install.sh | sh
#   curl -sSfL https://rafaeljusto.github.io/dnstree/install.sh | sh -s v2.15.0
#   wget -O- -nv https://rafaeljusto.github.io/dnstree/install.sh | sh -s -- -n
#
# POSIX sh, because it is piped into dash and busybox as often as into bash.
# Nothing runs until the last line, so a download cut short does nothing.

REPO=rafaeljusto/dnstree
GITHUB=https://github.com/$REPO
MODULE=github.com/rafaeljusto/dnstree/v2/cmd/dnstree
TAP=rafaeljusto/dnstree

usage() {
	cat <<EOF
$(icon 🌳 '')${BOLD}dnstree installer${RESET}

usage: install.sh [options] [version]

  version           a release tag such as v2.15.0, or latest (the default)

  -m, --method M    auto, brew, deb, rpm, apk, go or binary (default: auto)
  -b, --bin-dir D   where the binary method puts dnstree (default:
                    /usr/local/bin when writable, else ~/.local/bin)
  -f, --force       install even when this version is already there
  -n, --dry-run     say what would happen, and change nothing
  -q, --quiet       print warnings and errors only
  -d, --debug       trace every command
  -h, --help        print this help

auto upgrades dnstree where it already is, so the copy you run is the one
that moves. A first install takes Homebrew on macOS, the system package on
Linux, and a plain binary anywhere else.

environment: DNSTREE_METHOD, DNSTREE_BIN_DIR, NO_COLOR
EOF
}

# ── output ─────────────────────────────────────────────────────────────────

setup_style() {
	BOLD='' DIM='' RED='' GREEN='' YELLOW='' CYAN='' RESET='' EMOJI=''
	TO='->' MORE='...'
	if [ -t 2 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]; then
		esc=$(printf '\033')
		BOLD="${esc}[1m" DIM="${esc}[2m" RED="${esc}[31m" GREEN="${esc}[32m"
		YELLOW="${esc}[33m" CYAN="${esc}[36m" RESET="${esc}[0m"
	fi
	if [ -t 2 ]; then
		case ${LC_ALL:-${LC_CTYPE:-${LANG:-}}} in
		*[Uu][Tt][Ff]-8* | *[Uu][Tt][Ff]8*) EMOJI=1 TO='→' MORE='…' ;;
		esac
	fi
}

# icon prints the emoji on a UTF-8 terminal, and the ASCII stand-in elsewhere.
icon() {
	if [ -n "$EMOJI" ]; then printf '%s ' "$1"; else printf '%s' "$2"; fi
}

log() { [ -n "$QUIET" ] || printf '%s\n' "$*" >&2; }
step() { log "$(icon "$1" '==> ')${BOLD}$2${RESET}"; }
detail() { log "   $*"; }
row() { log "   ${DIM}$(printf '%-8s' "$1")${RESET} $2"; }
ok() { log "$(icon ✅ 'ok: ')${GREEN}$*${RESET}"; }
warn() { printf '%s\n' "$(icon ❗ 'warning: ')${YELLOW}$*${RESET}" >&2; }
die() {
	printf '%s\n' "$(icon ❌ 'error: ')${RED}$*${RESET}" >&2
	DIED=1
	exit 1
}

# finish runs on every exit, so that set -e never stops the script without
# saying so.
finish() {
	rc=$?
	rm -rf "$TMP"
	if [ "$rc" -ne 0 ] && [ "$rc" -ne 130 ] && [ -z "$DIED" ]; then
		printf '%s\n' "$(icon ❌ 'error: ')${RED}stopped: see the error above${RESET}" >&2
	fi
}

has() { command -v "$1" >/dev/null 2>&1; }

# run executes a command that changes the system, or only shows it under -n.
run() {
	if [ -n "$DRY_RUN" ]; then
		log "   ${DIM}would run:${RESET} ${CYAN}$*${RESET}"
		return 0
	fi
	"$@" && return 0
	rc=$?
	warn "$* failed with exit code $rc"
	return "$rc"
}

as_root() {
	if [ "$(id -u)" -eq 0 ]; then
		run "$@"
	elif has sudo; then
		[ -n "$DRY_RUN" ] || detail "$(icon 🔑 '')sudo may ask for your password"
		run sudo "$@"
	elif has doas; then
		run doas "$@"
	else
		die "this step needs root, and there is no sudo or doas: run the installer as root, or pass -m binary -b ~/.local/bin"
	fi
}

# writable says whether a directory, or the nearest one above it that exists,
# can be written to without root.
writable() {
	d=$1
	while [ ! -d "$d" ]; do d=$(dirname "$d"); done
	[ -w "$d" ]
}

# as_owner runs a command as root only when dir needs it.
as_owner() {
	dir=$1
	shift
	if writable "$dir"; then run "$@"; else as_root "$@"; fi
}

# ── network ────────────────────────────────────────────────────────────────

http_get() {
	if has curl; then
		curl -sSfL --retry 3 --proto '=https' --proto-redir '=https' -o "$2" "$1"
	elif has wget; then
		# wget follows a redirect to plain http, and --https-only does not stop
		# it outside recursive mode, so the hops it took are read afterwards
		# and the file is dropped, with status 3, if one went there.
		hops=$(wget -S -O "$2" "$1" 2>&1) || return
		if printf '%s\n' "$hops" | grep -qi '^ *location: *http:'; then
			rm -f "$2"
			return 3
		fi
	else
		die "this needs curl or wget: install one, and run it again"
	fi
}

# latest_tag reads the tag GitHub redirects releases/latest to, and asks the
# API only when that fails: the API allows 60 calls an hour per address, which
# a shared CI runner spends quickly.
latest_tag() {
	url=''
	if has curl; then
		url=$(curl -sSfLI -o /dev/null -w '%{url_effective}' "$GITHUB/releases/latest" 2>/dev/null) || url=''
	elif has wget; then
		url=$(wget -S --spider "$GITHUB/releases/latest" 2>&1 | sed -n 's/^ *[Ll]ocation: *\([^ ]*\).*/\1/p' | tail -n 1 | tr -d '\r')
	fi
	tag=${url##*/}
	case $tag in
	v[0-9]*)
		printf '%s\n' "$tag"
		return 0
		;;
	esac
	http_get "https://api.github.com/repos/$REPO/releases/latest" "$TMP/latest.json" 2>/dev/null || return 1
	sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$TMP/latest.json" | head -n 1
}

sha256() {
	if has sha256sum; then
		sha256sum "$1" | awk '{ print $1 }'
	elif has shasum; then
		shasum -a 256 "$1" | awk '{ print $1 }'
	elif has openssl; then
		openssl dgst -sha256 -r "$1" | awk '{ print $1 }'
	else
		die "found no sha256sum, shasum or openssl to check the download with: install one, and run it again"
	fi
}

# checksums.txt covers every file a release carries, so it is also the list of
# what the release has.
want_sum() {
	awk -v f="$1" '$2 == f || $2 == "*" f { print $1; exit }' "$TMP/checksums.txt"
}

has_asset() { [ -n "$(want_sum "$1")" ]; }

# fetch downloads one release file into $TMP and checks it against
# checksums.txt before anything uses it.
fetch() {
	name=$1
	step 📥 "downloading $name"
	[ -z "$DRY_RUN" ] || return 0
	http_get "$GITHUB/releases/download/$TAG/$name" "$TMP/$name" || {
		[ $? -ne 3 ] || die "$name was redirected to plain http, so nothing was installed: run it again with curl"
		die "could not download $name: check the network, and run it again"
	}
	want=$(want_sum "$name")
	got=$(sha256 "$TMP/$name")
	[ "$got" = "$want" ] ||
		die "$name does not match checksums.txt, so nothing was installed: the download is broken or was changed on the way"
	detail "$(icon 🔐 '')checksum matches ${DIM}sha256:$(printf '%.12s' "$got")$MORE${RESET}"
}

# ── this system ────────────────────────────────────────────────────────────

detect_platform() {
	OS=$(uname -s | tr '[:upper:]' '[:lower:]')
	case $OS in
	darwin | linux | freebsd) ;;
	mingw* | msys* | cygwin*) OS=windows ;;
	*) die "there is no build for $OS: try go install $MODULE@latest" ;;
	esac

	ARCH=$(uname -m)
	case $ARCH in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	armv7* | armv8l) ARCH=arm ;;
	*) die "there is no build for $ARCH: try go install $MODULE@latest" ;;
	esac

	# A shell under Rosetta says x86_64 on an Apple chip.
	if [ "$OS" = darwin ] && [ "$ARCH" = amd64 ] &&
		[ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
		ARCH=arm64
	fi
}

# version_of prints the bare version a dnstree binary reports, or nothing. A
# build between tags reports v2.20.0-3-gabc1234, which counts as v2.20.0.
version_of() {
	out=$(NO_COLOR=1 "$1" --version 2>/dev/null | head -n 1) || return 0
	v=${out#dnstree }
	v=${v#v}
	v=${v%%-*}
	case $v in
	'' | *[!0-9.]*) ;;
	*.*.*) printf '%s' "$v" ;;
	esac
}

# older succeeds when bare version $1 comes before $2.
older() {
	[ "$1" != "$2" ] || return 1
	first=$(printf '%s\n%s\n' "$1" "$2" | sort -t . -k 1,1n -k 2,2n -k 3,3n | head -n 1)
	[ "$first" = "$1" ]
}

go_bin() {
	has go || return 1
	d=$(go env GOBIN 2>/dev/null)
	[ -n "$d" ] || d="$(go env GOPATH 2>/dev/null | cut -d : -f 1)/bin"
	printf '%s' "$d"
}

# owner_of says which method put the dnstree at a path there.
owner_of() {
	p=$1
	if has brew && [ "$p" = "$(brew --prefix 2>/dev/null)/bin/dnstree" ]; then
		echo brew
		return
	fi
	# Fedora links /usr/sbin to /usr/bin, and finds the package there first.
	case $(canon "$p") in
	/usr/bin/dnstree | /bin/dnstree)
		if has dpkg-query && dpkg-query -W -f '${Status}' dnstree 2>/dev/null | grep -q ' installed'; then
			echo deb
			return
		fi
		if has apk && apk info -e dnstree >/dev/null 2>&1; then
			echo apk
			return
		fi
		if has rpm && rpm -q dnstree >/dev/null 2>&1; then
			echo rpm
			return
		fi
		;;
	esac
	gb=$(go_bin) || gb=''
	if [ -n "$gb" ] && [ "$p" = "$gb/dnstree" ]; then
		echo go
		return
	fi
	case $p in
	*/go/bin/dnstree) echo go ;;
	*) echo binary ;;
	esac
}

# canon resolves the directory of a path, so /bin/dnstree and
# /usr/bin/dnstree are one file where /bin links to /usr/bin.
canon() {
	d=$(cd -P "$(dirname "$1")" 2>/dev/null && pwd) || d=$(dirname "$1")
	printf '%s/%s\n' "$d" "$(basename "$1")"
}

# every_copy lists each dnstree on PATH, in the order the shell finds them.
every_copy() {
	old_ifs=$IFS
	IFS=:
	for d in $PATH; do
		[ -n "$d" ] || continue
		for f in "$d/dnstree" "$d/dnstree.exe"; do
			if [ -f "$f" ] && [ -x "$f" ]; then canon "$f"; fi
		done
	done | awk '!seen[$0]++'
	IFS=$old_ifs
}

detect_installed() {
	CUR_PATH=$(command -v dnstree 2>/dev/null) || CUR_PATH=''
	CUR_VERSION='' CUR_METHOD=''
	[ -n "$CUR_PATH" ] || return 0
	CUR_VERSION=$(version_of "$CUR_PATH")
	CUR_METHOD=$(owner_of "$CUR_PATH")
}

method_name() {
	case $1 in
	brew) echo Homebrew ;;
	deb) echo "Debian package" ;;
	rpm) echo "RPM package" ;;
	apk) echo "Alpine package" ;;
	go) echo "go install" ;;
	binary) echo "plain binary" ;;
	esac
}

choose_method() {
	case $METHOD in
	auto) ;;
	brew | deb | rpm | apk | go | binary)
		WHY="asked for"
		return
		;;
	*) die "unknown method $METHOD: use auto, brew, deb, rpm, apk, go or binary" ;;
	esac

	if [ -n "$CUR_METHOD" ]; then
		METHOD=$CUR_METHOD
		WHY="the copy on your PATH"
		return
	fi

	METHOD=binary
	WHY="works anywhere"
	case $OS in
	darwin)
		if has brew; then METHOD=brew WHY="Homebrew is here"; fi
		;;
	linux)
		if [ "$(id -u)" -ne 0 ] && ! has sudo && ! has doas; then
			WHY="a package needs root, and there is no sudo"
		elif has apk; then
			METHOD=apk WHY="apk is here"
		elif has dpkg; then
			METHOD=deb WHY="dpkg is here"
		elif has rpm && { has dnf || has yum || has zypper || has microdnf; }; then
			METHOD=rpm WHY="rpm is here"
		fi
		;;
	esac
	AUTO_PICKED=1
}

# asset_name prints the release file the method installs from.
asset_name() {
	case $1 in
	brew) echo dnstree.rb ;;
	deb) echo "dnstree_${BARE}_$(pkg_arch deb).deb" ;;
	rpm) echo "dnstree-${BARE}-1.$(pkg_arch rpm).rpm" ;;
	apk) echo "dnstree_${BARE}_$(pkg_arch apk).apk" ;;
	binary)
		if [ "$OS" = windows ]; then
			echo "dnstree_${TAG}_${OS}_${ARCH}.zip"
		else
			echo "dnstree_${TAG}_${OS}_${ARCH}.tar.gz"
		fi
		;;
	esac
}

# pkg_arch names this machine the way each package format does.
pkg_arch() {
	case $1:$ARCH in
	deb:arm) echo armhf ;;
	rpm:arm) echo armv7hl ;;
	apk:arm) echo armv7 ;;
	deb:*) echo "$ARCH" ;;
	*:amd64) echo x86_64 ;;
	*:arm64) echo aarch64 ;;
	esac
}

# ── installing ─────────────────────────────────────────────────────────────

install_brew() {
	has brew || die "found no brew: install Homebrew from https://brew.sh, or pass -m binary"
	fetch dnstree.rb
	# Homebrew no longer installs a formula from a file outside a tap, so the
	# formula goes into a tap of its own on this machine.
	tap_dir=$(brew --repository "$TAP")
	if [ ! -d "$tap_dir" ]; then
		step 🍺 "making the local tap $TAP"
		run brew tap-new --no-git "$TAP" >/dev/null
	fi
	run mkdir -p "$tap_dir/Formula"
	run cp "$TMP/dnstree.rb" "$tap_dir/Formula/dnstree.rb"

	step 🍺 "installing with Homebrew"
	export HOMEBREW_NO_AUTO_UPDATE=1
	if brew list --formula "$TAP/dnstree" >/dev/null 2>&1; then
		if [ -n "$CUR_VERSION" ] && older "$CUR_VERSION" "$BARE"; then
			run brew upgrade --formula "$TAP/dnstree"
		else
			run brew reinstall --formula "$TAP/dnstree"
		fi
	else
		run brew install --formula "$TAP/dnstree"
	fi
	TARGET="$(brew --prefix)/bin/dnstree"
}

install_package() {
	kind=$1
	name=$(asset_name "$kind")
	fetch "$name"
	step 📦 "installing $name"
	TARGET=/usr/bin/dnstree
	if [ -z "$AUTO_PICKED" ]; then
		package_add "$kind" "$TMP/$name"
	elif ! package_add "$kind" "$TMP/$name"; then
		warn "the package manager refused $name: installing the plain binary"
		METHOD=binary
		install_binary
	fi
}

# The packages are not signed: what vouches for them is checksums.txt, which
# fetch has already checked, as it does for the binary.
package_add() {
	case $1 in
	deb) as_root dpkg -i "$2" ;;
	rpm) as_root rpm -U --oldpackage --replacepkgs --nosignature "$2" ;;
	apk) as_root apk add --allow-untrusted "$2" ;;
	esac
}

install_go() {
	has go || die "found no go toolchain: install Go from https://go.dev/dl, or pass -m binary"
	step 🐹 "building with go install"
	run go install "$MODULE@$TAG"
	TARGET="$(go_bin)/dnstree"
}

install_binary() {
	name=$(asset_name binary)
	fetch "$name"

	exe=dnstree
	[ "$OS" != windows ] || exe=dnstree.exe
	dir=$BIN_DIR
	if [ -z "$dir" ]; then
		if [ "$CUR_METHOD" = binary ] && [ "$METHOD" = binary ]; then
			dir=$(dirname "$CUR_PATH")
		elif [ "$OS" = windows ]; then
			dir=$HOME/bin
		elif [ "$(id -u)" -eq 0 ] || [ -w /usr/local/bin ]; then
			dir=/usr/local/bin
		else
			dir=$HOME/.local/bin
		fi
	fi
	TARGET=$dir/$exe

	step 📂 "unpacking into $dir"
	if [ -z "$DRY_RUN" ]; then
		mkdir -p "$TMP/x"
		case $name in
		*.zip)
			has unzip || die "found no unzip to open $name: install it, and run it again"
			unzip -q -o "$TMP/$name" -d "$TMP/x"
			;;
		*) tar -xzf "$TMP/$name" -C "$TMP/x" ;;
		esac
		[ -f "$TMP/x/$exe" ] || die "$name holds no $exe: please report it at $GITHUB/issues"
	fi

	# Copied beside the old binary, then renamed over it: macOS kills a signed
	# binary that is rewritten in place.
	as_owner "$dir" mkdir -p "$dir"
	as_owner "$dir" cp "$TMP/x/$exe" "$dir/.$exe.new"
	as_owner "$dir" chmod 0755 "$dir/.$exe.new"
	as_owner "$dir" mv -f "$dir/.$exe.new" "$TARGET"

	# The man page goes beside the binary's prefix, when there is one.
	case $dir in
	*/bin)
		[ "$OS" != windows ] || return 0
		man=$(dirname "$dir")/share/man/man1
		if { as_owner "$man" mkdir -p "$man" && as_owner "$man" cp "$TMP/x/dnstree.1" "$man/dnstree.1"; }; then
			MAN=1
		else
			warn "could not put the man page in $man: dnstree --help says the same"
		fi
		;;
	esac
}

# ── after ──────────────────────────────────────────────────────────────────

verify() {
	if [ -n "$DRY_RUN" ]; then
		ok "dry run done: nothing changed"
		return
	fi

	got=$(version_of "$TARGET")
	if [ -z "$got" ] && [ "$METHOD" = go ]; then
		# Releases before the build information was read report dev.
		detail "$(icon 💬 '')go install built $TAG, which says dev when asked for its version"
	elif [ "$got" != "$BARE" ]; then
		warn "$TARGET says ${got:-nothing} when asked for its version, not $BARE: run it to see why"
		return
	fi

	hash -r 2>/dev/null || true
	first=$(command -v dnstree 2>/dev/null) || first=''
	dir=$(dirname "$TARGET")
	if [ -z "$first" ]; then
		warn "$dir is not on your PATH: add  export PATH=\"$dir:\$PATH\"  to your shell profile"
	elif [ "$(canon "$first")" != "$(canon "$TARGET")" ]; then
		other=$(version_of "$first")
		warn "your PATH finds $first${other:+ (v$other)} first: remove it, or put $dir ahead of it"
	fi

	log ''
	log "$(icon 🎉 '')${BOLD}${GREEN}dnstree $TAG is ready${RESET} ${DIM}($TARGET)${RESET}"
	log ''
	log "   try it:   ${CYAN}dnstree www.example.com A${RESET}"
	if [ "$METHOD" != go ] && { [ "$METHOD" != binary ] || [ -n "${MAN:-}" ]; }; then
		log "   manual:   ${CYAN}man dnstree${RESET}"
	fi
	log "   guide:    ${CYAN}$GITHUB/tree/main/docs/guide${RESET}"
}

# ── main ───────────────────────────────────────────────────────────────────

parse_args() {
	while [ $# -gt 0 ]; do
		case $1 in
		-m | --method)
			[ $# -ge 2 ] || die "$1 needs a method: auto, brew, deb, rpm, apk, go or binary"
			METHOD=$2
			shift
			;;
		--method=*) METHOD=${1#*=} ;;
		-b | --bin-dir)
			[ $# -ge 2 ] || die "$1 needs a directory"
			BIN_DIR=$2
			shift
			;;
		--bin-dir=*) BIN_DIR=${1#*=} ;;
		-f | --force) FORCE=1 ;;
		-n | --dry-run) DRY_RUN=1 ;;
		-q | --quiet) QUIET=1 ;;
		-d | --debug) DEBUG=1 ;;
		-h | --help)
			usage
			exit 0
			;;
		--) ;;
		-*) die "unknown option $1: see install.sh -h" ;;
		*)
			[ -z "$WANT" ] || die "one version at a time: got $WANT and $1"
			WANT=$1
			;;
		esac
		shift
	done
}

resolve_version() {
	case $WANT in
	'' | latest)
		TAG=$(latest_tag) || TAG=''
		[ -n "$TAG" ] || die "could not find the latest release: check the network, or name a version such as v2.15.0"
		;;
	v*) TAG=$WANT ;;
	*) TAG=v$WANT ;;
	esac
	BARE=${TAG#v}
	case $BARE in
	*[!0-9.]* | *..* | .* | *.) die "${WANT:-$TAG} is not a version: name a tag such as v2.15.0, or latest" ;;
	*.*.*.*) die "${WANT:-$TAG} is not a version: name a tag such as v2.15.0, or latest" ;;
	*.*.*) ;;
	*) die "${WANT:-$TAG} is not a version: name a tag such as v2.15.0, or latest" ;;
	esac
}

main() {
	set -eu
	METHOD=${DNSTREE_METHOD:-auto} BIN_DIR=${DNSTREE_BIN_DIR:-}
	WANT='' FORCE='' DIED='' DRY_RUN='' QUIET='' DEBUG='' AUTO_PICKED='' WHY='' MAN=''
	setup_style
	parse_args "$@"
	[ -z "$DEBUG" ] || set -x

	TMP=$(mktemp -d 2>/dev/null || mktemp -d -t dnstree)
	trap finish EXIT
	trap 'exit 130' INT TERM

	log "$(icon 🌳 '')${BOLD}dnstree installer${RESET}"
	log ''

	detect_platform
	resolve_version
	detect_installed
	choose_method

	http_get "$GITHUB/releases/download/$TAG/checksums.txt" "$TMP/checksums.txt" 2>/dev/null || {
		[ $? -ne 3 ] || die "checksums.txt was redirected to plain http, so nothing was installed: run it again with curl"
		die "found no release $TAG: see $GITHUB/releases for the ones there are"
	}

	# An old release, or this machine, may lack the package the system would
	# prefer; a plain binary is in every release.
	if [ "$METHOD" != go ] && ! has_asset "$(asset_name "$METHOD")"; then
		if [ -n "$AUTO_PICKED" ]; then
			warn "$TAG has no $(method_name "$METHOD") for $OS/$ARCH: installing the plain binary"
			METHOD=binary WHY="no package to use"
		fi
		has_asset "$(asset_name "$METHOD")" ||
			die "$TAG has no $(method_name "$METHOD") for $OS/$ARCH: see $GITHUB/releases/tag/$TAG, or pass another -m"
	fi

	label=$TAG
	[ -n "$WANT" ] && [ "$WANT" != latest ] || label="$TAG (latest)"
	row system "$OS/$ARCH"
	row wants "$label"
	if [ -n "$CUR_PATH" ]; then
		have="a build with no version"
		[ -z "$CUR_VERSION" ] || have=v$CUR_VERSION
		row found "$have ${DIM}at $CUR_PATH ($(method_name "$CUR_METHOD"))${RESET}"
		every_copy | while IFS= read -r f; do
			[ "$f" = "$(canon "$CUR_PATH")" ] || row also "${DIM}$f, hidden behind the one above${RESET}"
		done
	else
		row found "nothing yet"
	fi
	row method "$(method_name "$METHOD") ${DIM}($WHY)${RESET}"
	[ -z "$DRY_RUN" ] || row mode "${YELLOW}dry run${RESET}"
	log ''

	if [ -z "$FORCE" ] && [ "$METHOD" = "$CUR_METHOD" ] && [ "$CUR_VERSION" = "$BARE" ]; then
		ok "dnstree $TAG is already installed: nothing to do (pass -f to install it again)"
		return 0
	fi
	if [ "$METHOD" = "$CUR_METHOD" ] && [ -n "$CUR_VERSION" ]; then
		if older "$CUR_VERSION" "$BARE"; then
			step ⏫ "upgrading v$CUR_VERSION $TO $TAG"
		elif older "$BARE" "$CUR_VERSION"; then
			step ⏬ "downgrading v$CUR_VERSION $TO $TAG"
		fi
	fi

	case $METHOD in
	brew) install_brew ;;
	deb | rpm | apk) install_package "$METHOD" ;;
	go) install_go ;;
	binary) install_binary ;;
	esac

	verify
}

main "$@"
