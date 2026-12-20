#!/bin/sh
# okt installer: downloads a release binary, verifies it against SHA256SUMS and
# installs it to ${OKT_INSTALL_DIR:-$HOME/.local/bin}/okt. Never uses sudo and
# never edits shell rc files.
#
#   OKT_VERSION=v1.0.0   install this release instead of the latest
#   OKT_INSTALL_DIR=DIR  install into DIR (default: $HOME/.local/bin)
#   OKT_INSTALL_FROM=DIR offline install: read okt_<tag>_<os>_<arch> and
#                        SHA256SUMS from DIR (e.g. the output of `make dist`);
#                        requires OKT_VERSION
#   OKT_MANIFEST_SHA256=HEX  optional strict mode: the SHA-256 (64 lowercase hex) of the
#                        release SHA256SUMS file, obtained out of band from a trusted
#                        source; requires OKT_VERSION. SHA256SUMS is verified against it
#                        before it is parsed; the binary is still checked against it.
#   OKT_NO_BANNER=1      no banner
#   NO_COLOR=1           no colors (the banner is also off when stdout is not a TTY)
#
# Uninstall: rm ~/.local/bin/okt   (the profile in the config dir is separate)
set -eu

REPO="yuandrk/okt"

usage() {
	cat <<'EOF'
Usage: sh install.sh [--help]

Installs okt (read-only Okta CLI) to ${OKT_INSTALL_DIR:-$HOME/.local/bin}/okt.

Environment:
  OKT_VERSION=vX.Y.Z    release to install (default: latest)
  OKT_INSTALL_DIR=DIR   install directory (default: $HOME/.local/bin)
  OKT_INSTALL_FROM=DIR  offline: read the binary and SHA256SUMS from DIR
                        (e.g. dist/ from `make dist`); needs OKT_VERSION
  OKT_MANIFEST_SHA256=HEX
                        strict mode: expected SHA-256 of SHA256SUMS (64 lowercase
                        hex, from a trusted out-of-band source); needs OKT_VERSION
  OKT_NO_BANNER=1       do not print the banner
  NO_COLOR=1            do not use colors

The binary is always verified against SHA256SUMS before it is installed.
Private repository: install GitHub CLI and run `gh auth login` first.
Uninstall: rm ~/.local/bin/okt (the profile in the config dir is separate).
EOF
}

die() {
	printf 'okt install: %s\n' "$*" >&2
	exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

styled() {
	[ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]
}

# Paint one banner row: the three letters O K T and the key, each in its own
# 256-color shade for this row (top rows lighter, bottom rows deeper).
row() {
	printf '  %s[1;38;5;%sm%s%s[1;38;5;%sm%s%s[1;38;5;%sm%s%s[0m   %s[38;5;%sm%s%s[0m\n' \
		"$esc" "$1" "$2" "$esc" "$3" "$4" "$esc" "$5" "$6" "$esc" "$esc" "$7" "$8" "$esc"
}

banner() {
	[ -z "${OKT_NO_BANNER:-}" ] || return 0
	styled || return 0
	esc=$(printf '\033')
	printf '\n'
	row 219 ' ██████╗ ' 177 '██╗  ██╗' 123 '████████╗' 228 '    ▄▄████▄▄'
	row 213 '██╔═══██╗' 141 '██║ ██╔╝' 87 '╚══██╔══╝' 227 '  ▄██▀    ▀██▄'
	row 207 '██║   ██║' 135 '█████╔╝ ' 81 '   ██║   ' 221 '  ██   ◆    ██▄▄▄▄▄▄▄▄▄▄▄▄▄'
	row 201 '██║   ██║' 99 '██╔═██╗ ' 45 '   ██║   ' 220 '  ▀██▄    ▄██▀▀▀▀██▀▀▀██▀▀▀'
	row 165 '╚██████╔╝' 63 '██║  ██╗' 39 '   ██║   ' 214 '    ▀▀████▀▀     ▀▀   ▀▀'
	row 129 ' ╚═════╝ ' 57 '╚═╝  ╚═╝' 33 '   ╚═╝   ' 208 ''
	printf '\n  %s[1mexplain and audit Okta access from your terminal%s[0m %s[2m· read-only%s[0m\n\n' "$esc" "$esc" "$esc" "$esc"
}

# Next steps: a box on a terminal, plain lines otherwise.
hints() {
	if [ -z "${OKT_NO_BANNER:-}" ] && styled; then
		b="$esc[38;5;61m" c="$esc[1;38;5;87m" d="$esc[2m" r="$esc[0m"
		printf '  %s╭──────────────────────────────────────────╮%s\n' "$b" "$r"
		printf '  %s│%s  %sGet started%s     %s$ okt init%s              %s│%s\n' "$b" "$r" "$d" "$r" "$c" "$r" "$b" "$r"
		printf '  %s│%s  %sCheck setup%s     %s$ okt doctor%s            %s│%s\n' "$b" "$r" "$d" "$r" "$c" "$r" "$b" "$r"
		printf '  %s│%s  %sAll commands%s    %s$ okt --help%s            %s│%s\n' "$b" "$r" "$d" "$r" "$c" "$r" "$b" "$r"
		printf '  %s╰──────────────────────────────────────────╯%s\n\n' "$b" "$r"
		printf '  %sNo telemetry: okt never sends usage data anywhere.%s\n\n' "$d" "$r"
		return 0
	fi
	printf 'okt — explain and audit Okta access from your terminal (read-only).\n\n'
	printf 'Run this command to get started:\n  $ okt init\n\n'
	printf 'Explore all commands:\n  $ okt --help\n\n'
	printf 'Check your setup:\n  $ okt doctor\n\n'
	printf 'No telemetry: okt never sends usage data anywhere.\n\n'
}

# gh pinned to github.com (never a GH_HOST/enterprise default), stdin detached.
ghx() { GH_HOST=github.com gh "$@" </dev/null; }

private_hint() {
	cat >&2 <<EOF
okt install: could not download from github.com/$REPO (HTTP 404).
  Check that the release and its okt_<tag>_<os>_<arch> assets exist.
  For a private repository, install GitHub CLI (https://cli.github.com),
  run \`gh auth login\`, then rerun this installer.
EOF
	exit 1
}

# fetch URL DEST: returns 0 only on HTTP 200; sets fetch_status otherwise.
fetch() {
	fetch_status=
	rc=0
	if have curl; then
		fetch_status=$(curl -sSL --proto '=https' --tlsv1.2 --proto-redir '=https' -o "$2" -w '%{http_code}' "$1" </dev/null 2>/dev/null) || rc=$?
		if [ "$rc" != 0 ]; then
			fetch_status="curl exit $rc"
			return 1
		fi
		[ "$fetch_status" = 200 ]
	else
		wget_fetch "$1" "$2"
	fi
}

# wget_check: fail closed unless wget advertises --https-only (checked on --help only).
wget_check() {
	whelp=$(wget --help 2>&1 </dev/null) || die "wget --help failed: cannot confirm --https-only support; install curl or GitHub CLI"
	printf '%s\n' "$whelp" | grep -Eq -e '(^|[[:space:]])--https-only([[:space:]]|$)' ||
		die "this wget lacks --https-only: refusing to download over a possibly insecure channel; install curl or GitHub CLI"
}

# wget_fetch URL DEST: --https-only may only cover recursive links, so automatic
# redirects are off and an absolute https Location is followed by hand (bounded).
wget_fetch() {
	u=$1
	hops=0
	while :; do
		printf '%s\n' "$u" | grep -Eq '^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]+)?(/[A-Za-z0-9._~:/?#@!$&()*+,;=%-]*)?$' || {
			fetch_status="refused a non-HTTPS or malformed URL"
			return 1
		}
		rc=0
		werr=$(wget -nv -S --https-only --max-redirect=0 -O "$2" "$u" </dev/null 2>&1) || rc=$?
		fetch_status=$(printf '%s\n' "$werr" | awk '$1 ~ /^HTTP\// && $2 ~ /^[0-9][0-9][0-9]$/ {s=$2} END {print s}')
		case $fetch_status in
		301 | 302 | 303 | 307 | 308)
			hops=$((hops + 1))
			[ "$hops" -le 5 ] || {
				fetch_status="too many redirects"
				return 1
			}
			u=$(printf '%s\n' "$werr" | awk '
				{sub(/\r$/, "")}
				$1 ~ /^HTTP\// {n=0; loc=""}
				tolower($1)=="location:" {
					n++
					if (NF==2 || (NF==3 && $3=="[following]")) loc=$2
				}
				END {if (n==1) print loc}')
			[ -n "$u" ] || {
				fetch_status="redirect without Location"
				return 1
			}
			;;
		*)
			if [ "$rc" != 0 ]; then
				[ -n "$fetch_status" ] || fetch_status="wget exit $rc"
				return 1
			fi
			[ -n "$fetch_status" ] || fetch_status="missing HTTP status"
			break
			;;
		esac
	done
	[ "$fetch_status" = 200 ]
}

# valid_tag TAG: one line, strictly vMAJOR.MINOR.PATCH (grep alone would accept
# a multiline value that merely contains a valid line).
valid_tag() {
	case $1 in
	"" | *[!v0-9.]*) return 1 ;;
	esac
	printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'
}

fetch_or_die() { # url dest
	fetch "$1" "$2" && return 0
	if [ "$fetch_status" = 404 ]; then
		private_hint
	fi
	die "download failed: $1 (${fetch_status:-unknown error})"
}

# sha256_of FILE: prints the lowercase hex SHA-256 of FILE.
sha256_of() {
	if have sha256sum; then
		sum=$(sha256sum "$1" </dev/null)
	elif have shasum; then
		sum=$(shasum -a 256 "$1" </dev/null)
	else
		die "need sha256sum or shasum to verify the download"
	fi
	printf '%s\n' "${sum%% *}"
}

cleanup() {
	[ -z "${tmp:-}" ] || rm -rf "$tmp"
	[ -z "${tmpdest:-}" ] || rm -f "$tmpdest"
}

main() {
	case "${1:-}" in
	-h | --help)
		usage
		exit 0
		;;
	"") ;;
	*)
		usage >&2
		exit 2
		;;
	esac

	tmp=
	tmpdest=
	trap cleanup EXIT
	trap 'exit 1' HUP INT TERM

	# ---- platform -----------------------------------------------------------
	case "$(uname -s)" in
	Darwin) os=darwin ;;
	Linux) os=linux ;;
	*) die "unsupported OS '$(uname -s)': okt supports macOS and Linux" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) die "unsupported architecture '$(uname -m)': okt supports amd64 and arm64" ;;
	esac

	# ---- version / mode -----------------------------------------------------
	tag="${OKT_VERSION:-}"
	if [ -n "$tag" ]; then
		valid_tag "$tag" ||
			die "invalid OKT_VERSION (expected vMAJOR.MINOR.PATCH, e.g. v0.3.0)"
	fi

	# Optional out-of-band manifest pin. Set-but-empty is an error, never "unset".
	# A newline is not in [0-9a-f], so multiline values are rejected too.
	pin=
	if [ "${OKT_MANIFEST_SHA256+set}" = set ]; then
		pin=$OKT_MANIFEST_SHA256
		case $pin in
		*[!0-9a-f]*) die "invalid OKT_MANIFEST_SHA256 (expected exactly 64 lowercase hex characters)" ;;
		esac
		[ "${#pin}" = 64 ] || die "invalid OKT_MANIFEST_SHA256 (expected exactly 64 lowercase hex characters)"
		[ -n "$tag" ] || die "OKT_MANIFEST_SHA256 requires OKT_VERSION (the pin is for one specific release)"
	fi

	mode=curl
	if [ -n "${OKT_INSTALL_FROM:-}" ]; then
		mode=local
		[ -n "$tag" ] || die "OKT_INSTALL_FROM requires OKT_VERSION (e.g. OKT_VERSION=v0.3.0)"
		[ -d "$OKT_INSTALL_FROM" ] || die "OKT_INSTALL_FROM '$OKT_INSTALL_FROM' is not a directory"
	elif have gh && ghx auth status --hostname github.com >/dev/null 2>&1; then
		mode=gh
	else
		if have curl; then
			:
		elif have wget; then
			wget_check
		else
			die "need gh (authenticated), curl or wget to download"
		fi
	fi

	tmp=$(mktemp -d) || die "mktemp failed"

	if [ -z "$tag" ]; then
		case $mode in
		gh)
			tag=$(ghx release view -R "github.com/$REPO" --json tagName -q .tagName 2>/dev/null) ||
				die "cannot resolve the latest release with gh (set OKT_VERSION=vX.Y.Z)"
			;;
		curl)
			fetch_or_die "https://api.github.com/repos/$REPO/releases/latest" "$tmp/meta"
			# Exactly one tag_name is expected; anything else is hostile or malformed.
			ntag=$(awk '{n+=gsub(/"tag_name"[[:space:]]*:/,"")} END {print n+0}' "$tmp/meta")
			[ "$ntag" = 1 ] || die "release metadata has $ntag tag_name fields, expected 1 (set OKT_VERSION)"
			tag=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp/meta" | head -n 1)
			;;
		esac
		valid_tag "$tag" ||
			die "latest release tag is not a stable vMAJOR.MINOR.PATCH (set OKT_VERSION)"
	fi

	asset="okt_${tag}_${os}_${arch}"

	# ---- download -----------------------------------------------------------
	case $mode in
	local)
		[ -f "$OKT_INSTALL_FROM/$asset" ] || die "$OKT_INSTALL_FROM/$asset not found"
		[ -f "$OKT_INSTALL_FROM/SHA256SUMS" ] || die "$OKT_INSTALL_FROM/SHA256SUMS not found"
		cp "$OKT_INSTALL_FROM/$asset" "$tmp/$asset"
		cp "$OKT_INSTALL_FROM/SHA256SUMS" "$tmp/SHA256SUMS"
		;;
	gh)
		ghx release download "$tag" -R "github.com/$REPO" -p "$asset" -p SHA256SUMS -D "$tmp" ||
			die "gh could not download $asset for $tag"
		;;
	curl)
		base="https://github.com/$REPO/releases/download/$tag"
		fetch_or_die "$base/$asset" "$tmp/$asset"
		fetch_or_die "$base/SHA256SUMS" "$tmp/SHA256SUMS"
		;;
	esac
	[ -f "$tmp/$asset" ] || die "$asset was not downloaded: refusing to install"
	[ -f "$tmp/SHA256SUMS" ] || die "SHA256SUMS was not downloaded: refusing to install"

	# ---- verify (always) ----------------------------------------------------
	if [ -n "$pin" ]; then
		mgot=$(sha256_of "$tmp/SHA256SUMS")
		[ "$mgot" = "$pin" ] || die "SHA256SUMS does not match OKT_MANIFEST_SHA256 (want $pin, got $mgot): refusing to install"
	fi
	n=$(awk -v f="$asset" 'NF==2 && $2==f {c++} END {print c+0}' "$tmp/SHA256SUMS")
	[ "$n" = 1 ] || die "SHA256SUMS must name $asset exactly once (found $n): refusing to install"
	want=$(awk -v f="$asset" 'NF==2 && $2==f {print $1}' "$tmp/SHA256SUMS")
	printf '%s\n' "$want" | grep -Eq '^[0-9a-f]{64}$' || die "SHA256SUMS has a malformed hash for $asset: refusing to install"
	got=$(sha256_of "$tmp/$asset")
	[ "$got" = "$want" ] || die "checksum mismatch for $asset (want $want, got $got): refusing to install"

	# ---- install ------------------------------------------------------------
	dir="${OKT_INSTALL_DIR:-$HOME/.local/bin}"
	dest="$dir/okt"
	mkdir -p "$dir" || die "cannot create $dir"
	[ ! -d "$dest" ] || die "$dest is a directory: remove it and rerun"
	tmpdest=$(mktemp "$dir/.okt.XXXXXX") || die "cannot create a temporary file in $dir"
	cp "$tmp/$asset" "$tmpdest" || die "cannot write to $dir"
	chmod 755 "$tmpdest" || die "cannot chmod $tmpdest"
	mv -f "$tmpdest" "$dest" || die "cannot install to $dest"
	tmpdest=

	installed=$("$dest" --version </dev/null 2>&1) || die "installed $dest but '$dest --version' failed: $installed"

	banner
	hints

	case ":${PATH:-}:" in
	*":$dir:"*) ;;
	*)
		shell_name=$(basename "${SHELL:-sh}")
		printf '%s is not on your PATH. Add it:\n' "$dir"
		case $shell_name in
		zsh) printf '  echo '\''export PATH="%s:$PATH"'\'' >> ~/.zshrc\n' "$dir" ;;
		bash) printf '  echo '\''export PATH="%s:$PATH"'\'' >> ~/.bashrc\n' "$dir" ;;
		fish) printf '  fish_add_path %s\n' "$dir" ;;
		*) printf '  export PATH="%s:$PATH"\n' "$dir" ;;
		esac
		printf 'then restart your shell.\n\n'
		;;
	esac

	printf '%s\n' "$installed"
	printf 'Installed okt %s to %s.\n' "$tag" "$dest"
}

# Must stay the last line: a truncated download then defines functions and runs nothing.
main "$@"
