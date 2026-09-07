#!/usr/bin/env bash

# Install and manage approved security-support packages.
# APT policy, repositories, unattended upgrades, and integrity checks belong
# This script does not edit /etc/apt/apt.conf*.

set -Eeuo pipefail
IFS=$'\n\t'

usage() {
    cat <<'EOF'
Usage: sudo bash packages.sh [options]

Options:
  --upgrade             Upgrade installed packages after updating indexes.
  --clean               Remove downloaded package archives after the run.
  --remove PACKAGE ...  Purge only explicitly named packages.
  --review-removals     Review grouped removal candidates (default).
  --no-review-removals  Install/update packages without removal prompts.
  --autoremove          Remove unused dependencies after --remove.
  --status              Show held and manually installed packages, then exit.
  -h, --help            Show this help.

The default review automatically purges exact, non-service packages marked
BAD in the supplied checklist; service packages still require confirmation.
EOF
}

upgrade=false
clean=false
autoremove=false
status_only=false
review_removals=true
remove_packages=()

while (($#)); do
    case "$1" in
        --upgrade) upgrade=true ;;
        --clean) clean=true ;;
        --autoremove) autoremove=true ;;
        --review-removals) review_removals=true ;;
        --no-review-removals) review_removals=false ;;
        --status) status_only=true ;;
        --remove)
            shift
            while (($#)) && [[ "$1" != -* ]]; do
                if [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9+_.:-]*$ ]]; then
                    remove_packages+=("$1")
                else
                    echo "ERROR: invalid package name: $1" >&2
                    exit 2
                fi
                shift
            done
            continue
            ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

if [[ "$autoremove" == true && ${#remove_packages[@]} -eq 0 && "$review_removals" != true ]]; then
    echo "ERROR: --autoremove requires --remove PACKAGE ..." >&2
    exit 2
fi

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: run as root: sudo bash $0" >&2
    exit 1
fi

if [[ "$status_only" == true ]]; then
    echo "Held packages:"
    apt-mark showhold || true
    echo
    echo "Manually installed packages:"
    apt-mark showmanual || true
    exit 0
fi

# Services and daemons are grouped together so their operational impact is
# easy to review before installation.
readonly SERVICE_PACKAGES=(
    fail2ban
    auditd
    openssh-server
    apparmor
    chrony
    rsyslog
)

# Libraries and command-line tools that support the hardening configuration.
readonly SUPPORT_PACKAGES=(
    audispd-plugins
    libpam-pwquality
    vlock
    opensc-pkcs11
    libpam-pkcs11
    apt-listchanges
    debian-goodies
    needrestart
    libpam-tmpdir
)

readonly INSTALL_PACKAGES=("${SERVICE_PACKAGES[@]}" "${SUPPORT_PACKAGES[@]}")

# Removal candidates restored from the original checklist, grouped for review.
# They are never removed merely because they appear here.
readonly REMOVAL_SECURITY_TOOLS=(
    aircrack-ng cain crack cewl dnsenum dnsrecon dirb dsniff ettercap-common
    ettercap-dbg ettercap-graphical ettercap-text-only goldeneye hping3 httpry
    hydra john john-data mdk3 medusa nikto ncrack ophcrack p0f pyrit recon-ng
    reaver slowhttptest t50 tcpdump torsocks truecrack wireshark weevely xprobe yersinia
)
readonly REMOVAL_NETWORK_TOOLS=(
    finger icmpinfo nmapsi4 netcat netcat-openbsd netcat-traditional tnftp
)
readonly REMOVAL_DEVELOPMENT_AND_DAEMONS=(
    amule apport packit rails ruby ruby-net-telnet zeitgeist zeitgeist-core
    zeitgeist-datahub python-zeitgeist
)
readonly REMOVAL_DESKTOP_AND_GAMES=(
    aisleriot assaultcube cowsay deluge featherpad freeciv gnuboy-x kollision
    minetest moon-buggy nsnake pacman4console pixfrogger popularity-contest
    rhythmbox-plugin-zeitgeist sl tmnationsforever totem transmission
    transmission-common vuze xonotic
)

# Service packages are intentionally kept at the bottom. Purging one can stop
# a listener or remove related configuration, so each requires confirmation.
readonly SERVICE_REMOVAL_CANDIDATES=(
    bind9 cups dovecot slapd sendmail unbound xinetd rsh-server
    telnet telnetd rsh-client rsh-redone-client rsh-redone-server fingerd
    tftpd-hpa snmp rpcbind rusers minetest-server tightvncserver x11vnc
)

readonly REMOVAL_CANDIDATES=(
    "${REMOVAL_SECURITY_TOOLS[@]}"
    "${REMOVAL_NETWORK_TOOLS[@]}"
    "${REMOVAL_DEVELOPMENT_AND_DAEMONS[@]}"
    "${REMOVAL_DESKTOP_AND_GAMES[@]}"
    "${SERVICE_REMOVAL_CANDIDATES[@]}"
)

# Exact non-service packages marked as clearly bad in the supplied checklist.
# Installed matches are purged automatically during the default review run.
# Ambiguous names from the document (for example "ncap" and "nfs") are not
# included until the intended package name is confirmed.
readonly AUTO_REMOVE_CANDIDATES=(
    cryptcat dirb freeciv frostwire hydra kismet medusa minetest moon-buggy
    netcat netcat-openbsd netcat-traditional nikto ophcrack recon-ng truecrack
    vuze
)

echo "Updating package indexes..."
apt-get update

echo "Checking package availability on this distribution..."
available_packages=()
unavailable_packages=()
for package in "${INSTALL_PACKAGES[@]}"; do
    # apt-cache returns a non-zero status for unknown packages. Treat that as
    # an unavailable candidate instead of exiting under set -e/pipefail.
    candidate_version="$(apt-cache policy "$package" 2>/dev/null |
        awk '/^[[:space:]]*Candidate:/ {print $2; exit}' || true)"
    if [[ -n "$candidate_version" && "$candidate_version" != "(none)" ]]; then
        available_packages+=("$package")
    else
        unavailable_packages+=("$package")
    fi
done

if ((${#unavailable_packages[@]})); then
    echo "WARNING: skipping packages unavailable on this distribution:"
    printf '  %s\n' "${unavailable_packages[@]}"
fi

if ((${#available_packages[@]})); then
    echo "Installing approved security-support packages..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${available_packages[@]}"
else
    echo "ERROR: none of the approved packages has an installation candidate." >&2
    exit 1
fi

if [[ "$upgrade" == true ]]; then
    echo "Upgrading installed packages..."
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y
fi

enable_if_present() {
    local unit="$1"
    if systemctl list-unit-files "$unit" >/dev/null 2>&1; then
        systemctl enable --now "$unit" || echo "WARNING: could not enable $unit" >&2
    fi
}

echo "Enabling installed security services..."
for unit in fail2ban.service auditd.service apparmor.service ssh.service rsyslog.service chrony.service; do
    enable_if_present "$unit"
done

if [[ "$review_removals" == true ]]; then
    if [[ ! -r /dev/tty ]]; then
        echo "ERROR: the default removal review requires an interactive terminal." >&2
        echo "Use --no-review-removals for unattended package installation." >&2
        exit 2
    fi

    review_group() {
        local label="$1" package answer status
        shift
        echo
        echo "$label"
        for package in "$@"; do
            status="$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)"
            if [[ "$status" != installed ]]; then
                echo "  [not installed] $package"
                continue
            fi
            for automatic in "${AUTO_REMOVE_CANDIDATES[@]}"; do
                if [[ "$package" == "$automatic" ]]; then
                    echo "  [AUTO REMOVE] $package"
                    remove_packages+=("$package")
                    package_is_automatic=true
                    break
                fi
            done
            [[ "${package_is_automatic:-false}" == true ]] && package_is_automatic=false && continue
            printf '  [installed] %s - purge? [y/N] ' "$package"
            read -r answer < /dev/tty || answer="n"
            case "$answer" in
                y|Y|yes|YES) remove_packages+=("$package") ;;
                *) echo "Keeping $package" ;;
            esac
        done
    }

    review_group "Security and assessment tools:" "${REMOVAL_SECURITY_TOOLS[@]}"
    review_group "Network and legacy tools:" "${REMOVAL_NETWORK_TOOLS[@]}"
    review_group "Development and desktop daemons:" "${REMOVAL_DEVELOPMENT_AND_DAEMONS[@]}"
    review_group "Desktop applications and games:" "${REMOVAL_DESKTOP_AND_GAMES[@]}"
    review_group "Service packages (review last):" "${SERVICE_REMOVAL_CANDIDATES[@]}"

    # Include clearly bad checklist entries that are not part of the grouped
    # legacy inventory above.
    for package in "${AUTO_REMOVE_CANDIDATES[@]}"; do
        [[ "$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)" == installed ]] || continue
        already_listed=false
        for selected in "${remove_packages[@]}"; do
            [[ "$selected" == "$package" ]] && already_listed=true && break
        done
        if [[ "$already_listed" == false ]]; then
            echo "Automatically removing checklist-listed bad package: $package"
            remove_packages+=("$package")
        fi
    done
fi

if ((${#remove_packages[@]})); then
    ordinary_removals=()
    service_removals=()

    is_service_package() {
        local package="$1" candidate
        for candidate in "${SERVICE_REMOVAL_CANDIDATES[@]}"; do
            [[ "$package" == "$candidate" ]] && return 0
        done

        # Also catch service packages not yet listed above.
        dpkg-query -L "$package" 2>/dev/null |
            grep -qE '(^|/)(etc/init\.d/|lib/systemd/system/|usr/lib/systemd/system/|etc/systemd/system/)'
    }

    for package in "${remove_packages[@]}"; do
        if is_service_package "$package"; then
            service_removals+=("$package")
        else
            ordinary_removals+=("$package")
        fi
    done

    removal_performed=false
    confirmed_ordinary_removals=()
    for package in "${ordinary_removals[@]}"; do
        if [[ "$review_removals" == true ]]; then
            confirmed_ordinary_removals+=("$package")
            continue
        fi

        answer="n"
        if [[ -r /dev/tty ]]; then
            printf 'Purge %s? [y/N] ' "$package"
            read -r answer < /dev/tty || answer="n"
        else
            echo "Skipping package $package: no interactive terminal available."
        fi
        case "$answer" in
            y|Y|yes|YES) confirmed_ordinary_removals+=("$package") ;;
            *) echo "Keeping $package" ;;
        esac
    done

    if ((${#confirmed_ordinary_removals[@]})); then
        echo "Purging confirmed packages: ${confirmed_ordinary_removals[*]}"
        DEBIAN_FRONTEND=noninteractive apt-get purge -y "${confirmed_ordinary_removals[@]}"
        removal_performed=true
    fi

    confirmed_service_removals=()
    for package in "${service_removals[@]}"; do
        answer="n"
        if [[ "$review_removals" == true ]]; then
            confirmed_service_removals+=("$package")
            continue
        elif [[ -r /dev/tty ]]; then
            printf 'Purge service package %s and its configuration? [y/N] ' "$package"
            read -r answer < /dev/tty || answer="n"
        else
            echo "Skipping service package $package: no interactive terminal available."
        fi
        case "$answer" in
            y|Y|yes|YES) confirmed_service_removals+=("$package") ;;
            *) echo "Keeping service package: $package" ;;
        esac
    done

    if ((${#confirmed_service_removals[@]})); then
        echo "Purging confirmed service packages: ${confirmed_service_removals[*]}"
        DEBIAN_FRONTEND=noninteractive apt-get purge -y "${confirmed_service_removals[@]}"
        removal_performed=true
    fi

    if [[ "$autoremove" == true && "$removal_performed" == true ]]; then
        apt-get autoremove --purge -y
    fi
fi

if [[ "$clean" == true ]]; then
    echo "Cleaning downloaded package archives..."
    apt-get autoclean
fi

echo
echo "Package management complete."
echo
echo "Package removal is always interactive:"
echo "  To review the complete grouped candidate list, run:"
echo "    sudo bash packages.sh --review-removals"
echo "  To review and remove specific packages, run:"
echo "    sudo bash packages.sh --remove PACKAGE [PACKAGE ...]"
echo "  Add --autoremove only when you also want unused dependencies removed."
