#!/usr/bin/env bash

# Compatible with Ubuntu 22.04, Ubuntu 24.04, and Linux Mint 21.x.
# Ubuntu 24.02 was not an Ubuntu release; this supports the 24.04 LTS release.

set -u
IFS=$'\n\t'

if [[ -r /etc/os-release ]]; then
  . /etc/os-release
else
  echo "Cannot determine the operating system from /etc/os-release" >&2
  exit 1
fi

case "${ID:-}:${VERSION_ID:-}:${ID_LIKE:-}" in
  ubuntu:22.04:*|ubuntu:24.04:*|linuxmint:21.*:*|linuxmint:*:*ubuntu*) ;;
  *)
    echo "WARNING: this script was tested for Ubuntu 22.04/24.04 and Linux Mint 21.x." >&2
    echo "Detected: ${PRETTY_NAME:-unknown}" >&2
    ;;
esac

# Determine the real desktop user, even if the script is launched with sudo.
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  TARGET_USER="$SUDO_USER"
else
  TARGET_USER="$(id -un)"
fi

TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
TARGET_GROUP="$(id -gn "$TARGET_USER")"

if [[ -z "$TARGET_HOME" || ! -d "$TARGET_HOME" || "$TARGET_USER" == "root" ]]; then
  echo "Could not determine a valid home directory for $TARGET_USER"
  echo "Run it from the desktop user's session with: sudo bash $0"
  exit 1
fi

echo "Configuring Firefox for user: $TARGET_USER"
echo "Home directory: $TARGET_HOME"

# Firefox profile roots used by Ubuntu/Mint package formats:
#   DEB:     ~/.mozilla/firefox
#   Snap:    ~/snap/firefox/common/.mozilla/firefox
#   Flatpak: ~/.var/app/org.mozilla.firefox/.mozilla/firefox
firefoxProfilePath=""
for candidate in \
  "$TARGET_HOME/.mozilla/firefox" \
  "$TARGET_HOME/snap/firefox/common/.mozilla/firefox" \
  "$TARGET_HOME/.var/app/org.mozilla.firefox/.mozilla/firefox"; do
  if [[ -f "$candidate/profiles.ini" ]] ||
     find "$candidate" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null | grep -q .; then
    firefoxProfilePath="$candidate"
    break
  fi
done

if [[ ! -d "$firefoxProfilePath" ]]; then
  echo "No Firefox profile directory found for $TARGET_USER."
  echo "Start Firefox once, close it normally, and run this script again."
  exit 1
fi

# Prefer the profile marked Default=1 in profiles.ini.
profileFolder=""

if [[ -f "$firefoxProfilePath/profiles.ini" ]]; then
  defaultProfilePath="$(
    awk -F= '
      /^\[Profile/ {
        path=""
        relative="1"
        is_default="0"
      }
      /^Path=/ {
        path=substr($0, 6)
      }
      /^IsRelative=/ {
        relative=substr($0, 12)
      }
      /^Default=1/ {
        is_default="1"
      }
      /^$/ {
        if (is_default == "1" && path != "") {
          print relative ":" path
          exit
        }
      }
      END {
        if (is_default == "1" && path != "") {
          print relative ":" path
        }
      }
    ' "$firefoxProfilePath/profiles.ini" | head -n 1
  )"

  if [[ -n "$defaultProfilePath" ]]; then
    relativeFlag="${defaultProfilePath%%:*}"
    profilePathValue="${defaultProfilePath#*:}"

    if [[ "$relativeFlag" == "1" ]]; then
      profileFolder="$firefoxProfilePath/$profilePathValue"
    else
      profileFolder="$profilePathValue"
    fi
  fi
fi

# Fallback for profiles named "default-release" or "*.default-release".
if [[ -z "$profileFolder" || ! -d "$profileFolder" ]]; then
  profileFolder="$(
    find "$firefoxProfilePath" \
      -mindepth 1 \
      -maxdepth 1 \
      -type d \
      \( -name "default-release" -o -name "*.default-release" -o -name "*.default" \) \
      -print -quit 2>/dev/null
  )"
fi

# Final fallback: use the first profile-like directory containing prefs.js.
if [[ -z "$profileFolder" || ! -d "$profileFolder" ]]; then
  profileFolder="$(
    find "$firefoxProfilePath" \
      -mindepth 1 \
      -maxdepth 1 \
      -type d \
      -exec test -f "{}/prefs.js" \; \
      -print -quit 2>/dev/null
  )"
fi

if [[ -z "$profileFolder" || ! -d "$profileFolder" ]]; then
  echo "No usable Firefox profile found in $firefoxProfilePath"
  echo
  echo "Available directories:"
  find "$firefoxProfilePath" \
    -mindepth 1 \
    -maxdepth 1 \
    -type d \
    -printf '  %f\n' 2>/dev/null
  exit 1
fi

# Apply the policy to every profile in this Firefox profile root. The profile
# selected above is kept first for backwards-compatible output; additional
# profiles are discovered by their prefs.js file.
profileFolders=("$profileFolder")
while IFS= read -r candidate; do
  [[ -n "$candidate" && -d "$candidate" ]] || continue
  already_seen=false
  for existing in "${profileFolders[@]}"; do
    [[ "$existing" == "$candidate" ]] && already_seen=true && break
  done
  [[ "$already_seen" == false ]] && profileFolders+=("$candidate")
done < <(
  find "$firefoxProfilePath" -mindepth 2 -maxdepth 2 -type f -name prefs.js \
    -printf '%h\n' 2>/dev/null | sort -u
)

echo "Using Firefox profile:"
printf '  %s\n' "${profileFolders[@]}"

# Firefox can rewrite prefs while it exits. Do not edit a live profile.
if pgrep -u "$TARGET_USER" -x firefox >/dev/null 2>&1 ||
   pgrep -u "$TARGET_USER" -x firefox-bin >/dev/null 2>&1; then
  echo "Firefox is still running for $TARGET_USER. Close every Firefox window"
  echo "and run this script again so the profile can be updated safely."
  exit 1
fi

# Path to user.js.
userJsPath="$profileFolder/user.js"

# Create user.js if it does not exist.
touch "$userJsPath"

# Ensure the profile and user.js belong to the real desktop user.
if [[ $EUID -eq 0 ]]; then
  chown "$TARGET_USER:$TARGET_GROUP" "$userJsPath"
fi

chmod 600 "$userJsPath"

# Back up the current user.js before making changes.
backupPath="$userJsPath.backup.$(date +%Y%m%d-%H%M%S)"
cp -a "$userJsPath" "$backupPath"

if [[ $EUID -eq 0 ]]; then
  chown "$TARGET_USER:$TARGET_GROUP" "$backupPath"
fi

echo "Backup created:"
echo "  $backupPath"

# Configuration settings based on STIG recommendations and additional settings.
stigSettings=(
  # V-251546: Allow only TLS 1.2 or above
  'user_pref("security.tls.version.min", 3);'

  # V-251545: Ensure the installed version is supported
  'user_pref("app.update.auto", true);'

  # V-251567: Enable fingerprinting protection
  'user_pref("privacy.trackingprotection.fingerprinting.enabled", true);'

  # V-251573: Configure New Tab page preferences
  'user_pref("browser.newtabpage.activity-stream.feeds.topsites", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.sponsored", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.pocket", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.snippets", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.highlights", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.search", false);'
  'user_pref("browser.newtabpage.activity-stream.default.sites", "");'

  # V-251580: Disable feedback reporting
  'user_pref("browser.feedback.reportSite.enabled", false);'

  # V-251558: Disable telemetry
  'user_pref("datareporting.healthreport.uploadEnabled", false);'
  'user_pref("toolkit.telemetry.enabled", false);'

  # V-252909: Disable Firefox Studies
  'user_pref("app.shield.optoutstudies.enabled", false);'

  # V-252908: Disable Pocket
  'user_pref("extensions.pocket.enabled", false);'

  # V-251555: Prevent JavaScript from raising or lowering windows
  'user_pref("dom.disable_window_flip", true);'

  # V-251554: Prevent JavaScript from moving or resizing windows
  'user_pref("dom.disable_window_move_resize", true);'

  # V-251557: Disable installation of extensions
  'user_pref("xpinstall.enabled", false);'

  # V-251551: Disable form fill assistance
  'user_pref("browser.formfill.enable", false);'

  # V-251550: Prevent auto-download of unauthorized MIME types
  'user_pref("browser.helperApps.alwaysAsk.force", true);'

  # V-251553: Block pop-up windows
  'user_pref("dom.disable_open_during_load", true);'

  # V-251578: Disable Firefox Accounts
  'user_pref("identity.fxaccounts.enabled", false);'

  # V-251577: Disable DNS over HTTPS
  'user_pref("network.trr.mode", 5);'

  # V-251571: Disable deprecated ciphers
  'user_pref("security.ssl3.rsa_des_ede3_sha", false);'

  # V-251570: Disable extension recommendations
  'user_pref("browser.discovery.enabled", false);'

  # V-251552: Disable password store
  'user_pref("signon.rememberSignons", false);'

  # V-251581: Disable Encrypted Media Extensions
  'user_pref("media.eme.enabled", false);'

  # V-251547: Prompt for certificate presentation
  'user_pref("security.default_personal_cert", "Ask Every Time");'

  # V-251568: Enable cryptomining protection
  'user_pref("privacy.trackingprotection.cryptomining.enabled", true);'

  # V-251569: Enable Enhanced Tracking Protection
  'user_pref("privacy.trackingprotection.enabled", true);'

  # V-251564: Disable search suggestions
  'user_pref("browser.search.suggest.enabled", false);'

  # V-251548: Disable automatic checks for updated search plugins
  'user_pref("browser.search.update", false);'

  # V-251549: Disable automatic updates for add-ons
  'user_pref("extensions.update.enabled", false);'

  # V-251563: Do not automatically start in private browsing mode
  'user_pref("browser.privatebrowsing.autostart", false);'

  # V-251566: Disable network prediction
  'user_pref("network.predictor.enabled", false);'
  'user_pref("network.dns.disablePrefetch", true);'
  'user_pref("network.prefetch-next", false);'

  # V-251559: Disable development tools
  'user_pref("devtools.policy.disabled", true);'

  # V-251565: Disable autoplay
  'user_pref("media.autoplay.default", 5);'

  # Additional settings
  'user_pref("security.OCSP.require", true);'
  'user_pref("security.cert_pinning.enforcement_level", 2);'
  'user_pref("security.remote_settings.crlite_filters.enabled", true);'
  'user_pref("security.pki.crlite_mode", 2);'
  'user_pref("network.http.referer.XOriginPolicy", 2);'
  'user_pref("network.http.referer.XOriginTrimmingPolicy", 2);'
  'user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);'
  'user_pref("media.peerconnection.ice.default_address_only", true);'
  'user_pref("media.peerconnection.ice.no_host", true);'
  'user_pref("webgl.disabled", true);'
  'user_pref("browser.download.useDownloadDir", false);'
  'user_pref("browser.download.manager.addToRecentDocs", false);'
  'user_pref("browser.contentblocking.category", "strict");'
  'user_pref("pdfjs.enableScripting", false);'
  'user_pref("privacy.userContext.enabled", true);'
  'user_pref("privacy.userContext.ui.enabled", true);'
  'user_pref("extensions.postDownloadThirdPartyPrompt", false);'
  'user_pref("privacy.sanitize.sanitizeOnShutdown", true);'
  'user_pref("privacy.clearOnShutdown.cookies", true);'
  'user_pref("privacy.clearOnShutdown.offlineApps", true);'
  'user_pref("privacy.clearOnShutdown.history", true);'
  'user_pref("privacy.clearOnShutdown.downloads", true);'
  'user_pref("privacy.clearOnShutdown.cache", true);'
  'user_pref("privacy.clearOnShutdown.sessions", true);'
  'user_pref("privacy.clearOnShutdown.formdata", true);'
  'user_pref("privacy.sanitize.timeSpan", 0);'
  'user_pref("privacy.resistFingerprinting", true);'
  'user_pref("privacy.window.maxInnerWidth", 1600);'
  'user_pref("privacy.window.maxInnerHeight", 900);'
  'user_pref("privacy.resistFingerprinting.letterboxing", true);'
  'user_pref("privacy.resistFingerprinting.block_mozAddonManager", true);'
  'user_pref("browser.link.open_newwindow.restriction", 2);'

  # HTTPS-Only Mode
  'user_pref("dom.security.https_only_mode", true);'
  'user_pref("dom.security.https_only_mode_ever_enabled", true);'

  # Safe Browsing protections
  'user_pref("browser.safebrowsing.malware.enabled", true);'
  'user_pref("browser.safebrowsing.phishing.enabled", true);'
  'user_pref("browser.safebrowsing.downloads.enabled", true);'

  # Block mixed content
  'user_pref("security.mixed_content.block_active_content", true);'
  'user_pref("security.mixed_content.block_display_content", true);'

  # Anti-phishing and IDN protection
  'user_pref("security.insecure_field_warning.contextual.enabled", true);'
  'user_pref("network.IDN_show_punycode", true);'

  # Block permission prompts by default
  'user_pref("permissions.default.camera", 2);'
  'user_pref("permissions.default.microphone", 2);'
  'user_pref("permissions.default.geo", 2);'
  'user_pref("permissions.default.desktop-notification", 2);'

  # Disable remote experiments and data submission
  'user_pref("app.normandy.enabled", false);'
  'user_pref("app.normandy.api_url", "");'
  'user_pref("datareporting.policy.dataSubmissionEnabled", false);'
)

update_or_append_setting() {
  local setting="$1"
  local key

  key="$(
    printf '%s\n' "$setting" |
      sed -nE 's/^user_pref\("([^"]+)".*/\1/p'
  )"

  [[ -n "$key" ]] || return 0

  # Escape characters that are special in sed replacement strings.
  escapedSetting="$(
    printf '%s\n' "$setting" |
      sed 's/[&|\]/\\&/g'
  )"

  if grep -Fq "user_pref(\"$key\"" "$userJsPath"; then
    sed -i \
      "s|^[[:space:]]*user_pref(\"$key\".*|$escapedSetting|" \
      "$userJsPath"
  else
    printf '%s\n' "$setting" >> "$userJsPath"
  fi
}

for setting in "${stigSettings[@]}"; do
  update_or_append_setting "$setting"
done

# Remove duplicate user_pref keys, keeping the last occurrence.
temporaryFile="$(mktemp)"

awk '
  {
    lines[NR]=$0
    key=""
    if ($0 ~ /^[[:space:]]*user_pref\("/) {
      key=$0
      sub(/^[[:space:]]*user_pref\("/, "", key)
      sub(/".*$/, "", key)
      last[key]=NR
      key_for_line[NR]=key
    }
  }
  END {
    for (i=1; i<=NR; i++) {
      key=key_for_line[i]
      if (key == "" || last[key] == i) print lines[i]
    }
  }
' "$userJsPath" > "$temporaryFile"

cat "$temporaryFile" > "$userJsPath"
rm -f "$temporaryFile"

if [[ $EUID -eq 0 ]]; then
  chown "$TARGET_USER:$TARGET_GROUP" "$userJsPath"
fi

chmod 600 "$userJsPath"

setting_count=$(grep -cE '^[[:space:]]*user_pref\("' "$userJsPath" 2>/dev/null || true)
if (( setting_count == 0 )); then
  echo "ERROR: no Firefox preferences were written to $userJsPath" >&2
  echo "Restoring the previous user.js from $backupPath" >&2
  cp -a "$backupPath" "$userJsPath"
  if [[ $EUID -eq 0 ]]; then
    chown "$TARGET_USER:$TARGET_GROUP" "$userJsPath"
  fi
  exit 1
fi

# Prepare a backup for every additional profile and validate its profile path.
configured_profiles=1
profile_backups=("$backupPath")
for profileFolder in "${profileFolders[@]:1}"; do
  userJsPath="$profileFolder/user.js"
  touch "$userJsPath"
  if [[ $EUID -eq 0 ]]; then
    chown "$TARGET_USER:$TARGET_GROUP" "$userJsPath"
  fi
  chmod 600 "$userJsPath"

  profileBackup="$userJsPath.backup.$(date +%Y%m%d-%H%M%S)"
  cp -a "$userJsPath" "$profileBackup"
  if [[ $EUID -eq 0 ]]; then
    chown "$TARGET_USER:$TARGET_GROUP" "$profileBackup"
  fi

  for setting in "${stigSettings[@]}"; do
    update_or_append_setting "$setting"
  done

  temporaryFile="$(mktemp)"
  awk '
    {
      lines[NR]=$0
      key=""
      if ($0 ~ /^[[:space:]]*user_pref\("/) {
        key=$0
        sub(/^[[:space:]]*user_pref\("/, "", key)
        sub(/".*$/, "", key)
        last[key]=NR
        key_for_line[NR]=key
      }
    }
    END {
      for (i=1; i<=NR; i++) {
        key=key_for_line[i]
        if (key == "" || last[key] == i) print lines[i]
      }
    }
  ' "$userJsPath" > "$temporaryFile"
  cat "$temporaryFile" > "$userJsPath"
  rm -f "$temporaryFile"

  if [[ $EUID -eq 0 ]]; then
    chown "$TARGET_USER:$TARGET_GROUP" "$userJsPath"
  fi
  chmod 600 "$userJsPath"

  profileSettingCount=$(grep -cE '^[[:space:]]*user_pref\("' "$userJsPath" 2>/dev/null || true)
  if (( profileSettingCount == 0 )); then
    echo "ERROR: no Firefox preferences were written to $userJsPath" >&2
    cp -a "$profileBackup" "$userJsPath"
    if [[ $EUID -eq 0 ]]; then
      chown "$TARGET_USER:$TARGET_GROUP" "$userJsPath"
    fi
    continue
  fi

  configured_profiles=$((configured_profiles + 1))
  profile_backups+=("$profileBackup")
done

# Replace each profile's user.js with the managed policy exactly. Existing
# preferences are intentionally not merged; the backups above are the only
# retained copies of the previous user.js files.
for profileFolder in "${profileFolders[@]}"; do
  userJsPath="$profileFolder/user.js"
  managedTemporaryFile="$(mktemp)"
  printf '%s\n' "${stigSettings[@]}" > "$managedTemporaryFile"
  cat "$managedTemporaryFile" > "$userJsPath"
  rm -f "$managedTemporaryFile"
  if [[ $EUID -eq 0 ]]; then
    chown "$TARGET_USER:$TARGET_GROUP" "$userJsPath"
  fi
  chmod 600 "$userJsPath"
done
setting_count=${#stigSettings[@]}

echo
echo "Firefox configuration has been updated."
echo "Profiles configured: $configured_profiles/${#profileFolders[@]}"
for profileFolder in "${profileFolders[@]}"; do
  echo "  Profile: $profileFolder"
done
echo "Managed preferences written per profile: $setting_count"
echo "Existing user.js preferences were replaced; prior files are in the backups above."
echo "Backups:"
printf '  %s\n' "${profile_backups[@]}"
echo
echo "Close and reopen Firefox for the preferences to take effect."
echo "Verify a setting in about:config (for example, dom.security.https_only_mode)."
