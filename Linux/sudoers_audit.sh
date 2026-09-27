            # NOEXEC is restrictive, so do not flag it.
            :
        fi

        if grep -Eqi '(^|[,:[:space:]])SETENV([,:[:space:]]|$)' <<< "$line"; then
            warn "$file:$line_no uses SETENV:"
            echo "    $raw"
        fi

        if grep -Eqi '(^|[,:[:space:]])!authenticate([,:[:space:]]|$)' <<< "$line"; then
            issue "$file:$line_no disables authentication:"
            echo "    $raw"
        fi

        # Common dangerous Defaults.
        if grep -Eqi '^[[:space:]]*Defaults.*(env_keep.*(LD_PRELOAD|LD_LIBRARY_PATH)|!use_pty)' <<< "$line"; then
            issue "$file:$line_no contains a dangerous Defaults setting:"
            echo "    $raw"
        fi

        # Broad ALL command grants. Avoid matching Defaults/Alias declarations.
        if ! grep -Eqi '^(Defaults|User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)[[:space:]]' <<< "$line"; then
            if grep -Eq '=[[:space:]]*(\([^)]*\)[[:space:]]*)?([A-Z]+:[[:space:]]*)?ALL([[:space:]]*$|[[:space:]]*,)' <<< "$line"; then
                warn "$file:$line_no appears to grant ALL commands:"
                echo "    $raw"
            fi
        fi

        # Wildcards in command specifications can be dangerous depending on command parsing.
        if [[ "$line" == *"="* ]] && grep -Eq '(^|[[:space:],])(/[^[:space:],]*[\*\?\[][^[:space:],]*)' <<< "$line"; then
            warn "$file:$line_no contains a wildcard in a command specification:"
            echo "    $raw"
        fi

        # Relative commands after '=' should be reviewed.
        if [[ "$line" == *"="* ]] && grep -Eq '=[^#]*([[:space:],]|^)(bash|sh|dash|zsh|python|python3|perl|ruby|node|vi|vim|nano|less|more)([[:space:],]|$)' <<< "$line"; then
            warn "$file:$line_no may allow an interpreter/editor/pager with elevated privileges:"
            echo "    $raw"
        fi

    done < "$file"
}

header "Sudoers include directory"

if [[ -d "$SUDOERS_D" ]]; then
    d_owner="$(stat -c '%U' "$SUDOERS_D" 2>/dev/null || echo '?')"
    d_mode="$(stat -c '%a' "$SUDOERS_D" 2>/dev/null || echo '?')"
    echo "$SUDOERS_D owner=$d_owner mode=$d_mode"

    if [[ "$d_owner" != "root" ]]; then
        issue "$SUDOERS_D is not owned by root."
    fi

    if is_writable_by_nonroot "$SUDOERS_D"; then
        issue "$SUDOERS_D is writable by a non-root owner/group/other."
    else
        good "$SUDOERS_D is not writable by non-root users."
    fi
else
    warn "$SUDOERS_D does not exist."
fi

header "Global sudoers validation"

if [[ -f "$SUDOERS" ]]; then
    if command -v visudo >/dev/null 2>&1; then
        if visudo -c >/dev/null 2>&1; then
            good "Entire sudoers configuration passes visudo -c."
        else
            issue "Entire sudoers configuration FAILED visudo -c."
            visudo -c 2>&1 | sed 's/^/    /'
        fi
    fi

    scan_file "$SUDOERS"
else
    issue "$SUDOERS does not exist."
fi

header "Files in /etc/sudoers.d"

if [[ -d "$SUDOERS_D" ]]; then
    found=0

    while IFS= read -r -d '' file; do
        found=1

        # Files containing a dot or ending in ~ are normally ignored by
        # @includedir /etc/sudoers.d. Still list them because they may contain
        # stale/suspicious sudo rules.
        base="$(basename "$file")"

        if [[ "$base" == *.* || "$base" == *"~" ]]; then
            warn "$file may be ignored by sudo's @includedir naming rules; reviewing anyway."
        fi

        scan_file "$file"
    done < <(find "$SUDOERS_D" -maxdepth 1 -type f -print0 | sort -z)

    if (( found == 0 )); then
        good "No regular files found in $SUDOERS_D."
    fi
fi

header "Writable paths under /etc/sudoers.d"

if [[ -d "$SUDOERS_D" ]]; then
    while IFS= read -r -d '' path; do
        if is_writable_by_nonroot "$path"; then
            issue "$path is writable by a non-root owner/group/other."
        fi
    done < <(find "$SUDOERS_D" -maxdepth 1 \( -type f -o -type d \) -print0)
fi

header "Summary"
echo "Insecure findings: $issues"
echo "Review warnings:   $warnings"

if (( issues > 0 )); then
    echo
    echo "One or more clearly risky sudoers conditions were found."
    exit 1
elif (( warnings > 0 )); then
    echo
    echo "No definite permission/syntax failure was found, but review the warnings."
    exit 0
else
    good "No checked sudoers issues found."
    exit 0
fi
