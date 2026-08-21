import os
import filecmp
import mimetypes
import subprocess
import stat
import re
import shutil


# ============================================================
# CONFIGURATION
# ============================================================

REFERENCE_ETC = "/mnt/hgfs/Downloads/PR1/etc/"
LIVE_ETC = "/etc"

# Set False if you DO NOT want the script installing packages
AUTO_INSTALL_DEBSUMS = True

# Number of paths passed to dpkg-query -S at once.
# Batching avoids spawning one dpkg-query process for every file in /etc.
DPKG_QUERY_BATCH_SIZE = 250

# Keep integrity checking focused on /etc configuration files.
# `debsums -ce` checks changed configuration files only, which is
# much faster and more relevant for this /etc scanner than `-ca`.
DEBSUMS_TIMEOUT = 120


HIGH_RISK_PATHS = (
    "/etc/cron.d/",
    "/etc/cron.daily/",
    "/etc/cron.hourly/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/etc/systemd/system/",
    "/etc/init.d/",
    "/etc/profile.d/",
    "/etc/sudoers.d/",
    "/etc/pam.d/",
    "/etc/ssh/",
    "/etc/ld.so.conf.d/",
)

HIGH_RISK_FILES = {
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/crontab",
    "/etc/rc.local",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/environment",
    "/etc/hosts",
    "/etc/ld.so.preload",
    "/etc/ssh/sshd_config",
}

SCRIPT_EXTENSIONS = (
    ".sh",
    ".py",
    ".pl",
    ".rb",
    ".php",
)

SUSPICIOUS_PATTERNS = [
    (r"\bcurl\b", "contains curl"),
    (r"\bwget\b", "contains wget"),
    (r"\bnc\b", "contains netcat command"),
    (r"\bnetcat\b", "contains netcat"),
    (r"\bsocat\b", "contains socat"),
    (r"/dev/tcp/", "uses /dev/tcp"),
    (r"\bnohup\b", "contains nohup"),
    (r"\bbase64\s+(-d|--decode)", "decodes Base64"),
    (r"\bchmod\s+[+]?x\b", "makes a file executable"),
    (r"\bpython[23]?\s+-c\b", "executes inline Python"),
    (r"\bperl\s+-e\b", "executes inline Perl"),
    (r"\bbash\s+-c\b", "executes inline Bash"),
    (r"\bsh\s+-c\b", "executes inline shell"),
    (r"\beval\b", "contains eval"),
    (r"\bexec\b", "contains exec"),
    (r"@reboot", "cron @reboot persistence"),
]


# ============================================================
# COMMAND HELPERS
# ============================================================

def run_command(command, timeout=120):
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout
        )

        return result.returncode, result.stdout.strip(), result.stderr.strip()

    except subprocess.TimeoutExpired as e:
        stdout = e.stdout or ""
        stderr = e.stderr or ""

        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="ignore")

        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="ignore")

        return 124, stdout.strip(), (
            stderr.strip() or f"Command timed out after {timeout} seconds"
        )

    except Exception as e:
        return 1, "", str(e)


# ============================================================
# DEBSUMS SETUP
# ============================================================

def ensure_debsums():

    print()
    print("=" * 80)
    print("DEBSUMS CHECK")
    print("=" * 80)

    existing = shutil.which("debsums")

    if existing:
        print(f"[OK] debsums found: {existing}")
        return True

    print("[!] debsums is not currently installed.")

    if not AUTO_INSTALL_DEBSUMS:
        print("[!] Automatic installation disabled.")
        print("[!] Continuing without debsums.")
        return False

    if os.geteuid() != 0:
        print("[!] Script is not running as root.")
        print("[!] Cannot automatically install debsums.")
        print("[!] Run with sudo or install debsums manually.")
        return False

    if shutil.which("apt-get") is None:
        print("[!] apt-get was not found.")
        print("[!] This may not be a Debian/Ubuntu/Mint system.")
        return False

    print("[*] Attempting to install debsums...")

    code, stdout, stderr = run_command(
        ["apt-get", "install", "-y", "debsums"],
        timeout=300
    )

    if code == 0 and shutil.which("debsums"):
        print("[OK] debsums installed successfully.")
        return True

    print("[!] Could not install debsums.")

    if stderr:
        print(stderr)

    print("[!] Scanner will continue WITHOUT debsums.")
    return False


# ============================================================
# BASIC FILE HELPERS
# ============================================================

def safe_listdir(path):
    try:
        return [
            item
            for item in os.listdir(path)
            if not os.path.islink(os.path.join(path, item))
        ]
    except (PermissionError, FileNotFoundError, OSError):
        return []


def is_probably_text(path):

    mime, _ = mimetypes.guess_type(path)

    if mime and mime.startswith("text"):
        return True

    try:
        with open(path, "rb") as f:
            data = f.read(8192)

        if b"\x00" in data:
            return False

        data.decode("utf-8")
        return True

    except (UnicodeDecodeError, PermissionError, OSError):
        return False


def read_text_safe(path, max_bytes=200000):

    try:
        with open(
            path,
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as f:
            return f.read(max_bytes)

    except (PermissionError, OSError):
        return ""


# ============================================================
# PACKAGE OWNERSHIP
# ============================================================

def get_package_owners(paths, batch_size=DPKG_QUERY_BATCH_SIZE):
    """
    Return {path: package_or_None} for all supplied paths.

    The old version ran `dpkg-query -S` once per /etc file. On a normal
    Mint installation that can mean thousands of subprocesses and make
    the scanner appear to hang. This version queries paths in batches.
    """

    normalized_paths = [os.path.normpath(path) for path in paths]
    owners = {path: None for path in normalized_paths}

    if not normalized_paths:
        return owners

    total = len(normalized_paths)

    for start in range(0, total, batch_size):
        batch = normalized_paths[start:start + batch_size]

        code, output, error = run_command(
            ["dpkg-query", "-S", "--", *batch],
            timeout=180
        )

        # dpkg-query -S may return a non-zero exit status when some paths
        # are unowned while still printing successful matches. Parse stdout
        # regardless of the return code.
        if output:
            for line in output.splitlines():
                if ": " not in line:
                    continue

                package_part, matched_path = line.split(": ", 1)
                matched_path = os.path.normpath(matched_path.strip())

                package = package_part.split(",", 1)[0].strip()

                if matched_path in owners:
                    owners[matched_path] = package

        done = min(start + len(batch), total)
        print(
            f"\r[*] Package ownership lookup: {done}/{total}",
            end="",
            flush=True
        )

    print()
    return owners


# ============================================================
# DEBSUMS SCAN
# ============================================================

def get_modified_package_files(debsums_available):

    modified = set()

    if not debsums_available:
        return modified

    print()
    print("[*] Running fast debsums check on package configuration files only...")
    print(f"[*] debsums timeout: {DEBSUMS_TIMEOUT} seconds")

    # -c = report changed files
    # -e = check configuration files only
    #
    # This scanner targets /etc, so checking every regular package file
    # on the entire system with `debsums -ca` wastes a lot of time.
    code, output, error = run_command(
        ["debsums", "-ce"],
        timeout=DEBSUMS_TIMEOUT
    )

    for line in output.splitlines():

        line = line.strip()

        if line.startswith("/"):
            modified.add(
                os.path.normpath(line)
            )

    if code == 124:
        print("[!] debsums timed out; continuing with the results collected so far.")
        if error:
            print(f"[!] {error}")
    elif code not in (0, 1):
        print(f"[!] debsums exited with status {code}; continuing.")
        if error:
            print(f"[!] {error}")
    else:
        print(
            f"[OK] debsums reported {len(modified)} changed configuration files."
        )

    return modified


# ============================================================
# REFERENCE COMPARISON
# ============================================================

def compare_reference(reference, live):

    live_only = set()
    reference_only = set()
    changed = set()

    def recurse(ref_dir, live_dir):

        ref_entries = set(safe_listdir(ref_dir))
        live_entries = set(safe_listdir(live_dir))

        for name in ref_entries - live_entries:

            ref_path = os.path.join(ref_dir, name)

            relative = os.path.relpath(
                ref_path,
                reference
            )

            reference_only.add(
                os.path.join(
                    live,
                    relative
                )
            )

        for name in live_entries - ref_entries:

            live_path = os.path.join(
                live_dir,
                name
            )

            if os.path.isdir(live_path):

                for root, dirs, files in os.walk(live_path):

                    dirs[:] = [
                        d
                        for d in dirs
                        if not os.path.islink(
                            os.path.join(root, d)
                        )
                    ]

                    for filename in files:

                        path = os.path.join(
                            root,
                            filename
                        )

                        if not os.path.islink(path):
                            live_only.add(path)

            else:
                live_only.add(live_path)

        for name in ref_entries & live_entries:

            ref_path = os.path.join(ref_dir, name)
            live_path = os.path.join(live_dir, name)

            if (
                os.path.isdir(ref_path)
                and os.path.isdir(live_path)
            ):
                recurse(ref_path, live_path)

            elif (
                os.path.isfile(ref_path)
                and os.path.isfile(live_path)
            ):
                try:
                    if not filecmp.cmp(
                        ref_path,
                        live_path,
                        shallow=False
                    ):
                        changed.add(live_path)

                except (PermissionError, OSError):
                    pass

    recurse(reference, live)

    return live_only, reference_only, changed


# ============================================================
# FILE CHARACTERISTICS
# ============================================================

def is_executable(path):

    try:
        mode = os.stat(path).st_mode

        return bool(
            mode & (
                stat.S_IXUSR |
                stat.S_IXGRP |
                stat.S_IXOTH
            )
        )

    except OSError:
        return False


def is_hidden_file(path):

    name = os.path.basename(path)

    return name.startswith(".") and name not in (".", "..")


def is_high_risk_location(path):

    path = os.path.normpath(path)

    if path in HIGH_RISK_FILES:
        return True

    return any(
        path.startswith(directory)
        for directory in HIGH_RISK_PATHS
    )


def looks_like_script(path):

    if path.lower().endswith(SCRIPT_EXTENSIONS):
        return True

    if not is_probably_text(path):
        return False

    text = read_text_safe(path, 512)

    if not text:
        return False

    return text.splitlines()[0].startswith("#!")


# ============================================================
# CONTENT INSPECTION
# ============================================================

def inspect_contents(path):

    findings = []

    if not is_probably_text(path):
        return findings

    text = read_text_safe(path)

    for pattern, description in SUSPICIOUS_PATTERNS:

        try:
            if re.search(
                pattern,
                text,
                re.IGNORECASE
            ):
                findings.append(description)

        except re.error:
            pass

    return findings


# ============================================================
# SCORING
# ============================================================

def score_file(
    path,
    live_only,
    reference_changed,
    package_modified,
    owner
):

    score = 0
    reasons = []

    if path in live_only:
        score += 3
        reasons.append(
            "not present in known-good /etc reference"
        )

    if owner is None:
        score += 2
        reasons.append(
            "not owned by an installed dpkg package"
        )

    if path in reference_changed:
        score += 2
        reasons.append(
            "different from known-good reference"
        )

    if path in package_modified:
        score += 3
        reasons.append(
            "different from packaged checksum"
        )

    if is_high_risk_location(path):
        score += 2
        reasons.append(
            "security/persistence-sensitive location"
        )

    if is_executable(path):
        score += 2
        reasons.append(
            "file is executable"
        )

    if looks_like_script(path):
        score += 1
        reasons.append(
            "appears to be a script"
        )

    if is_hidden_file(path):
        score += 2
        reasons.append(
            "hidden file"
        )

    for finding in inspect_contents(path):
        score += 2
        reasons.append(finding)

    if path == "/etc/ld.so.preload":
        score += 5
        reasons.append(
            "ld.so.preload can load libraries into processes"
        )

    return {
        "path": path,
        "score": score,
        "owner": owner,
        "reasons": reasons
    }


def severity(score):

    if score >= 10:
        return "CRITICAL"

    if score >= 7:
        return "HIGH"

    if score >= 4:
        return "MEDIUM"

    return "LOW"


# ============================================================
# SCAN
# ============================================================

def scan_etc():

    files = []

    for root, dirs, filenames in os.walk(LIVE_ETC):

        dirs[:] = [
            d
            for d in dirs
            if not os.path.islink(
                os.path.join(root, d)
            )
        ]

        for filename in filenames:

            path = os.path.join(
                root,
                filename
            )

            if not os.path.islink(path):
                files.append(path)

    return files


# ============================================================
# MAIN
# ============================================================

print("=" * 80)
print("IICS /etc INTEGRITY + SUSPICIOUS FILE SCANNER")
print("=" * 80)


# STEP 1 — debsums
debsums_available = ensure_debsums()


# STEP 2 — run debsums
package_modified = get_modified_package_files(
    debsums_available
)


# STEP 3 — reference comparison
print()
print("[*] Comparing clean reference against live /etc...")

live_only, reference_only, reference_changed = compare_reference(
    REFERENCE_ETC,
    LIVE_ETC
)


# STEP 4 — scan /etc
print("[*] Scanning all live /etc files...")

live_files = scan_etc()

print(f"[*] Found {len(live_files)} files under /etc.")

# Resolve dpkg ownership in batches instead of starting one dpkg-query
# subprocess for every file.
print("[*] Resolving package ownership in batches...")
package_owners = get_package_owners(live_files)

results = []

total_files = len(live_files)

for index, path in enumerate(live_files, start=1):

    results.append(
        score_file(
            path,
            live_only,
            reference_changed,
            package_modified,
            package_owners.get(os.path.normpath(path))
        )
    )

    if index == total_files or index % 100 == 0:
        print(
            f"\r[*] Scoring files: {index}/{total_files}",
            end="",
            flush=True
        )

print()


results.sort(
    key=lambda x: (
        -x["score"],
        x["path"]
    )
)


# ============================================================
# PRIORITY RESULTS
# ============================================================

print()
print("=" * 80)
print("TOP FILES TO INVESTIGATE FIRST")
print("=" * 80)

top = [
    result
    for result in results
    if result["score"] >= 7
]

if not top:
    print("No HIGH or CRITICAL files detected.")

else:

    for result in top:

        print()
        print(
            f"[{severity(result['score'])}] "
            f"{result['path']}"
        )

        print(
            f"Score: {result['score']}"
        )

        print(
            f"Package: "
            f"{result['owner'] or 'UNOWNED'}"
        )

        for reason in result["reasons"]:
            print(f"  + {reason}")


# ============================================================
# MEDIUM+
# ============================================================

print()
print("=" * 80)
print("ALL MEDIUM / HIGH / CRITICAL FINDINGS")
print("=" * 80)

for result in results:

    if result["score"] >= 4:

        print()
        print(
            f"[{severity(result['score'])}] "
            f"{result['path']}"
        )

        for reason in result["reasons"]:
            print(f"  + {reason}")


# ============================================================
# SUMMARY
# ============================================================

print()
print("=" * 80)
print("SUMMARY")
print("=" * 80)

print(f"Files scanned:                  {len(live_files)}")
print(f"New vs reference:              {len(live_only)}")
print(f"Changed vs reference:          {len(reference_changed)}")
print(f"Missing vs reference:          {len(reference_only)}")

print(
    "Changed package files:        "
    f"{len([p for p in package_modified if p.startswith('/etc/')])}"
)

print(
    f"CRITICAL findings:             "
    f"{sum(1 for r in results if severity(r['score']) == 'CRITICAL')}"
)

print(
    f"HIGH findings:                 "
    f"{sum(1 for r in results if severity(r['score']) == 'HIGH')}"
)

print(
    f"MEDIUM findings:               "
    f"{sum(1 for r in results if severity(r['score']) == 'MEDIUM')}"
)

print("=" * 80)
