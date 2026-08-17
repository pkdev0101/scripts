import os
import filecmp
import mimetypes
import subprocess
import stat
import re


# ============================================================
# CONFIGURATION
# ============================================================

REFERENCE_ETC = "/mnt/hgfs/Downloads/PR1/etc/"
LIVE_ETC = "/etc"

# Directories/files that deserve extra attention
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

# Patterns that are interesting when found in unexpected /etc files.
# These are indicators, not proof of malicious behavior.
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
# BASIC HELPERS
# ============================================================

def safe_listdir(path):
    """Return directory entries while skipping symlinks."""
    try:
        return [
            item
            for item in os.listdir(path)
            if not os.path.islink(os.path.join(path, item))
        ]
    except (PermissionError, FileNotFoundError, OSError):
        return []


def run_command(command):
    """Run a system command and return stdout."""
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30
        )

        return result.stdout.strip()

    except Exception:
        return ""


def is_probably_text(file_path):
    """
    Detect text files.

    MIME types are unreliable for /etc because many configuration
    files have no extension, so also inspect the first few KB.
    """

    mime, _ = mimetypes.guess_type(file_path)

    if mime and mime.startswith("text"):
        return True

    try:
        with open(file_path, "rb") as f:
            data = f.read(8192)

        if b"\x00" in data:
            return False

        data.decode("utf-8")

        return True

    except UnicodeDecodeError:
        return False

    except (PermissionError, OSError):
        return False


def read_text_safe(file_path, max_bytes=200000):
    """Read a text file without letting huge files overwhelm the scan."""

    try:
        with open(
            file_path,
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

def get_package_owner(file_path):
    """
    Ask dpkg which installed package owns a file.
    """

    output = run_command([
        "dpkg-query",
        "-S",
        file_path
    ])

    if not output:
        return None

    first = output.splitlines()[0]

    if ":" not in first:
        return None

    return first.split(":", 1)[0]


# ============================================================
# DEBSUMS
# ============================================================

def get_modified_package_files():

    modified = set()

    if not os.path.exists("/usr/bin/debsums"):
        return modified

    output = run_command([
        "debsums",
        "-ca"
    ])

    for line in output.splitlines():

        line = line.strip()

        if line.startswith("/"):
            modified.add(
                os.path.normpath(line)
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

        ref_entries = set(
            safe_listdir(ref_dir)
        )

        live_entries = set(
            safe_listdir(live_dir)
        )

        # ----------------------------------------
        # only reference
        # ----------------------------------------

        for name in ref_entries - live_entries:

            ref_path = os.path.join(
                ref_dir,
                name
            )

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

        # ----------------------------------------
        # only live
        # ----------------------------------------

        for name in live_entries - ref_entries:

            live_path = os.path.join(
                live_dir,
                name
            )

            # If it is a directory, capture files inside it.
            if os.path.isdir(live_path):

                for root, dirs, files in os.walk(
                    live_path
                ):

                    dirs[:] = [
                        d for d in dirs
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

        # ----------------------------------------
        # common
        # ----------------------------------------

        for name in ref_entries & live_entries:

            ref_path = os.path.join(
                ref_dir,
                name
            )

            live_path = os.path.join(
                live_dir,
                name
            )

            if (
                os.path.isdir(ref_path)
                and
                os.path.isdir(live_path)
            ):

                recurse(
                    ref_path,
                    live_path
                )

            elif (
                os.path.isfile(ref_path)
                and
                os.path.isfile(live_path)
            ):

                try:

                    if not filecmp.cmp(
                        ref_path,
                        live_path,
                        shallow=False
                    ):

                        changed.add(
                            live_path
                        )

                except (
                    PermissionError,
                    OSError
                ):
                    pass

    recurse(
        reference,
        live
    )

    return (
        live_only,
        reference_only,
        changed
    )


# ============================================================
# FILE PROPERTIES
# ============================================================

def is_executable(path):

    try:

        mode = os.stat(path).st_mode

        return bool(
            mode
            & (
                stat.S_IXUSR
                | stat.S_IXGRP
                | stat.S_IXOTH
            )
        )

    except OSError:
        return False


def is_hidden_file(path):

    name = os.path.basename(path)

    return (
        name.startswith(".")
        and name not in (
            ".",
            ".."
        )
    )


def is_high_risk_location(path):

    path = os.path.normpath(path)

    if path in HIGH_RISK_FILES:
        return True

    return any(
        path.startswith(directory)
        for directory in HIGH_RISK_PATHS
    )


def looks_like_script(path):

    lower = path.lower()

    if lower.endswith(
        SCRIPT_EXTENSIONS
    ):
        return True

    if not is_probably_text(path):
        return False

    text = read_text_safe(
        path,
        512
    )

    first_line = (
        text.splitlines()[0]
        if text
        else ""
    )

    return first_line.startswith(
        "#!"
    )


# ============================================================
# CONTENT ANALYSIS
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

                findings.append(
                    description
                )

        except re.error:
            continue

    return findings


# ============================================================
# SUSPICION SCORING
# ============================================================

def score_file(
    path,
    live_only,
    reference_changed,
    package_modified
):

    score = 0
    reasons = []

    owner = get_package_owner(path)

    # -------------------------------------------
    # Not in reference
    # -------------------------------------------

    if path in live_only:

        score += 3

        reasons.append(
            "not present in known-good /etc reference"
        )

    # -------------------------------------------
    # No package ownership
    # -------------------------------------------

    if owner is None:

        score += 2

        reasons.append(
            "not owned by an installed dpkg package"
        )

    # -------------------------------------------
    # Reference changed
    # -------------------------------------------

    if path in reference_changed:

        score += 2

        reasons.append(
            "different from known-good reference"
        )

    # -------------------------------------------
    # Package verification failed
    # -------------------------------------------

    if path in package_modified:

        score += 3

        reasons.append(
            "different from packaged checksum"
        )

    # -------------------------------------------
    # Security-sensitive location
    # -------------------------------------------

    if is_high_risk_location(path):

        score += 2

        reasons.append(
            "security/persistence-sensitive location"
        )

    # -------------------------------------------
    # Executable
    # -------------------------------------------

    if is_executable(path):

        score += 2

        reasons.append(
            "file is executable"
        )

    # -------------------------------------------
    # Script
    # -------------------------------------------

    if looks_like_script(path):

        score += 1

        reasons.append(
            "appears to be a script"
        )

    # -------------------------------------------
    # Hidden file
    # -------------------------------------------

    if is_hidden_file(path):

        score += 2

        reasons.append(
            "hidden file"
        )

    # -------------------------------------------
    # Content inspection
    # -------------------------------------------

    content_findings = inspect_contents(
        path
    )

    for finding in content_findings:

        score += 2

        reasons.append(
            finding
        )

    # -------------------------------------------
    # Exceptionally sensitive files
    # -------------------------------------------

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


# ============================================================
# SEVERITY
# ============================================================

def severity(score):

    if score >= 10:
        return "CRITICAL"

    if score >= 7:
        return "HIGH"

    if score >= 4:
        return "MEDIUM"

    return "LOW"


# ============================================================
# SCAN LIVE /etc
# ============================================================

def scan_etc():

    files = []

    for root, dirs, filenames in os.walk(
        LIVE_ETC
    ):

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

            if os.path.islink(path):
                continue

            files.append(path)

    return files


# ============================================================
# MAIN
# ============================================================

print("=" * 80)
print("IICS /etc INTEGRITY + SUSPICIOUS FILE SCANNER")
print("=" * 80)

print()
print("Reference:")
print(REFERENCE_ETC)

print()
print("Live:")
print(LIVE_ETC)

print()
print("Comparing reference filesystem...")

live_only, reference_only, reference_changed = compare_reference(
    REFERENCE_ETC,
    LIVE_ETC
)

print("Checking package checksums...")

package_modified = get_modified_package_files()

if not os.path.exists("/usr/bin/debsums"):

    print()
    print(
        "WARNING: debsums is not installed."
    )

    print(
        "Package checksum verification will be skipped."
    )

print()
print("Scanning live /etc...")

live_files = scan_etc()

results = []


# ============================================================
# SCORE FILES
# ============================================================

for index, path in enumerate(
    live_files,
    start=1
):

    result = score_file(
        path,
        live_only,
        reference_changed,
        package_modified
    )

    results.append(result)


# highest score first
results.sort(
    key=lambda x: (
        -x["score"],
        x["path"]
    )
)


# ============================================================
# REPORT 1
# ============================================================

print()
print("=" * 80)
print("NEW FILES NOT PRESENT IN REFERENCE")
print("=" * 80)

for path in sorted(live_only):

    print(path)


# ============================================================
# REPORT 2
# ============================================================

print()
print("=" * 80)
print("FILES DIFFERENT FROM REFERENCE")
print("=" * 80)

for path in sorted(reference_changed):

    print(path)


# ============================================================
# REPORT 3
# ============================================================

print()
print("=" * 80)
print("FILES MISSING FROM LIVE /etc")
print("=" * 80)

for path in sorted(reference_only):

    print(path)


# ============================================================
# REPORT 4
# ============================================================

print()
print("=" * 80)
print("PACKAGE CHECKSUM DIFFERENCES")
print("=" * 80)

etc_package_modified = sorted(
    path
    for path in package_modified
    if path.startswith("/etc/")
)

for path in etc_package_modified:

    print(path)


# ============================================================
# PRIORITY REPORT
# ============================================================

print()
print("=" * 80)
print("HIGH PRIORITY / SUSPICIOUS FILES")
print("=" * 80)

interesting = [
    result
    for result in results
    if result["score"] >= 4
]

if not interesting:

    print()
    print(
        "No files reached the MEDIUM suspicion threshold."
    )


for result in interesting:

    level = severity(
        result["score"]
    )

    print()
    print(
        f"[{level}] "
        f"{result['path']}"
    )

    print(
        f"Score: {result['score']}"
    )

    if result["owner"]:

        print(
            f"Package: {result['owner']}"
        )

    else:

        print(
            "Package: UNOWNED"
        )

    print("Reasons:")

    for reason in result["reasons"]:

        print(
            f"  + {reason}"
        )


# ============================================================
# CRITICAL / HIGH ONLY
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

    print()
    print(
        "No HIGH or CRITICAL files detected."
    )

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

        for reason in result["reasons"]:

            print(
                f"    {reason}"
            )


# ============================================================
# SUMMARY
# ============================================================

critical_count = sum(
    1
    for r in results
    if severity(r["score"]) == "CRITICAL"
)

high_count = sum(
    1
    for r in results
    if severity(r["score"]) == "HIGH"
)

medium_count = sum(
    1
    for r in results
    if severity(r["score"]) == "MEDIUM"
)

print()
print("=" * 80)
print("SUMMARY")
print("=" * 80)

print(
    f"Total /etc files scanned:        {len(live_files)}"
)

print(
    f"New files vs reference:          {len(live_only)}"
)

print(
    f"Changed vs reference:            {len(reference_changed)}"
)

print(
    f"Missing vs reference:            {len(reference_only)}"
)

print(
    f"Package checksum differences:    {len(etc_package_modified)}"
)

print()

print(
    f"CRITICAL findings:               {critical_count}"
)

print(
    f"HIGH findings:                   {high_count}"
)

print(
    f"MEDIUM findings:                 {medium_count}"
)

print()
print("=" * 80)
print(
    "Review CRITICAL/HIGH findings before MEDIUM findings."
)
print(
    "A suspicious rating does NOT automatically mean the file is malicious."
)
print("=" * 80)
