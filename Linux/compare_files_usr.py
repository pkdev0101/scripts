import os
import filecmp
import subprocess
import stat
import re


# ============================================================
# CONFIGURATION
# ============================================================

REFERENCE_USR = "/mnt/hgfs/Downloads/PR1/usr/"
LIVE_USR = "/usr"


# Locations where unexpected files deserve extra attention
HIGH_RISK_PATHS = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/local/lib/",
    "/usr/lib/systemd/system/",
)

SCRIPT_EXTENSIONS = (
    ".sh",
    ".py",
    ".pl",
    ".rb",
    ".php",
)

LIBRARY_EXTENSIONS = (
    ".so",
    ".dll",
)


# Suspicious content indicators
SUSPICIOUS_PATTERNS = [
    (r"\bcurl\b", "contains curl"),
    (r"\bwget\b", "contains wget"),
    (r"\bnc\b", "contains netcat command"),
    (r"\bnetcat\b", "contains netcat"),
    (r"\bsocat\b", "contains socat"),
    (r"/dev/tcp/", "uses /dev/tcp"),
    (r"\bnohup\b", "contains nohup"),
    (r"\bbase64\s+(-d|--decode)", "decodes Base64"),
    (r"\bchmod\s+[+]?x\b", "makes another file executable"),
    (r"\bpython[23]?\s+-c\b", "executes inline Python"),
    (r"\bperl\s+-e\b", "executes inline Perl"),
    (r"\bbash\s+-c\b", "executes inline Bash"),
    (r"\bsh\s+-c\b", "executes inline shell"),
    (r"\beval\b", "contains eval"),
]


# ============================================================
# BASIC HELPERS
# ============================================================

def safe_listdir(path):
    """List directory contents, skipping symlinks."""
    try:
        return [
            item
            for item in os.listdir(path)
            if not os.path.islink(os.path.join(path, item))
        ]
    except (PermissionError, FileNotFoundError, OSError):
        return []


def run_command(command):
    """Run a system command safely and return stdout."""
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60
        )

        return result.stdout.strip()

    except Exception:
        return ""


def is_probably_text(path):
    """Detect whether a file appears to contain text."""

    try:
        with open(path, "rb") as f:
            data = f.read(8192)

        if b"\x00" in data:
            return False

        data.decode("utf-8")

        return True

    except UnicodeDecodeError:
        return False

    except (PermissionError, OSError):
        return False


def read_text_safe(path, max_bytes=200000):
    """Read a limited amount of a text file."""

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

def get_package_owner(path):
    """
    Determine which installed dpkg package owns the file.
    """

    output = run_command([
        "dpkg-query",
        "-S",
        path
    ])

    if not output:
        return None

    first = output.splitlines()[0]

    if ":" not in first:
        return None

    return first.split(":", 1)[0]


# ============================================================
# PACKAGE CHECKSUMS
# ============================================================

def get_modified_package_files():
    """
    Use debsums to detect package files whose checksums changed.
    """

    modified = set()

    if not os.path.exists("/usr/bin/debsums"):
        return modified

    output = run_command([
        "debsums",
        "-c"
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

        # ----------------------------------------------------
        # Missing from live system
        # ----------------------------------------------------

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

        # ----------------------------------------------------
        # New on live system
        # ----------------------------------------------------

        for name in live_entries - ref_entries:

            live_path = os.path.join(
                live_dir,
                name
            )

            if os.path.isdir(live_path):

                for root, dirs, files in os.walk(
                    live_path
                ):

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

        # ----------------------------------------------------
        # Common files
        # ----------------------------------------------------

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
                and os.path.isdir(live_path)
            ):

                recurse(
                    ref_path,
                    live_path
                )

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
            mode & (
                stat.S_IXUSR |
                stat.S_IXGRP |
                stat.S_IXOTH
            )
        )

    except OSError:
        return False


def has_suid(path):

    try:

        mode = os.stat(path).st_mode

        return bool(
            mode & stat.S_ISUID
        )

    except OSError:
        return False


def has_sgid(path):

    try:

        mode = os.stat(path).st_mode

        return bool(
            mode & stat.S_ISGID
        )

    except OSError:
        return False


def is_hidden(path):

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

    return any(
        path.startswith(location)
        for location in HIGH_RISK_PATHS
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

    if not text:
        return False

    first_line = text.splitlines()[0]

    return first_line.startswith("#!")


def looks_like_library(path):

    lower = path.lower()

    if ".so." in lower:
        return True

    return lower.endswith(
        LIBRARY_EXTENSIONS
    )


def is_elf(path):
    """Check whether a file is a Linux ELF executable/library."""

    try:

        with open(path, "rb") as f:
            header = f.read(4)

        return header == b"\x7fELF"

    except (PermissionError, OSError):
        return False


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
# SCORING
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

    # --------------------------------------------------------
    # New file
    # --------------------------------------------------------

    if path in live_only:

        score += 3

        reasons.append(
            "not present in known-good /usr reference"
        )

    # --------------------------------------------------------
    # Package ownership
    # --------------------------------------------------------

    if owner is None:

        score += 3

        reasons.append(
            "not owned by an installed dpkg package"
        )

    # --------------------------------------------------------
    # Changed reference
    # --------------------------------------------------------

    if path in reference_changed:

        score += 2

        reasons.append(
            "different from known-good /usr reference"
        )

    # --------------------------------------------------------
    # Package checksum
    # --------------------------------------------------------

    if path in package_modified:

        score += 4

        reasons.append(
            "package checksum differs from installed package"
        )

    # --------------------------------------------------------
    # Important location
    # --------------------------------------------------------

    if is_high_risk_location(path):

        score += 1

        reasons.append(
            "located in executable/library-sensitive /usr path"
        )

    # --------------------------------------------------------
    # Executable
    # --------------------------------------------------------

    if is_executable(path):

        score += 2

        reasons.append(
            "file is executable"
        )

    # --------------------------------------------------------
    # ELF binary
    # --------------------------------------------------------

    if is_elf(path):

        score += 2

        reasons.append(
            "ELF executable/library"
        )

    # --------------------------------------------------------
    # Script
    # --------------------------------------------------------

    if looks_like_script(path):

        score += 1

        reasons.append(
            "appears to be a script"
        )

    # --------------------------------------------------------
    # Library
    # --------------------------------------------------------

    if looks_like_library(path):

        score += 1

        reasons.append(
            "appears to be a shared library"
        )

    # --------------------------------------------------------
    # SUID
    # --------------------------------------------------------

    if has_suid(path):

        score += 5

        reasons.append(
            "SUID permission set"
        )

    # --------------------------------------------------------
    # SGID
    # --------------------------------------------------------

    if has_sgid(path):

        score += 3

        reasons.append(
            "SGID permission set"
        )

    # --------------------------------------------------------
    # Hidden
    # --------------------------------------------------------

    if is_hidden(path):

        score += 2

        reasons.append(
            "hidden file"
        )

    # --------------------------------------------------------
    # Suspicious commands
    # --------------------------------------------------------

    findings = inspect_contents(path)

    for finding in findings:

        score += 2

        reasons.append(
            finding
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

    if score >= 12:
        return "CRITICAL"

    if score >= 8:
        return "HIGH"

    if score >= 5:
        return "MEDIUM"

    return "LOW"


# ============================================================
# SCAN /usr
# ============================================================

def scan_usr():

    files = []

    for root, dirs, filenames in os.walk(
        LIVE_USR
    ):

        # Do not follow symlinks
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
print("IICS /usr INTEGRITY + SUSPICIOUS FILE SCANNER")
print("=" * 80)

print()
print("Reference:")
print(REFERENCE_USR)

print()
print("Live:")
print(LIVE_USR)

print()
print("Comparing /usr against reference...")

live_only, reference_only, reference_changed = compare_reference(
    REFERENCE_USR,
    LIVE_USR
)

print("Checking package checksums...")

package_modified = get_modified_package_files()

if not os.path.exists("/usr/bin/debsums"):

    print()
    print("WARNING: debsums is not installed.")
    print("Package checksum verification will be skipped.")

print()
print("Scanning live /usr...")

live_files = scan_usr()

results = []


# ============================================================
# SCORE FILES
# ============================================================

for path in live_files:

    result = score_file(
        path,
        live_only,
        reference_changed,
        package_modified
    )

    results.append(result)


results.sort(
    key=lambda x: (
        -x["score"],
        x["path"]
    )
)


# ============================================================
# NEW FILES
# ============================================================

print()
print("=" * 80)
print("NEW FILES NOT PRESENT IN REFERENCE")
print("=" * 80)

for path in sorted(live_only):
    print(path)


# ============================================================
# CHANGED FILES
# ============================================================

print()
print("=" * 80)
print("FILES DIFFERENT FROM REFERENCE")
print("=" * 80)

for path in sorted(reference_changed):
    print(path)


# ============================================================
# MISSING FILES
# ============================================================

print()
print("=" * 80)
print("FILES MISSING FROM LIVE /usr")
print("=" * 80)

for path in sorted(reference_only):
    print(path)


# ============================================================
# PACKAGE CHECKSUM DIFFERENCES
# ============================================================

print()
print("=" * 80)
print("PACKAGE CHECKSUM DIFFERENCES UNDER /usr")
print("=" * 80)

usr_package_modified = sorted(
    path
    for path in package_modified
    if path.startswith("/usr/")
)

for path in usr_package_modified:
    print(path)


# ============================================================
# UNOWNED EXECUTABLES
# ============================================================

print()
print("=" * 80)
print("UNOWNED EXECUTABLES")
print("=" * 80)

unowned_executables = []

for result in results:

    if (
        result["owner"] is None
        and is_executable(result["path"])
    ):

        unowned_executables.append(
            result["path"]
        )


if not unowned_executables:

    print("None")

else:

    for path in unowned_executables:
        print(path)


# ============================================================
# UNOWNED ELF BINARIES
# ============================================================

print()
print("=" * 80)
print("UNOWNED ELF BINARIES / LIBRARIES")
print("=" * 80)

unowned_elf = []

for result in results:

    if (
        result["owner"] is None
        and is_elf(result["path"])
    ):

        unowned_elf.append(
            result["path"]
        )


if not unowned_elf:

    print("None")

else:

    for path in unowned_elf:
        print(path)


# ============================================================
# SUID / SGID
# ============================================================

print()
print("=" * 80)
print("SUID / SGID FILES")
print("=" * 80)

privileged_files = []

for result in results:

    path = result["path"]

    if (
        has_suid(path)
        or has_sgid(path)
    ):

        privileged_files.append(
            result
        )


for result in privileged_files:

    path = result["path"]

    flags = []

    if has_suid(path):
        flags.append("SUID")

    if has_sgid(path):
        flags.append("SGID")

    owner = (
        result["owner"]
        if result["owner"]
        else "UNOWNED"
    )

    print(
        f"{path} [{','.join(flags)}] [{owner}]"
    )


# ============================================================
# SUSPICIOUS FILES
# ============================================================

print()
print("=" * 80)
print("HIGH PRIORITY / SUSPICIOUS FILES")
print("=" * 80)

interesting = [
    result
    for result in results
    if result["score"] >= 5
]


if not interesting:

    print()
    print(
        "No files reached the MEDIUM suspicion threshold."
    )


for result in interesting:

    print()

    print(
        f"[{severity(result['score'])}] "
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
# TOP FILES
# ============================================================

print()
print("=" * 80)
print("TOP FILES TO INVESTIGATE FIRST")
print("=" * 80)

top = [
    result
    for result in results
    if result["score"] >= 8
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

        if result["owner"]:

            print(
                f"Package: {result['owner']}"
            )

        else:

            print(
                "Package: UNOWNED"
            )

        for reason in result["reasons"]:

            print(
                f"    + {reason}"
            )


# ============================================================
# SUMMARY
# ============================================================

critical_count = sum(
    1
    for result in results
    if severity(result["score"]) == "CRITICAL"
)

high_count = sum(
    1
    for result in results
    if severity(result["score"]) == "HIGH"
)

medium_count = sum(
    1
    for result in results
    if severity(result["score"]) == "MEDIUM"
)


print()
print("=" * 80)
print("SUMMARY")
print("=" * 80)

print(
    f"Total /usr files scanned:          {len(live_files)}"
)

print(
    f"New files vs reference:            {len(live_only)}"
)

print(
    f"Changed vs reference:              {len(reference_changed)}"
)

print(
    f"Missing vs reference:              {len(reference_only)}"
)

print(
    f"Package checksum differences:      {len(usr_package_modified)}"
)

print(
    f"Unowned executables:               {len(unowned_executables)}"
)

print(
    f"Unowned ELF binaries/libraries:    {len(unowned_elf)}"
)

print(
    f"SUID/SGID files:                   {len(privileged_files)}"
)

print()

print(
    f"CRITICAL findings:                 {critical_count}"
)

print(
    f"HIGH findings:                     {high_count}"
)

print(
    f"MEDIUM findings:                   {medium_count}"
)

print()
print("=" * 80)
print("Review CRITICAL and HIGH findings first.")
print("A suspicious rating does NOT automatically mean malware.")
print("=" * 80)
