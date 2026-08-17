import os
import filecmp
import subprocess
import stat
import re
import shutil


# ============================================================
# CONFIGURATION
# ============================================================

REFERENCE_USR = "/mnt/hgfs/Downloads/PR1/usr/"
LIVE_USR = "/usr"

AUTO_INSTALL_DEBSUMS = True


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
    (r"\bchmod\s+[+]?x\b", "makes another file executable"),
    (r"\bpython[23]?\s+-c\b", "executes inline Python"),
    (r"\bperl\s+-e\b", "executes inline Perl"),
    (r"\bbash\s+-c\b", "executes inline Bash"),
    (r"\bsh\s+-c\b", "executes inline shell"),
    (r"\beval\b", "contains eval"),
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

        return (
            result.returncode,
            result.stdout.strip(),
            result.stderr.strip()
        )

    except Exception as e:
        return 1, "", str(e)


# ============================================================
# DEBSUMS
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

    print("[!] debsums not installed.")

    if not AUTO_INSTALL_DEBSUMS:
        print("[!] Continuing without debsums.")
        return False

    if os.geteuid() != 0:
        print("[!] Run script with sudo to install debsums.")
        return False

    if shutil.which("apt-get") is None:
        print("[!] apt-get unavailable.")
        return False

    print("[*] Installing debsums...")

    code, stdout, stderr = run_command(
        ["apt-get", "install", "-y", "debsums"],
        timeout=300
    )

    if code == 0 and shutil.which("debsums"):
        print("[OK] debsums installed.")
        return True

    print("[!] debsums installation failed.")
    print("[!] Continuing without it.")

    return False


def get_modified_package_files(available):

    modified = set()

    if not available:
        return modified

    print("[*] Running debsums...")

    code, output, error = run_command(
        ["debsums", "-c"],
        timeout=600
    )

    for line in output.splitlines():

        line = line.strip()

        if line.startswith("/"):
            modified.add(
                os.path.normpath(line)
            )

    print(
        f"[OK] debsums reported {len(modified)} changed package files."
    )

    return modified


# ============================================================
# BASIC HELPERS
# ============================================================

def safe_listdir(path):

    try:
        return [
            x
            for x in os.listdir(path)
            if not os.path.islink(
                os.path.join(path, x)
            )
        ]

    except (
        PermissionError,
        FileNotFoundError,
        OSError
    ):
        return []


def is_probably_text(path):

    try:

        with open(path, "rb") as f:
            data = f.read(8192)

        if b"\x00" in data:
            return False

        data.decode("utf-8")

        return True

    except (
        UnicodeDecodeError,
        PermissionError,
        OSError
    ):
        return False


def read_text_safe(path):

    try:

        with open(
            path,
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as f:

            return f.read(200000)

    except (PermissionError, OSError):
        return ""


# ============================================================
# DPKG
# ============================================================

def get_package_owner(path):

    code, output, _ = run_command([
        "dpkg-query",
        "-S",
        path
    ])

    if code != 0 or not output:
        return None

    first = output.splitlines()[0]

    if ":" not in first:
        return None

    return first.split(":", 1)[0]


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

                except (
                    PermissionError,
                    OSError
                ):
                    pass

    recurse(reference, live)

    return (
        live_only,
        reference_only,
        changed
    )


# ============================================================
# FILE PROPERTIES
# ============================================================

def mode(path):

    try:
        return os.stat(path).st_mode

    except OSError:
        return 0


def is_executable(path):

    return bool(
        mode(path) & (
            stat.S_IXUSR |
            stat.S_IXGRP |
            stat.S_IXOTH
        )
    )


def has_suid(path):

    return bool(
        mode(path) & stat.S_ISUID
    )


def has_sgid(path):

    return bool(
        mode(path) & stat.S_ISGID
    )


def is_elf(path):

    try:

        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"

    except (PermissionError, OSError):
        return False


def looks_like_script(path):

    if path.lower().endswith(
        SCRIPT_EXTENSIONS
    ):
        return True

    if not is_probably_text(path):
        return False

    text = read_text_safe(path)

    return (
        bool(text)
        and text.splitlines()[0].startswith("#!")
    )


def looks_like_library(path):

    lower = path.lower()

    return (
        lower.endswith(LIBRARY_EXTENSIONS)
        or ".so." in lower
    )


def high_risk_location(path):

    return any(
        path.startswith(directory)
        for directory in HIGH_RISK_PATHS
    )


def hidden(path):

    return os.path.basename(path).startswith(".")


# ============================================================
# CONTENT
# ============================================================

def inspect_contents(path):

    if not is_probably_text(path):
        return []

    text = read_text_safe(path)

    results = []

    for pattern, description in SUSPICIOUS_PATTERNS:

        if re.search(
            pattern,
            text,
            re.IGNORECASE
        ):

            results.append(description)

    return results


# ============================================================
# SCORE
# ============================================================

def score_file(
    path,
    live_only,
    changed,
    package_modified
):

    score = 0
    reasons = []

    owner = get_package_owner(path)

    if path in live_only:

        score += 3
        reasons.append(
            "not present in clean /usr reference"
        )

    if owner is None:

        score += 3
        reasons.append(
            "not owned by dpkg package"
        )

    if path in changed:

        score += 2
        reasons.append(
            "different from clean reference"
        )

    if path in package_modified:

        score += 4
        reasons.append(
            "package checksum changed"
        )

    if high_risk_location(path):

        score += 1
        reasons.append(
            "executable/library-sensitive location"
        )

    if is_executable(path):

        score += 2
        reasons.append(
            "executable"
        )

    if is_elf(path):

        score += 2
        reasons.append(
            "ELF binary/library"
        )

    if looks_like_script(path):

        score += 1
        reasons.append(
            "script"
        )

    if looks_like_library(path):

        score += 1
        reasons.append(
            "shared library"
        )

    if has_suid(path):

        score += 5
        reasons.append(
            "SUID permission"
        )

    if has_sgid(path):

        score += 3
        reasons.append(
            "SGID permission"
        )

    if hidden(path):

        score += 2
        reasons.append(
            "hidden file"
        )

    for finding in inspect_contents(path):

        score += 2
        reasons.append(finding)

    return {
        "path": path,
        "score": score,
        "owner": owner,
        "reasons": reasons
    }


def severity(score):

    if score >= 12:
        return "CRITICAL"

    if score >= 8:
        return "HIGH"

    if score >= 5:
        return "MEDIUM"

    return "LOW"


# ============================================================
# SCAN
# ============================================================

def scan_usr():

    files = []

    for root, dirs, filenames in os.walk(LIVE_USR):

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
print("IICS /usr INTEGRITY + SUSPICIOUS FILE SCANNER")
print("=" * 80)


# 1. debsums
available = ensure_debsums()


# 2. checksum verification
package_modified = get_modified_package_files(
    available
)


# 3. compare known-good reference
print()
print("[*] Comparing clean /usr reference...")

live_only, reference_only, changed = compare_reference(
    REFERENCE_USR,
    LIVE_USR
)


# 4. scan
print("[*] Scanning live /usr...")

files = scan_usr()

results = []

for path in files:

    results.append(
        score_file(
            path,
            live_only,
            changed,
            package_modified
        )
    )


results.sort(
    key=lambda x: (
        -x["score"],
        x["path"]
    )
)


# ============================================================
# TOP RESULTS
# ============================================================

print()
print("=" * 80)
print("TOP FILES TO INVESTIGATE FIRST")
print("=" * 80)

top = [
    r
    for r in results
    if r["score"] >= 8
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

            print(
                f"  + {reason}"
            )


# ============================================================
# SPECIAL /usr RESULTS
# ============================================================

print()
print("=" * 80)
print("UNOWNED EXECUTABLES")
print("=" * 80)

for result in results:

    if (
        result["owner"] is None
        and is_executable(result["path"])
    ):

        print(result["path"])


print()
print("=" * 80)
print("UNOWNED ELF BINARIES / LIBRARIES")
print("=" * 80)

for result in results:

    if (
        result["owner"] is None
        and is_elf(result["path"])
    ):

        print(result["path"])


print()
print("=" * 80)
print("SUID / SGID FILES")
print("=" * 80)

for result in results:

    path = result["path"]

    if has_suid(path) or has_sgid(path):

        flags = []

        if has_suid(path):
            flags.append("SUID")

        if has_sgid(path):
            flags.append("SGID")

        print(
            f"{path} "
            f"[{','.join(flags)}] "
            f"[{result['owner'] or 'UNOWNED'}]"
        )


# ============================================================
# SUMMARY
# ============================================================

print()
print("=" * 80)
print("SUMMARY")
print("=" * 80)

print(f"Files scanned:                  {len(files)}")
print(f"New vs reference:              {len(live_only)}")
print(f"Changed vs reference:          {len(changed)}")
print(f"Missing vs reference:          {len(reference_only)}")

print(
    "Changed package files:        "
    f"{len([p for p in package_modified if p.startswith('/usr/')])}"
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
