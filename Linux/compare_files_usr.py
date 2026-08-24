#!/usr/bin/env python3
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

AUTO_INSTALL_DEBSUMS = False
RUN_DEBSUMS = True
DPKG_QUERY_BATCH_SIZE = 400
DEBSUMS_TIMEOUT = 600
CONTENT_READ_LIMIT = 200000
PROGRESS_EVERY = 5000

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

SCRIPT_EXTENSIONS = (".sh", ".py", ".pl", ".rb", ".php")
LIBRARY_EXTENSIONS = (".so",)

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
            timeout=timeout,
        )
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except Exception as e:
        return 1, "", str(e)


def chunks(items, size):
    for i in range(0, len(items), size):
        yield items[i:i + size]

# ============================================================
# DEBSUMS
# ============================================================

def ensure_debsums():
    print("\n" + "=" * 80)
    print("DEBSUMS CHECK")
    print("=" * 80)

    existing = shutil.which("debsums")
    if existing:
        print(f"[OK] debsums found: {existing}")
        return True

    print("[!] debsums not installed.")
    if not AUTO_INSTALL_DEBSUMS:
        print("[!] Auto-install disabled; continuing without debsums.")
        return False
    if os.geteuid() != 0 or shutil.which("apt-get") is None:
        print("[!] Cannot auto-install debsums.")
        return False

    print("[*] Installing debsums...")
    code, _, _ = run_command(["apt-get", "install", "-y", "debsums"], timeout=300)
    return code == 0 and shutil.which("debsums") is not None


def get_modified_package_files(available):
    if not RUN_DEBSUMS:
        print("[*] debsums scan disabled by RUN_DEBSUMS=False")
        return set()
    if not available:
        return set()

    print("[*] Running debsums -c (this is usually the slowest single command)...")
    code, output, error = run_command(["debsums", "-c"], timeout=DEBSUMS_TIMEOUT)
    modified = {
        os.path.normpath(line.strip())
        for line in output.splitlines()
        if line.strip().startswith("/")
    }
    if code not in (0, 1) and error:
        print(f"[!] debsums warning: {error}")
    print(f"[OK] debsums reported {len(modified)} changed package files.")
    return modified

# ============================================================
# FILE HELPERS
# ============================================================

def safe_listdir(path):
    try:
        return [
            x for x in os.listdir(path)
            if not os.path.islink(os.path.join(path, x))
        ]
    except (PermissionError, FileNotFoundError, OSError):
        return []


def mode(path):
    try:
        return os.stat(path, follow_symlinks=False).st_mode
    except OSError:
        return 0


def is_executable_mode(m):
    return bool(m & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))


def has_suid_mode(m):
    return bool(m & stat.S_ISUID)


def has_sgid_mode(m):
    return bool(m & stat.S_ISGID)


def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except (PermissionError, OSError):
        return False


def is_probably_text(path):
    try:
        with open(path, "rb") as f:
            data = f.read(8192)
        if b"\x00" in data:
            return False
        data.decode("utf-8")
        return True
    except (UnicodeDecodeError, PermissionError, OSError):
        return False


def read_text_safe(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read(CONTENT_READ_LIMIT)
    except (PermissionError, OSError):
        return ""


def looks_like_script(path):
    if path.lower().endswith(SCRIPT_EXTENSIONS):
        return True
    if not is_probably_text(path):
        return False
    text = read_text_safe(path)
    return bool(text) and text.splitlines()[0].startswith("#!")


def looks_like_library(path):
    lower = path.lower()
    return lower.endswith(LIBRARY_EXTENSIONS) or ".so." in lower


def high_risk_location(path):
    return any(path.startswith(directory) for directory in HIGH_RISK_PATHS)


def hidden(path):
    return os.path.basename(path).startswith(".")


def inspect_contents(path):
    if not is_probably_text(path):
        return []
    text = read_text_safe(path)
    return [
        description
        for pattern, description in SUSPICIOUS_PATTERNS
        if re.search(pattern, text, re.IGNORECASE)
    ]

# ============================================================
# REFERENCE COMPARISON
# ============================================================

def compare_reference(reference, live):
    live_only, reference_only, changed = set(), set(), set()

    def recurse(ref_dir, live_dir):
        ref_entries = set(safe_listdir(ref_dir))
        live_entries = set(safe_listdir(live_dir))

        for name in ref_entries - live_entries:
            ref_path = os.path.join(ref_dir, name)
            relative = os.path.relpath(ref_path, reference)
            reference_only.add(os.path.join(live, relative))

        for name in live_entries - ref_entries:
            live_path = os.path.join(live_dir, name)
            if os.path.isdir(live_path):
                for root, dirs, files in os.walk(live_path):
                    dirs[:] = [
                        d for d in dirs
                        if not os.path.islink(os.path.join(root, d))
                    ]
                    for filename in files:
                        path = os.path.join(root, filename)
                        if not os.path.islink(path):
                            live_only.add(path)
            else:
                live_only.add(live_path)

        for name in ref_entries & live_entries:
            ref_path = os.path.join(ref_dir, name)
            live_path = os.path.join(live_dir, name)
            if os.path.isdir(ref_path) and os.path.isdir(live_path):
                recurse(ref_path, live_path)
            elif os.path.isfile(ref_path) and os.path.isfile(live_path):
                try:
                    # Cheap size check first; only read both files when needed.
                    if os.path.getsize(ref_path) != os.path.getsize(live_path):
                        changed.add(live_path)
                    elif not filecmp.cmp(ref_path, live_path, shallow=False):
                        changed.add(live_path)
                except (PermissionError, OSError):
                    pass

    recurse(reference, live)
    return live_only, reference_only, changed

# ============================================================
# FAST DPKG OWNERSHIP LOOKUP
# ============================================================

def get_package_owners(files):
    """Resolve package ownership in batches instead of one subprocess per file."""
    owners = {}
    total_batches = (len(files) + DPKG_QUERY_BATCH_SIZE - 1) // DPKG_QUERY_BATCH_SIZE
    print(f"[*] Resolving dpkg ownership in {total_batches} batches...")

    for batch_num, batch in enumerate(chunks(files, DPKG_QUERY_BATCH_SIZE), 1):
        _, output, _ = run_command(["dpkg-query", "-S", *batch], timeout=120)
        for line in output.splitlines():
            if ": " not in line:
                continue
            package_part, matched_path = line.split(": ", 1)
            matched_path = os.path.normpath(matched_path.strip())
            package = package_part.split(",", 1)[0].strip()
            # dpkg-query can emit architecture qualifiers; keeping them is fine.
            if matched_path.startswith("/"):
                owners[matched_path] = package

        if batch_num % 10 == 0 or batch_num == total_batches:
            print(f"    dpkg ownership: batch {batch_num}/{total_batches}")

    print(f"[OK] Ownership resolved for {len(owners)} of {len(files)} files.")
    return owners

# ============================================================
# SCAN
# ============================================================

def scan_usr():
    files = []
    print("[*] Enumerating live /usr...")
    for root, dirs, filenames in os.walk(LIVE_USR):
        dirs[:] = [
            d for d in dirs
            if not os.path.islink(os.path.join(root, d))
        ]
        for filename in filenames:
            path = os.path.join(root, filename)
            if not os.path.islink(path):
                files.append(path)
    print(f"[OK] Found {len(files)} regular files under /usr.")
    return files


def score_file(path, live_only, changed, package_modified, owner):
    score = 0
    reasons = []
    m = mode(path)

    if path in live_only:
        score += 3
        reasons.append("not present in clean /usr reference")
    if owner is None:
        score += 3
        reasons.append("not owned by dpkg package")
    if path in changed:
        score += 2
        reasons.append("different from clean reference")
    if path in package_modified:
        score += 4
        reasons.append("package checksum changed")
    if high_risk_location(path):
        score += 1
        reasons.append("executable/library-sensitive location")

    executable = is_executable_mode(m)
    suid = has_suid_mode(m)
    sgid = has_sgid_mode(m)

    if executable:
        score += 2
        reasons.append("executable")
    if suid:
        score += 5
        reasons.append("SUID permission")
    if sgid:
        score += 3
        reasons.append("SGID permission")
    if hidden(path):
        score += 2
        reasons.append("hidden file")

    # Only do expensive ELF/script/content checks when the file already has
    # a reason to deserve inspection. Normal package-owned unchanged files
    # are not content-scanned.
    candidate = (
        owner is None
        or path in live_only
        or path in changed
        or path in package_modified
        or suid
        or sgid
    )

    elf = False
    script = False
    library = looks_like_library(path)

    if candidate:
        elf = is_elf(path)
        if elf:
            score += 2
            reasons.append("ELF binary/library")

        # Avoid reading obvious binary libraries as text.
        if not elf:
            script = looks_like_script(path)
            if script:
                score += 1
                reasons.append("script")

        if library:
            score += 1
            reasons.append("shared library")

        # Content inspection is limited to suspicious/new/changed text/script
        # candidates instead of every file in /usr.
        if not elf and (script or owner is None or path in live_only or path in changed):
            for finding in inspect_contents(path):
                score += 2
                reasons.append(finding)

    return {
        "path": path,
        "score": score,
        "owner": owner,
        "reasons": reasons,
        "suid": suid,
        "sgid": sgid,
        "elf": elf,
        "executable": executable,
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
# MAIN
# ============================================================

def main():
    print("=" * 80)
    print("IICS /usr INTEGRITY + SUSPICIOUS FILE SCANNER — FAST VERSION")
    print("=" * 80)

    if not os.path.isdir(REFERENCE_USR):
        print(f"[ERROR] Reference directory does not exist: {REFERENCE_USR}")
        return 1

    available = ensure_debsums()
    package_modified = get_modified_package_files(available)

    print("\n[*] Comparing clean /usr reference...")
    live_only, reference_only, changed = compare_reference(REFERENCE_USR, LIVE_USR)
    print(
        f"[OK] Reference comparison: {len(live_only)} new, "
        f"{len(changed)} changed, {len(reference_only)} missing."
    )

    files = scan_usr()
    owners = get_package_owners(files)

    print("[*] Scoring files...")
    results = []
    for index, path in enumerate(files, 1):
        results.append(
            score_file(
                path,
                live_only,
                changed,
                package_modified,
                owners.get(os.path.normpath(path)),
            )
        )
        if index % PROGRESS_EVERY == 0:
            print(f"    scored {index}/{len(files)} files")

    results.sort(key=lambda x: (-x["score"], x["path"]))

    print("\n" + "=" * 80)
    print("TOP FILES TO INVESTIGATE FIRST")
    print("=" * 80)
    top = [r for r in results if r["score"] >= 8]
    if not top:
        print("No HIGH or CRITICAL files detected.")
    else:
        for result in top:
            print(f"\n[{severity(result['score'])}] {result['path']}")
            print(f"Score: {result['score']}")
            print(f"Package: {result['owner'] or 'UNOWNED'}")
            for reason in result["reasons"]:
                print(f"  + {reason}")

    print("\n" + "=" * 80)
    print("UNOWNED EXECUTABLES")
    print("=" * 80)
    for result in results:
        if result["owner"] is None and result["executable"]:
            print(result["path"])

    print("\n" + "=" * 80)
    print("UNOWNED ELF BINARIES / LIBRARIES")
    print("=" * 80)
    for result in results:
        if result["owner"] is None and result["elf"]:
            print(result["path"])

    print("\n" + "=" * 80)
    print("SUID / SGID FILES")
    print("=" * 80)
    for result in results:
        if result["suid"] or result["sgid"]:
            flags = []
            if result["suid"]:
                flags.append("SUID")
            if result["sgid"]:
                flags.append("SGID")
            print(
                f"{result['path']} [{','.join(flags)}] "
                f"[{result['owner'] or 'UNOWNED'}]"
            )

    print("\n" + "=" * 80)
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
        "CRITICAL findings:             "
        f"{sum(1 for r in results if severity(r['score']) == 'CRITICAL')}"
    )
    print(
        "HIGH findings:                 "
        f"{sum(1 for r in results if severity(r['score']) == 'HIGH')}"
    )
    print(
        "MEDIUM findings:               "
        f"{sum(1 for r in results if severity(r['score']) == 'MEDIUM')}"
    )
    print("=" * 80)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
