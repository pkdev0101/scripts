import os
import filecmp
import mimetypes

def is_text_file(file_path):
    """Return True if file is a text file based on MIME type."""
    mime, _ = mimetypes.guess_type(file_path)
    return mime is not None and mime.startswith('text')

def safe_listdir(path):
    """List directory contents, skipping symlinks."""
    return [f for f in os.listdir(path)
            if not os.path.islink(os.path.join(path, f))]

def compare_folders(folder1, folder2):
    print(f"Comparing:\n - {folder1}\n - {folder2}\n")

    def compare_dirs(d1, d2):
        only_in_d1 = []
        only_in_d2 = []
        different_files = []

        files1 = set(safe_listdir(d1))
        files2 = set(safe_listdir(d2))

        for name in files1 - files2:
            only_in_d1.append(name)
        for name in files2 - files1:
            only_in_d2.append(name)

        for name in files1 & files2:
            path1 = os.path.join(d1, name)
            path2 = os.path.join(d2, name)

            if os.path.isdir(path1) and os.path.isdir(path2):
                print(f"\nEntering subdirectory: {name}")
                compare_dirs(path1, path2)
            elif os.path.isfile(path1) and os.path.isfile(path2):
                if not is_text_file(path1) or not is_text_file(path2):
                    continue  # Skip binary or unknown types
                if not filecmp.cmp(path1, path2, shallow=False):
                    different_files.append(name)

        if only_in_d1:
            print("Only in", d1 + ":", only_in_d1)
        if only_in_d2:
            print("Only in", d2 + ":", only_in_d2)
        if different_files:
            print("Different text files:", different_files)

    compare_dirs(folder1, folder2)

# === Example usage ===
folder_path_1 = '/mnt/hgfs/Downloads/PR1/usr/'
folder_path_2 = '/usr'

compare_folders(folder_path_1, folder_path_2)
