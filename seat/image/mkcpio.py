#!/usr/bin/env python3
"""Write a directory tree as an uncompressed newc cpio archive, the same bytes on any machine.

    mkcpio.py STAGING_DIR OUT.cpio

Entries are in byte order of their paths; every entry has uid/gid 0, mtime 0, sequential inode
numbers, nlink 1 (2 for directories) and a mode decided by type alone: directories 0755, files 0755 if
the owner may execute them and 0644 otherwise, symlinks 0777. Hard links and special files in the
staging tree are refused. /dev/console (character device 5:1) is added: the kernel opens it for
PID 1's standard streams before anything mounts devtmpfs. The archive is not compressed, so no
compressor's version can change it.
"""
import os
import stat
import sys


def entry(ino, name, mode, data=b"", nlink=1, rdev=(0, 0)):
    name_b = name.encode() + b"\0"
    fields = [ino, mode, 0, 0, nlink, 0, len(data), 0, 0, rdev[0], rdev[1], len(name_b), 0]
    hdr = b"070701" + b"".join(b"%08X" % f for f in fields)
    out = hdr + name_b
    out += b"\0" * (-len(out) % 4)
    out += data
    out += b"\0" * (-len(out) % 4)
    return out


def main(src, dst):
    items = []  # (archive path, mode, data, nlink, rdev)
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames.sort()
        for n in dirnames + sorted(filenames):
            p = os.path.join(dirpath, n)
            rel = os.path.relpath(p, src)
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode):
                items.append((rel, stat.S_IFDIR | 0o755, b"", 2, (0, 0)))
            elif stat.S_ISLNK(st.st_mode):
                items.append((rel, stat.S_IFLNK | 0o777, os.readlink(p).encode(), 1, (0, 0)))
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink != 1:
                    sys.exit(f"{rel}: a hard link; stage a copy")
                perm = 0o755 if st.st_mode & stat.S_IXUSR else 0o644
                with open(p, "rb") as f:
                    items.append((rel, stat.S_IFREG | perm, f.read(), 1, (0, 0)))
            else:
                sys.exit(f"{rel}: not a file, directory or symlink")
    if "dev" not in {i[0] for i in items}:
        items.append(("dev", stat.S_IFDIR | 0o755, b"", 2, (0, 0)))
    items.append(("dev/console", stat.S_IFCHR | 0o600, b"", 1, (5, 1)))
    items.sort(key=lambda i: i[0].encode())
    out = bytearray()
    for ino, (name, mode, data, nlink, rdev) in enumerate(items, start=1):
        out += entry(ino, name, mode, data, nlink, rdev)
    out += entry(0, "TRAILER!!!", 0, nlink=1)
    tmp = dst + ".tmp"
    with open(tmp, "wb") as f:
        f.write(out)
    os.replace(tmp, dst)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
