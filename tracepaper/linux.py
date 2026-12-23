"""Opt-in system call metadata for a launched Linux process tree."""

import re
import shutil
import sys
from pathlib import Path
from .recording import Collector


class Linux(Collector):
    name = "linux"

    def start(self, c):
        if not sys.platform.startswith("linux") or not shutil.which("strace"):
            raise RuntimeError("Linux strace required")
        self.path = c.temp / "syscalls"
        self.offset = 0
        self.partial = {}
        c.argv = [
            shutil.which("strace"),
            "-f",
            "-ttt",
            "-yy",
            "-s",
            "0",
            "-o",
            str(self.path),
            "-e",
            "trace=execve,execveat,clone,clone3,vfork,fork,openat,open,read,pread64,write,pwrite64,connect,exit_group",
            "--",
            *c.argv,
        ]

    def poll(self, c):
        if not self.path.exists():
            return
        with self.path.open("rb") as file:
            file.seek(self.offset)
            while True:
                line = file.readline()
                if not line.endswith(b"\n"):
                    break
                self.offset = file.tell()
                self.consume(c, line.decode("utf8", "replace").strip())

    def consume(self, c, line):
        split = re.match(r"^(\d+)\s+[\d.]+\s+<\.\.\. (\w+) resumed>(.*)", line)
        if split:
            pid, op, rest = split.groups()
            prefix = self.partial.pop((pid, op), None)
            if prefix is None:
                c.gap("missing syscall start")
                return
            line = prefix + rest
        m = re.match(r"^(\d+)\s+(\d+\.\d+)\s+(\w+)\((.*)", line)
        if not m:
            if "<unfinished ..." in line or "resumed>" in line:
                c.gap("split syscall omitted")
            return
        pid, stamp, op, rest = m.groups()
        if rest.endswith("<unfinished ...>"):
            self.partial[pid, op] = line.split("<unfinished ...>")[0].rstrip()
            return
        result = re.search(r"\)\s+=\s+(-?\d+)", rest)
        if not result and op != "exit_group":
            c.gap("split or incomplete syscall")
            return
        n = int(result[1]) if result else None
        info = {"pid": int(pid), "ns": int(float(stamp) * 1e9), "result": n}
        if op in ("open", "openat", "read", "pread64", "write", "pwrite64"):
            paths = re.findall(r"<(/[^>]+)>", rest)
            if n is None or n < 0 or not paths:
                return
            key = c.key(paths[-1])
            if not key:
                return
            info["path"] = key
        elif op.startswith("exec"):
            name = re.search(r'"([^"]+)"', rest)
            if name:
                info["program"] = Path(name[1]).name
        elif op in ("clone", "clone3", "vfork", "fork") and n and n > 0:
            info["child"] = n
        c.emit(self.name, op, **info)

    def stop(self, c):
        self.poll(c)
        if self.partial:
            c.gap("incomplete syscall")
        if not self.offset:
            c.gap("no Linux syscall stream")
