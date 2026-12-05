#!/usr/bin/env python3
"""Phase 0 environment probe, version 0.1.0.

PURPOSE
    Record what a machine can actually do (compile, run, test, sanitize,
    sandbox) so later planning rests on evidence, not assumptions.

SAFETY RULES (enforced by design)
    * Only synthetic programs written by this script into a temporary
      directory are compiled or run. No other file is read or executed.
    * No project source, repository, credential file or token is touched.
    * Child processes get an environment with secret-looking variables removed.
    * Reports are scrubbed of user name, host name, home path and (for network
      records) IP addresses. The raw environment is never stored.
    * The only network activity (skip with --no-network): a plain TCP connect
      to a few public hosts, plus one `pip download` of the tiny public
      package "six" into the temporary directory. No data of yours is sent.
    * Nothing is installed. Missing tools are reported as ABSENT.

STATUS VALUES
    PASS        the check ran and behaved as expected
    FAIL        the tool exists but the check did not behave as expected
    ABSENT      the tool was not found
    PRESENT     found on PATH but deliberately not executed
    NOT_TESTED  could not be tried; the reason is given
    INFO        a plain fact, not a check

A PASS here means only that a tool ran a tiny synthetic test. It is NOT
evidence that any coding system works.

USAGE
    python3 probe.py --label phone
    python3 probe.py --label kaggle --outdir . --no-network
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

try:
    import resource
except ImportError:  # not available on every platform
    resource = None

PROBE_VERSION = "0.1.0"
RECORDS = []
SCRUB_PAIRS = []
SECRET_WORDS = (
    "TOKEN", "KEY", "SECRET", "PASSWORD", "PASSWD",
    "CREDENTIAL", "AUTH", "COOKIE", "SESSION",
)
IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# --------------------------------------------------------------------------
# Synthetic programs (all harmless, all written by this script)
# --------------------------------------------------------------------------

C_HELLO = '''#include <stdio.h>

int main(void) {
    puts("probe-ok");
    return 0;
}
'''

CPP_HELLO = '''#include <iostream>

int main() {
    std::cout << "probe-ok" << std::endl;
    return 0;
}
'''

C_UAF = '''#include <stdio.h>
#include <stdlib.h>

int main(void) {
    int *p = (int *)malloc(4 * sizeof(int));
    p[0] = 1;
    free(p);
    volatile int *q = p;
    int v = q[0];
    printf("%d\\n", v);
    return 0;
}
'''

CPP_UAF = '''#include <iostream>

int main() {
    int *p = new int[4];
    p[0] = 1;
    delete[] p;
    volatile int *q = p;
    int v = q[0];
    std::cout << v << std::endl;
    return 0;
}
'''

C_UBSAN = '''#include <limits.h>
#include <stdio.h>

int main(int argc, char **argv) {
    (void)argv;
    int x = INT_MAX;
    x += argc;
    printf("%d\\n", x);
    return 0;
}
'''

CPP_UBSAN = '''#include <climits>
#include <iostream>

int main(int argc, char **argv) {
    (void)argv;
    int x = INT_MAX;
    x += argc;
    std::cout << x << std::endl;
    return 0;
}
'''

C_RACE = '''#include <pthread.h>
#include <stdio.h>

static int counter = 0;

static void *work(void *arg) {
    (void)arg;
    for (int i = 0; i < 100000; i++) {
        counter++;
    }
    return 0;
}

int main(void) {
    pthread_t a, b;
    pthread_create(&a, 0, work, 0);
    pthread_create(&b, 0, work, 0);
    pthread_join(a, 0);
    pthread_join(b, 0);
    printf("%d\\n", counter);
    return 0;
}
'''

CPP_RACE = '''#include <iostream>
#include <thread>

static int counter = 0;

static void work() {
    for (int i = 0; i < 100000; ++i) {
        counter++;
    }
}

int main() {
    std::thread a(work);
    std::thread b(work);
    a.join();
    b.join();
    std::cout << counter << std::endl;
    return 0;
}
'''

CPPCHECK_OOB = '''int main(void) {
    char a[2];
    a[5] = 0;
    return 0;
}
'''

GO_MAIN = 'package main\n\nimport "fmt"\n\nfunc main() {\n\tfmt.Println("probe-ok")\n}\n'
GO_CALC = 'package main\n\nfunc add(a, b int) int {\n\treturn a + b\n}\n'
GO_CALC_TEST = (
    'package main\n\nimport "testing"\n\n'
    'func TestAdd(t *testing.T) {\n\tif add(2, 3) != 5 {\n\t\tt.Fatal("bad add")\n\t}\n}\n'
)
GO_UGLY = 'package main\nfunc   ugly( )   {   }\n'
GO_RACE_TEST = (
    'package race\n\nimport (\n\t"sync"\n\t"testing"\n)\n\n'
    'func TestRacy(t *testing.T) {\n\tvar n int\n\tvar wg sync.WaitGroup\n'
    '\tfor i := 0; i < 2; i++ {\n\t\twg.Add(1)\n\t\tgo func() {\n\t\t\tdefer wg.Done()\n'
    '\t\t\tfor j := 0; j < 1000; j++ {\n\t\t\t\tn++\n\t\t\t}\n\t\t}()\n\t}\n'
    '\twg.Wait()\n\t_ = n\n}\n'
)
GO_CGO = (
    'package main\n\n/*\nstatic int add(int a, int b) { return a + b; }\n*/\n'
    'import "C"\nimport "fmt"\n\nfunc main() {\n\tfmt.Println("probe-ok", int(C.add(2, 3)))\n}\n'
)

PY_MOD = 'def add(a, b):\n    return a + b\n'
PY_TEST = (
    'import unittest\nimport mod\n\n\nclass T(unittest.TestCase):\n'
    '    def test_add(self):\n        self.assertEqual(mod.add(2, 3), 5)\n\n\n'
    "if __name__ == '__main__':\n    unittest.main()\n"
)

JS_MAIN = 'console.log("probe-ok");\n'
JS_TEST = (
    "const test = require('node:test');\nconst assert = require('node:assert');\n\n"
    "test('adds', () => {\n  assert.strictEqual(1 + 1, 2);\n});\n"
)

TS_OK = 'const n: number = 1;\nconsole.log("probe-ok", n);\n'
TS_BAD = 'const n: number = "not a number";\nconsole.log(n);\n'
TS_STRIP = 'const n: number = 1;\nconsole.log("probe-ok");\n'

RS_HELLO = 'fn main() {\n    println!("probe-ok");\n}\n'
RS_CARGO = '[package]\nname = "probe"\nversion = "0.1.0"\nedition = "2021"\n'
RS_LIB = (
    'pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n'
    '#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n'
    '    fn adds() {\n        assert_eq!(add(2, 3), 5);\n    }\n}\n'
)

JAVA_HELLO = (
    'public class Hello {\n    public static void main(String[] args) {\n'
    '        System.out.println("probe-ok");\n    }\n}\n'
)

C_ADD_LIB = 'int add(int a, int b) {\n    return a + b;\n}\n'


# --------------------------------------------------------------------------
# Plumbing
# --------------------------------------------------------------------------

def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def clean_env(extra=None):
    env = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if any(word in upper for word in SECRET_WORDS):
            continue
        env[key] = value
    if extra:
        env.update(extra)
    return env


def build_scrub(tmp):
    SCRUB_PAIRS.append((tmp, "<tmp>"))
    home = os.path.expanduser("~")
    if home and home not in ("/", ""):
        SCRUB_PAIRS.append((home, "~"))
    for name in ("USER", "LOGNAME", "USERNAME"):
        value = os.environ.get(name)
        if value and len(value) > 2 and value != "root":
            SCRUB_PAIRS.append((value, "<user>"))
    try:
        host = socket.gethostname()
        if host and len(host) > 2:
            SCRUB_PAIRS.append((host, "<host>"))
    except Exception:
        pass


def scrub(text, ips=False):
    if text is None:
        return None
    for old, new in SCRUB_PAIRS:
        text = text.replace(old, new)
    if ips:
        text = IPV4.sub("<ip>", text)
    return text


def clip(text, limit=600):
    if text is None:
        return None
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[:limit] + " ...[clipped]"


def first_line(text):
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


def write(directory, name, text):
    path = os.path.join(directory, name)
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
    with open(path, "w") as handle:
        handle.write(text)
    return path


def run(cmd, cwd=None, timeout=60, extra_env=None, preexec=None):
    """Run a command; never raises. Returns a result dict."""
    res = {"rc": None, "out": "", "secs": 0.0, "timed_out": False, "missing": False}
    started = time.time()
    try:
        proc = subprocess.Popen(
            cmd, cwd=cwd, env=clean_env(extra_env),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            preexec_fn=preexec, start_new_session=True,
        )
    except FileNotFoundError:
        res["missing"] = True
        res["out"] = "executable not found"
        return res
    except OSError as exc:
        res["out"] = "could not start: %s" % exc
        return res
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        res["timed_out"] = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            proc.kill()
        out, _ = proc.communicate()
    res["rc"] = proc.returncode
    res["out"] = out.decode("utf-8", "replace")
    res["secs"] = time.time() - started
    return res


def rec(lang, cap, status, detail="", cmd=None, r=None):
    ips = lang == "network"
    shown = " ".join(str(part) for part in cmd) if cmd else None
    RECORDS.append({
        "language": lang,
        "capability": cap,
        "status": status,
        "detail": clip(scrub(detail, ips)),
        "command": scrub(shown, ips),
        "exit_code": r["rc"] if r else None,
        "seconds": round(r["secs"], 2) if r else None,
        "output_excerpt": clip(scrub(r["out"], ips)) if r else None,
    })
    print("%-13s %-44s %s" % (lang, cap, status))
    sys.stdout.flush()


def skip(lang, caps, reason):
    for cap in caps:
        rec(lang, cap, "NOT_TESTED", reason)


def tool(lang, exe, args=("--version",), cap=None):
    cap = cap or "tool:" + exe
    path = shutil.which(exe)
    if not path:
        rec(lang, cap, "ABSENT", "not found on PATH")
        return None
    r = run([path] + list(args), timeout=40)
    shown = [exe] + list(args)
    if r["rc"] == 0:
        lines = [x.strip() for x in r["out"].splitlines() if x.strip()]
        detail = lines[-1] if exe == "npm" and lines else first_line(r["out"])
        rec(lang, cap, "PASS", detail, shown, r)
    else:
        rec(lang, cap, "FAIL", "found, but the version command failed", shown, r)
    return path


def present(lang, exe, cap=None):
    cap = cap or "tool:" + exe
    if shutil.which(exe):
        rec(lang, cap, "PRESENT", "found on PATH (not executed)")
    else:
        rec(lang, cap, "ABSENT", "not found on PATH")


def check_run(lang, cap, cmd, r, shown=None, contains=None, rc_ok=(0,)):
    shown = shown or cmd
    if r["missing"]:
        rec(lang, cap, "ABSENT", "executable not found", shown, r)
        return False
    if r["timed_out"]:
        rec(lang, cap, "FAIL", "timed out", shown, r)
        return False
    if r["rc"] not in rc_ok:
        rec(lang, cap, "FAIL", "unexpected exit code %s" % r["rc"], shown, r)
        return False
    if contains and contains not in r["out"]:
        rec(lang, cap, "FAIL", "expected text not found: %s" % contains, shown, r)
        return False
    rec(lang, cap, "PASS", "", shown, r)
    return True


def check_detect(lang, cap, cmd, r, marker, shown=None):
    """PASS only if the program failed AND printed the detector's marker."""
    shown = shown or cmd
    if r["missing"]:
        rec(lang, cap, "ABSENT", "executable not found", shown, r)
    elif r["timed_out"]:
        rec(lang, cap, "FAIL", "timed out", shown, r)
    elif r["rc"] in (0, None):
        rec(lang, cap, "FAIL", "program exited 0; the detector reported nothing", shown, r)
    elif marker not in r["out"]:
        rec(lang, cap, "FAIL", "non-zero exit but no '%s' report" % marker, shown, r)
    else:
        rec(lang, cap, "PASS", "detector reported the planted defect", shown, r)


def first_found(names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        with open("/proc/%d/stat" % pid) as handle:
            state = handle.read().rsplit(")", 1)[1].split()[0]
        return state != "Z"
    except Exception:
        return True


def read_text(path, limit=200):
    try:
        with open(path) as handle:
            return handle.read(limit).strip()
    except Exception:
        return None


# --------------------------------------------------------------------------
# Section: system and sandbox primitives
# --------------------------------------------------------------------------

def check_system(tmp):
    lang = "system"
    rec(lang, "platform", "INFO", "%s %s %s" % (platform.system(), platform.release(), platform.machine()))
    rec(lang, "python_runtime", "INFO", "%s %s" % (platform.python_implementation(), platform.python_version()))
    hints = {}
    for name in ("ImageOS", "ImageVersion", "RUNNER_OS", "RUNNER_ARCH", "GITHUB_ACTIONS",
                 "KAGGLE_KERNEL_RUN_TYPE", "TERMUX_VERSION", "PREFIX"):
        if name in os.environ:
            hints[name] = os.environ[name]
    hints["dir_kaggle_exists"] = os.path.isdir("/kaggle")
    hints["dir_termux_exists"] = os.path.isdir("/data/data/com.termux")
    rec(lang, "environment_hints", "INFO", json.dumps(hints, sort_keys=True))
    rec(lang, "cpu_count", "INFO", str(os.cpu_count()))
    cpu_model = None
    cpuinfo = read_text("/proc/cpuinfo", 20000)
    if cpuinfo:
        for line in cpuinfo.splitlines():
            key = line.split(":")[0].strip().lower()
            if key in ("model name", "hardware") and ":" in line:
                cpu_model = line.split(":", 1)[1].strip()
                break
    rec(lang, "cpu_model", "INFO", cpu_model or "not exposed")
    mem = read_text("/proc/meminfo", 4000) or ""
    for key in ("MemTotal", "MemAvailable"):
        match = re.search(r"%s:\s+(\d+) kB" % key, mem)
        rec(lang, key, "INFO", "%.2f GiB" % (int(match.group(1)) / 1048576.0) if match else "not exposed")
    try:
        free = shutil.disk_usage(tmp).free
        rec(lang, "disk_free_tmp", "INFO", "%.2f GiB" % (free / 1073741824.0))
    except Exception as exc:
        rec(lang, "disk_free_tmp", "INFO", "unavailable: %s" % exc)
    rec(lang, "running_as_root", "INFO", str(hasattr(os, "geteuid") and os.geteuid() == 0))
    for cap, path in (
        ("cgroup_memory_max", "/sys/fs/cgroup/memory.max"),
        ("cgroup_memory_limit_v1", "/sys/fs/cgroup/memory/memory.limit_in_bytes"),
        ("cgroup_cpu_max", "/sys/fs/cgroup/cpu.max"),
    ):
        value = read_text(path)
        if value is not None:
            rec(lang, cap, "INFO", value)
    smi = shutil.which("nvidia-smi")
    if smi:
        cmd = [smi, "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader"]
        r = run(cmd, timeout=30)
        rec(lang, "gpu_nvidia_smi", "PASS" if r["rc"] == 0 else "FAIL", first_line(r["out"]), ["nvidia-smi", "--query-gpu=..."], r)
    else:
        rec(lang, "gpu_nvidia_smi", "ABSENT", "nvidia-smi not found")
    for exe in ("docker", "podman"):
        path = shutil.which(exe)
        if path:
            r = run([path, "--version"], timeout=20)
            rec(lang, "tool:" + exe, "PASS" if r["rc"] == 0 else "FAIL", first_line(r["out"]), [exe, "--version"], r)
        else:
            rec(lang, "tool:" + exe, "ABSENT", "not found on PATH")
    rec(lang, "python_sqlite3_module", "PASS" if _can_import("sqlite3") else "FAIL", "")
    for exe in ("git", "curl", "tar"):
        tool(lang, exe)
    tool(lang, "unzip", ("-v",))


def _can_import(name):
    try:
        __import__(name)
        return True
    except Exception:
        return False


def check_sandbox(tmp):
    lang = "sandbox"
    d = os.path.join(tmp, "sandbox")
    os.makedirs(d)
    for cap, path in (
        ("proc_max_user_namespaces", "/proc/sys/user/max_user_namespaces"),
        ("proc_unprivileged_userns_clone", "/proc/sys/kernel/unprivileged_userns_clone"),
    ):
        value = read_text(path)
        rec(lang, cap, "INFO", value if value is not None else "not exposed")
    noop = [sys.executable, "-c", "pass"]
    unshare = shutil.which("unshare")
    if unshare:
        cmd = [unshare, "--user", "--map-root-user"] + noop
        check_run(lang, "unshare_user_namespace", cmd, run(cmd), ["unshare", "--user", "--map-root-user", "python", "-c", "pass"])
        cmd = [unshare, "--user", "--map-root-user", "--net"] + noop
        check_run(lang, "unshare_user_and_net_namespace", cmd, run(cmd), ["unshare", "--user", "--map-root-user", "--net", "python", "-c", "pass"])
    else:
        skip(lang, ["unshare_user_namespace", "unshare_user_and_net_namespace"], "unshare not found")
    bwrap = tool(lang, "bwrap", ("--version",))
    if bwrap:
        cmd = [bwrap, "--ro-bind", "/", "/", "--unshare-net", "--die-with-parent", "--"] + noop
        check_run(lang, "bwrap_readonly_root_no_network", cmd, run(cmd), ["bwrap", "--ro-bind", "/", "/", "--unshare-net", "--", "python", "-c", "pass"])
    else:
        skip(lang, ["bwrap_readonly_root_no_network"], "bwrap not found")
    present(lang, "firejail")
    present(lang, "nsjail")
    present(lang, "proot")
    present(lang, "runsc")

    if resource is None:
        skip(lang, ["rlimit_memory_enforced", "rlimit_cpu_enforced", "rlimit_file_size_enforced"], "resource module unavailable")
    else:
        mem_code = (
            "a = bytearray(64*1024*1024)\nprint('small-ok', flush=True)\n"
            "try:\n    b = bytearray(1024*1024*1024)\n    print('big-allowed')\n"
            "except MemoryError:\n    print('big-failed')\n"
        )
        limit = 512 * 1024 * 1024

        def limit_mem():
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

        cmd = [sys.executable, "-c", mem_code]
        r = run(cmd, timeout=60, preexec=limit_mem)
        if "small-ok" in r["out"] and "big-failed" in r["out"]:
            rec(lang, "rlimit_memory_enforced", "PASS", "1 GiB allocation refused under a 512 MiB address-space limit", ["python", "-c", "<alloc test>"], r)
        elif "big-allowed" in r["out"]:
            rec(lang, "rlimit_memory_enforced", "FAIL", "limit set but a 1 GiB allocation still succeeded", ["python", "-c", "<alloc test>"], r)
        else:
            rec(lang, "rlimit_memory_enforced", "FAIL", "child did not run cleanly under the limit; result inconclusive", ["python", "-c", "<alloc test>"], r)

        def limit_cpu():
            resource.setrlimit(resource.RLIMIT_CPU, (1, 2))

        cmd = [sys.executable, "-c", "while True:\n    pass"]
        r = run(cmd, timeout=30, preexec=limit_cpu)
        killed = r["rc"] in (-signal.SIGXCPU, -signal.SIGKILL) and not r["timed_out"]
        rec(lang, "rlimit_cpu_enforced", "PASS" if killed else "FAIL",
            "busy loop ended by signal after the CPU limit" if killed else "busy loop was not ended by the CPU limit",
            ["python", "-c", "<busy loop>"], r)

        fsize = os.path.join(d, "big.bin")
        file_code = (
            "try:\n    open(%r, 'wb').write(b'x' * (5 * 1024 * 1024))\n    print('write-allowed')\n"
            "except OSError:\n    print('write-blocked')\n" % fsize
        )

        def limit_file():
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))

        cmd = [sys.executable, "-c", file_code]
        r = run(cmd, timeout=30, preexec=limit_file)
        blocked = "write-blocked" in r["out"] or r["rc"] == -getattr(signal, "SIGXFSZ", 25)
        rec(lang, "rlimit_file_size_enforced", "PASS" if blocked else "FAIL",
            "5 MiB write stopped under a 1 MiB file-size limit" if blocked else "5 MiB write was not stopped",
            ["python", "-c", "<write test>"], r)

    pidfile = os.path.join(d, "grandchild.pid")
    parent_code = (
        "import subprocess, sys, time\n"
        "g = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "open(sys.argv[1], 'w').write(str(g.pid))\n"
        "time.sleep(30)\n"
    )
    try:
        proc = subprocess.Popen([sys.executable, "-c", parent_code, pidfile], env=clean_env(),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        waited = 0.0
        while not os.path.exists(pidfile) and waited < 8.0:
            time.sleep(0.1)
            waited += 0.1
        gpid = int(read_text(pidfile) or 0)
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10)
        time.sleep(0.7)
        dead = gpid > 0 and not pid_alive(gpid)
        rec(lang, "process_group_kill_reaches_grandchild", "PASS" if dead else "FAIL",
            "killing the process group also stopped the grandchild" if dead else "grandchild survived or could not be checked")
    except Exception as exc:
        rec(lang, "process_group_kill_reaches_grandchild", "FAIL", "probe error: %r" % exc)


# --------------------------------------------------------------------------
# Section: languages
# --------------------------------------------------------------------------

def check_python(tmp):
    lang = "python"
    d = os.path.join(tmp, "py")
    os.makedirs(d)
    rec(lang, "interpreter", "PASS", "Python %s" % platform.python_version())
    try:
        import ast
        ast.parse("def f(x):\n    return x + 1\n")
        rec(lang, "stdlib_ast_parse", "PASS", "ast.parse accepted synthetic source")
    except Exception as exc:
        rec(lang, "stdlib_ast_parse", "FAIL", str(exc))
    write(d, "mod.py", PY_MOD)
    write(d, "test_mod.py", PY_TEST)
    cmd = [sys.executable, "-m", "unittest", "-v"]
    check_run(lang, "run_tests_unittest", cmd, run(cmd, cwd=d), ["python", "-m", "unittest", "-v"], contains="OK")
    cmd = [sys.executable, "-m", "pytest", "--version"]
    r = run(cmd, cwd=d)
    shown = ["python", "-m", "pytest", "--version"]
    if r["rc"] == 0:
        rec(lang, "tool:pytest", "PASS", first_line(r["out"]), shown, r)
    elif "No module named" in r["out"]:
        rec(lang, "tool:pytest", "ABSENT", "module not installed", shown, r)
    else:
        rec(lang, "tool:pytest", "FAIL", "pytest found but failed", shown, r)
    cmd = [sys.executable, "-m", "pip", "--version"]
    check_run(lang, "tool:pip", cmd, run(cmd), ["python", "-m", "pip", "--version"])
    venv_dir = os.path.join(d, "venv")
    cmd = [sys.executable, "-m", "venv", venv_dir]
    check_run(lang, "create_virtualenv", cmd, run(cmd, timeout=120), ["python", "-m", "venv", "<dir>"])
    cmd = [sys.executable, "-c", "import tree_sitter"]
    r = run(cmd)
    shown = ["python", "-c", "import tree_sitter"]
    if r["rc"] == 0:
        rec(lang, "module:tree_sitter", "PASS", "importable", shown, r)
    else:
        rec(lang, "module:tree_sitter", "ABSENT", "not importable", shown, r)
    for exe in ("ruff", "mypy", "pyright", "black", "flake8", "pylsp"):
        tool(lang, exe)


def check_go(tmp):
    lang = "go"
    caps = ["module_init", "compile_run", "build", "run_tests", "vet", "gofmt_detects_unformatted",
            "race_detector_detects_race", "cgo_build_and_run"]
    go = tool(lang, "go", ("version",))
    extras = (("gopls", ("version",)), ("staticcheck", ("-version",)),
              ("golangci-lint", ("--version",)), ("govulncheck", ("-version",)))
    if not go:
        skip(lang, caps, "go not found")
        for exe, _ in extras:
            present(lang, exe)
        return
    genv = {"GOCACHE": os.path.join(tmp, "gocache"), "GOPATH": os.path.join(tmp, "gopath"),
            "GOPROXY": "off", "GOTOOLCHAIN": "local", "CGO_ENABLED": "1"}
    d = os.path.join(tmp, "go1")
    os.makedirs(d)
    write(d, "main.go", GO_MAIN)
    write(d, "calc.go", GO_CALC)
    write(d, "calc_test.go", GO_CALC_TEST)
    cmd = [go, "mod", "init", "example.invalid/probe"]
    ok = check_run(lang, "module_init", cmd, run(cmd, cwd=d, extra_env=genv), ["go", "mod", "init", "example.invalid/probe"])
    if ok:
        cmd = [go, "run", "."]
        check_run(lang, "compile_run", cmd, run(cmd, cwd=d, extra_env=genv, timeout=180), ["go", "run", "."], contains="probe-ok")
        cmd = [go, "build", "-o", "probe_bin", "."]
        check_run(lang, "build", cmd, run(cmd, cwd=d, extra_env=genv, timeout=180), ["go", "build", "-o", "probe_bin", "."])
        cmd = [go, "test", "-count=1", "./..."]
        check_run(lang, "run_tests", cmd, run(cmd, cwd=d, extra_env=genv, timeout=180), ["go", "test", "-count=1", "./..."], contains="ok")
        cmd = [go, "vet", "./..."]
        check_run(lang, "vet", cmd, run(cmd, cwd=d, extra_env=genv, timeout=180), ["go", "vet", "./..."])
    else:
        skip(lang, ["compile_run", "build", "run_tests", "vet"], "go mod init failed")
    gofmt = shutil.which("gofmt") or (os.path.join(os.path.dirname(go), "gofmt") if os.path.exists(os.path.join(os.path.dirname(go), "gofmt")) else None)
    if gofmt:
        fd = os.path.join(tmp, "gofmt1")
        os.makedirs(fd)
        write(fd, "ugly.go", GO_UGLY)
        cmd = [gofmt, "-l", "."]
        r = run(cmd, cwd=fd)
        if r["rc"] == 0 and "ugly.go" in r["out"]:
            rec(lang, "gofmt_detects_unformatted", "PASS", "formatter listed the unformatted file", ["gofmt", "-l", "."], r)
        else:
            rec(lang, "gofmt_detects_unformatted", "FAIL", "formatter did not list the unformatted file", ["gofmt", "-l", "."], r)
    else:
        rec(lang, "gofmt_detects_unformatted", "ABSENT", "gofmt not found")
    rd = os.path.join(tmp, "go2")
    os.makedirs(rd)
    write(rd, "race_test.go", GO_RACE_TEST)
    r = run([go, "mod", "init", "example.invalid/race"], cwd=rd, extra_env=genv)
    if r["rc"] == 0:
        detected = False
        last = None
        for _ in range(3):
            last = run([go, "test", "-race", "-count=1", "./..."], cwd=rd, extra_env=genv, timeout=240)
            if "DATA RACE" in last["out"]:
                detected = True
                break
        shown = ["go", "test", "-race", "-count=1", "./..."]
        if detected:
            rec(lang, "race_detector_detects_race", "PASS", "detector reported the planted race", shown, last)
        else:
            rec(lang, "race_detector_detects_race", "FAIL",
                "no DATA RACE report in 3 attempts (a build error usually means cgo or the race runtime is unavailable)", shown, last)
    else:
        rec(lang, "race_detector_detects_race", "NOT_TESTED", "go mod init failed")
    cd = os.path.join(tmp, "go3")
    os.makedirs(cd)
    write(cd, "main.go", GO_CGO)
    r = run([go, "mod", "init", "example.invalid/cgoprobe"], cwd=cd, extra_env=genv)
    if r["rc"] == 0:
        cmd = [go, "run", "."]
        check_run(lang, "cgo_build_and_run", cmd, run(cmd, cwd=cd, extra_env=genv, timeout=180), ["go", "run", "."], contains="probe-ok 5")
    else:
        rec(lang, "cgo_build_and_run", "NOT_TESTED", "go mod init failed")
    for exe, args in extras:
        tool(lang, exe, args)


def cmake_test(lang, tmp, ext, hello):
    cm = shutil.which("cmake")
    caps = ["cmake_configure", "compile_commands_json_generated", "cmake_build", "cmake_built_binary_runs"]
    if not cm:
        rec(lang, "tool:cmake", "ABSENT", "not found on PATH")
        skip(lang, caps, "cmake not found")
        return
    tool(lang, "cmake")
    d = os.path.join(tmp, lang + "_cmake")
    os.makedirs(d)
    langname = "CXX" if ext == "cpp" else "C"
    write(d, "CMakeLists.txt", "cmake_minimum_required(VERSION 3.10)\nproject(probe LANGUAGES %s)\nadd_executable(probe main.%s)\n" % (langname, ext))
    write(d, "main." + ext, hello)
    cmd = [cm, "-S", ".", "-B", "build", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"]
    if not check_run(lang, "cmake_configure", cmd, run(cmd, cwd=d, timeout=240), ["cmake", "-S", ".", "-B", "build", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"]):
        skip(lang, caps[1:], "cmake configure failed")
        return
    ccj = os.path.join(d, "build", "compile_commands.json")
    ok = os.path.isfile(ccj) and os.path.getsize(ccj) > 2
    rec(lang, "compile_commands_json_generated", "PASS" if ok else "FAIL",
        "compilation database written" if ok else "compile_commands.json missing or empty")
    cmd = [cm, "--build", "build"]
    if check_run(lang, "cmake_build", cmd, run(cmd, cwd=d, timeout=300), ["cmake", "--build", "build"]):
        exe = os.path.join(d, "build", "probe")
        check_run(lang, "cmake_built_binary_runs", [exe], run([exe]), ["build/probe"], contains="probe-ok")
    else:
        rec(lang, "cmake_built_binary_runs", "NOT_TESTED", "build failed")


def check_cfamily(lang, tmp, ext, compilers, std, hello, uaf, ubsan, race):
    d = os.path.join(tmp, lang)
    os.makedirs(d)
    hello_f = write(d, "hello." + ext, hello)
    uaf_f = write(d, "uaf." + ext, uaf)
    ubsan_f = write(d, "ubsan." + ext, ubsan)
    race_f = write(d, "race." + ext, race)
    found = [c for c in compilers if shutil.which(c)]
    if not found:
        for comp in compilers:
            rec(lang, "tool:" + comp, "ABSENT", "not found on PATH")
        skip(lang, ["strict_compile_and_run", "asan_detects_use_after_free",
                    "ubsan_detects_signed_overflow", "tsan_detects_data_race"], "no compiler found")
    for comp in compilers:
        path = tool(lang, comp)
        if not path:
            continue
        tag = comp.replace("+", "p")
        out = os.path.join(d, tag + "_hello")
        cmd = [path, std, "-Wall", "-Wextra", "-Werror", hello_f, "-o", out]
        shown = [comp, std, "-Wall", "-Wextra", "-Werror", "hello." + ext, "-o", "hello"]
        if check_run(lang, comp + ":strict_compile", cmd, run(cmd, cwd=d, timeout=180), shown):
            check_run(lang, comp + ":run_binary", [out], run([out]), ["./hello"], contains="probe-ok")
        sanitizers = (
            ("asan_detects_use_after_free", ["-fsanitize=address", "-fno-omit-frame-pointer"], uaf_f,
             "AddressSanitizer", {"ASAN_OPTIONS": "detect_leaks=0"}, 1),
            ("ubsan_detects_signed_overflow", ["-fsanitize=undefined", "-fno-sanitize-recover=undefined"], ubsan_f,
             "runtime error", {}, 1),
            ("tsan_detects_data_race", ["-fsanitize=thread", "-pthread"], race_f,
             "ThreadSanitizer", {}, 3),
        )
        for name, flags, src, marker, env, attempts in sanitizers:
            exe = os.path.join(d, "%s_%s" % (tag, name))
            cmd = [path, std, "-g", "-O1"] + flags + [src, "-o", exe]
            shown = [comp, std, "-g", "-O1"] + flags + [os.path.basename(src), "-o", name]
            r = run(cmd, cwd=d, timeout=240)
            if r["missing"] or r["timed_out"] or r["rc"] != 0:
                rec(lang, comp + ":" + name, "FAIL", "could not build with this sanitizer", shown, r)
                continue
            r2 = None
            for _ in range(attempts):
                r2 = run([exe], extra_env=env, timeout=90)
                if marker in r2["out"] and r2["rc"] not in (0, None):
                    break
            check_detect(lang, comp + ":" + name, [exe], r2, marker, ["./" + name])
    cmake_test(lang, tmp, ext, hello)


def check_native_shared(tmp):
    lang = "native-shared"
    for exe in ("make", "ninja", "bear", "meson", "clang-format", "clangd", "clang-tidy",
                "valgrind", "gdb", "scip-clang"):
        tool(lang, exe)
    cpp = shutil.which("cppcheck")
    if not cpp:
        rec(lang, "tool:cppcheck", "ABSENT", "not found on PATH")
        rec(lang, "cppcheck_detects_out_of_bounds", "NOT_TESTED", "cppcheck not found")
        return
    tool(lang, "cppcheck")
    d = os.path.join(tmp, "cppcheck")
    os.makedirs(d)
    write(d, "oob.c", CPPCHECK_OOB)
    cmd = [cpp, "--error-exitcode=1", "--quiet", "oob.c"]
    check_detect(lang, "cppcheck_detects_out_of_bounds", cmd, run(cmd, cwd=d, timeout=90), "out of bounds",
                 ["cppcheck", "--error-exitcode=1", "--quiet", "oob.c"])


def check_javascript(tmp):
    lang = "javascript"
    node = tool(lang, "node")
    tool(lang, "npm")
    d = os.path.join(tmp, "js")
    os.makedirs(d)
    if node:
        write(d, "main.js", JS_MAIN)
        write(d, "main.test.js", JS_TEST)
        cmd = [node, "main.js"]
        check_run(lang, "run_script", cmd, run(cmd, cwd=d), ["node", "main.js"], contains="probe-ok")
        cmd = [node, "--check", "main.js"]
        check_run(lang, "syntax_check", cmd, run(cmd, cwd=d), ["node", "--check", "main.js"])
        cmd = [node, "--test"]
        r = run(cmd, cwd=d, timeout=90)
        check_run(lang, "builtin_test_runner", cmd, r, ["node", "--test"], contains="pass")
    else:
        skip(lang, ["run_script", "syntax_check", "builtin_test_runner"], "node not found")
    for exe in ("eslint", "prettier", "deno", "bun", "pnpm", "yarn"):
        tool(lang, exe)


def check_typescript(tmp):
    lang = "typescript"
    d = os.path.join(tmp, "ts")
    os.makedirs(d)
    write(d, "ok.ts", TS_OK)
    write(d, "bad.ts", TS_BAD)
    write(d, "strip.ts", TS_STRIP)
    tsc = tool(lang, "tsc")
    if tsc:
        cmd = [tsc, "--noEmit", "--strict", "ok.ts"]
        check_run(lang, "typecheck_accepts_valid", cmd, run(cmd, cwd=d, timeout=120), ["tsc", "--noEmit", "--strict", "ok.ts"])
        cmd = [tsc, "--noEmit", "--strict", "bad.ts"]
        check_detect(lang, "typecheck_rejects_type_error", cmd, run(cmd, cwd=d, timeout=120), "error TS",
                     ["tsc", "--noEmit", "--strict", "bad.ts"])
    else:
        skip(lang, ["typecheck_accepts_valid", "typecheck_rejects_type_error"], "tsc not found")
    node = shutil.which("node")
    if node:
        cmd = [node, "--experimental-strip-types", "strip.ts"]
        check_run(lang, "node_runs_ts_by_type_stripping_no_typecheck", cmd, run(cmd, cwd=d), ["node", "--experimental-strip-types", "strip.ts"], contains="probe-ok")
    else:
        rec(lang, "node_runs_ts_by_type_stripping_no_typecheck", "NOT_TESTED", "node not found")
    for exe in ("typescript-language-server", "ts-node", "tsx", "deno", "bun"):
        tool(lang, exe)


def check_rust(tmp):
    lang = "rust"
    rustc = tool(lang, "rustc")
    cargo = tool(lang, "cargo")
    d = os.path.join(tmp, "rs")
    os.makedirs(d)
    if rustc:
        write(d, "hello.rs", RS_HELLO)
        out = os.path.join(d, "hello_bin")
        cmd = [rustc, "hello.rs", "-o", out]
        if check_run(lang, "rustc_compile", cmd, run(cmd, cwd=d, timeout=240), ["rustc", "hello.rs", "-o", "hello_bin"]):
            check_run(lang, "run_binary", [out], run([out]), ["./hello_bin"], contains="probe-ok")
        else:
            rec(lang, "run_binary", "NOT_TESTED", "compile failed")
    else:
        skip(lang, ["rustc_compile", "run_binary"], "rustc not found")
    if cargo:
        pd = os.path.join(d, "proj")
        os.makedirs(pd)
        write(pd, "Cargo.toml", RS_CARGO)
        write(pd, os.path.join("src", "lib.rs"), RS_LIB)
        cenv = {"CARGO_TARGET_DIR": os.path.join(tmp, "rtarget"), "CARGO_NET_OFFLINE": "true"}
        cmd = [cargo, "build", "--offline"]
        check_run(lang, "cargo_build_offline", cmd, run(cmd, cwd=pd, extra_env=cenv, timeout=300), ["cargo", "build", "--offline"])
        cmd = [cargo, "test", "--offline"]
        check_run(lang, "cargo_test_offline", cmd, run(cmd, cwd=pd, extra_env=cenv, timeout=300), ["cargo", "test", "--offline"], contains="test result: ok")
        tool(lang, "cargo", ("fmt", "--version"), cap="tool:cargo-fmt")
        tool(lang, "cargo", ("clippy", "--version"), cap="tool:cargo-clippy")
    else:
        skip(lang, ["cargo_build_offline", "cargo_test_offline", "tool:cargo-fmt", "tool:cargo-clippy"], "cargo not found")
    tool(lang, "rust-analyzer")
    rec(lang, "sanitizers_and_miri", "NOT_TESTED", "need a nightly toolchain; out of scope for this probe")


def check_java(tmp):
    lang = "java"
    javac = tool(lang, "javac", ("-version",))
    java = tool(lang, "java", ("-version",))
    d = os.path.join(tmp, "java")
    os.makedirs(d)
    write(d, "Hello.java", JAVA_HELLO)
    if javac:
        cmd = [javac, "-Xlint:all", "-Werror", "Hello.java"]
        ok = check_run(lang, "strict_compile", cmd, run(cmd, cwd=d, timeout=180), ["javac", "-Xlint:all", "-Werror", "Hello.java"])
        if ok and java:
            cmd = [java, "-cp", d, "Hello"]
            check_run(lang, "run_class", cmd, run(cmd, cwd=d, timeout=90), ["java", "-cp", "<dir>", "Hello"], contains="probe-ok")
        else:
            rec(lang, "run_class", "NOT_TESTED", "compile failed or java not found")
    else:
        skip(lang, ["strict_compile", "run_class"], "javac not found")
    for exe in ("mvn", "gradle", "jdtls", "google-java-format"):
        present(lang, exe)


def check_cross(tmp):
    lang = "cross-language"
    cc = first_found(("gcc", "clang", "cc"))
    if not cc:
        rec(lang, "python_loads_c_shared_library", "NOT_TESTED", "no C compiler found")
        return
    d = os.path.join(tmp, "cross")
    os.makedirs(d)
    write(d, "add.c", C_ADD_LIB)
    lib = os.path.join(d, "libprobe_add.so")
    cmd = [cc, "-shared", "-fPIC", "add.c", "-o", lib]
    r = run(cmd, cwd=d, timeout=120)
    if r["rc"] != 0:
        rec(lang, "python_loads_c_shared_library", "FAIL", "could not build a shared library", ["cc", "-shared", "-fPIC", "add.c", "-o", "lib"], r)
        return
    code = "import ctypes, sys; l = ctypes.CDLL(sys.argv[1]); print('probe-ok', l.add(2, 3))"
    cmd = [sys.executable, "-c", code, lib]
    check_run(lang, "python_loads_c_shared_library", cmd, run(cmd, timeout=60),
              ["python", "-c", "<ctypes call>", "lib"], contains="probe-ok 5")


# --------------------------------------------------------------------------
# Section: network (reachability only)
# --------------------------------------------------------------------------

def check_network(tmp):
    lang = "network"
    hosts = ("pypi.org", "files.pythonhosted.org", "github.com", "proxy.golang.org",
             "crates.io", "registry.npmjs.org", "repo.maven.apache.org", "huggingface.co")
    for host in hosts:
        try:
            socket.getaddrinfo(host, 443)
        except Exception as exc:
            rec(lang, "dns_tcp443:" + host, "FAIL", "DNS lookup failed: %s" % exc)
            continue
        try:
            conn = socket.create_connection((host, 443), 6)
            conn.close()
            rec(lang, "dns_tcp443:" + host, "PASS", "TCP connect succeeded (no data sent)")
        except Exception as exc:
            rec(lang, "dns_tcp443:" + host, "FAIL", "TCP connect failed: %s" % exc)
    d = os.path.join(tmp, "pipdl")
    os.makedirs(d)
    cmd = [sys.executable, "-m", "pip", "download", "--isolated", "--no-deps",
           "--disable-pip-version-check", "-d", d, "six"]
    r = run(cmd, timeout=120)
    ok = r["rc"] == 0 and any(name.startswith("six") for name in os.listdir(d))
    rec(lang, "pip_download_public_package_six", "PASS" if ok else "FAIL",
        "downloaded a small public package into the temp dir" if ok else "pip download did not complete",
        ["python", "-m", "pip", "download", "--isolated", "--no-deps", "-d", "<tmp>", "six"], r)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def summarize():
    order = []
    counts = {}
    for item in RECORDS:
        lang = item["language"]
        if lang not in counts:
            counts[lang] = {}
            order.append(lang)
        counts[lang][item["status"]] = counts[lang].get(item["status"], 0) + 1
    return order, counts


def main():
    parser = argparse.ArgumentParser(description="Phase 0 environment probe (synthetic programs only)")
    parser.add_argument("--label", default="unlabeled", help="short name of this environment, e.g. phone, kaggle")
    parser.add_argument("--outdir", default=".", help="where to write the JSON report")
    parser.add_argument("--no-network", action="store_true", help="skip the reachability and pip download checks")
    args = parser.parse_args()
    safe_label = re.sub(r"[^A-Za-z0-9_.-]", "_", args.label)
    started = now_utc()
    started_clock = time.time()
    try:
        with open(os.path.abspath(__file__), "rb") as handle:
            script_hash = hashlib.sha256(handle.read()).hexdigest()
    except Exception:
        script_hash = "unavailable"
    tmp = tempfile.mkdtemp(prefix="phase0probe_")
    build_scrub(tmp)
    sections = [
        ("system", check_system), ("sandbox", check_sandbox), ("python", check_python),
        ("go", check_go), ("cpp", lambda t: check_cfamily("cpp", t, "cpp", ["g++", "clang++"], "-std=c++17", CPP_HELLO, CPP_UAF, CPP_UBSAN, CPP_RACE)),
        ("c", lambda t: check_cfamily("c", t, "c", ["gcc", "clang"], "-std=c11", C_HELLO, C_UAF, C_UBSAN, C_RACE)),
        ("native-shared", check_native_shared), ("javascript", check_javascript),
        ("typescript", check_typescript), ("rust", check_rust), ("java", check_java),
        ("cross-language", check_cross),
    ]
    if not args.no_network:
        sections.append(("network", check_network))
    try:
        for name, fn in sections:
            try:
                fn(tmp)
            except Exception as exc:
                rec(name, "section_error", "FAIL", "probe error: %r" % exc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    order, counts = summarize()
    report = {
        "probe_version": PROBE_VERSION,
        "script_sha256": script_hash,
        "label": args.label,
        "arguments": {"no_network": args.no_network},
        "started_utc": started,
        "finished_utc": now_utc(),
        "elapsed_seconds": round(time.time() - started_clock, 1),
        "python": platform.python_version(),
        "platform": [platform.system(), platform.release(), platform.machine()],
        "caveat": "PASS means a tool ran a tiny synthetic test here. It is not evidence that any coding system works.",
        "summary": counts,
        "records": RECORDS,
    }
    if not os.path.isdir(args.outdir):
        os.makedirs(args.outdir)
    path = os.path.join(args.outdir, "probe_report_%s.json" % safe_label)
    with open(path, "w") as handle:
        json.dump(report, handle, indent=1)
    print("\n=== SUMMARY (%s) ===" % args.label)
    for lang in order:
        parts = ", ".join("%s=%d" % (k, v) for k, v in sorted(counts[lang].items()))
        print("%-14s %s" % (lang, parts))
    print("\nNot-PASS items (FAIL / ABSENT / NOT_TESTED):")
    for item in RECORDS:
        if item["status"] in ("FAIL", "ABSENT", "NOT_TESTED"):
            print("  %s | %s | %s | %s" % (item["language"], item["capability"], item["status"], item["detail"] or ""))
    print("\nReport written: %s" % os.path.basename(path))
    print("Script sha256 : %s" % script_hash)
    print("Reminder: PASS means a tool ran a tiny synthetic test. It is not evidence the coding system works.")


if __name__ == "__main__":
    main()
