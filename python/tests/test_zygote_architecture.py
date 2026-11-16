"""Fixed isolated fixtures for native template ABI selection and rejection."""

import json

import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='Python Zygote execution requires Linux')

from test_zygote_template import helper_source, launch, run_helper


@pytest.mark.parametrize("machine,numbers", [
    ("x86_64", [446, 112, 62]),
    ("aarch64", [446, 157, 129]),
])
def test_native_diagnostic_uses_its_own_syscall_numbers(machine, numbers):
    stdout, stderr = run_helper(
        "import ctypes, errno, json, types\n"
        "g = t['_confinement_syscalls'].__globals__\n"
        f"g['os'].uname = lambda: types.SimpleNamespace(machine={machine!r})\n"
        "selected = list(t['_confinement_syscalls']())\n"
        "calls = []\n"
        "def denied(number, *arguments):\n"
        "    calls.append(number.value)\n"
        "    ctypes.set_errno(errno.EPERM)\n"
        "    return -1\n"
        "def unreadable(*arguments):\n"
        "    raise OSError(errno.EACCES, 'fixed read fixture')\n"
        "g['_SYSCALL'] = denied\n"
        "g['_PRCTL'] = lambda operation, *arguments: {39: 1, 21: 2}[operation]\n"
        "g['os'].open = unreadable\n"
        "report = t['_fixed_confinement_diagnostic'](\n"
        "    12345, namespace_installed=True, landlock=True)\n"
        "assert all(report.values()), report\n"
        "native_calls = list(calls)\n"
        # Landlock is optional: the report states the selected mode as given.
        "report = t['_fixed_confinement_diagnostic'](\n"
        "    12345, namespace_installed=True, landlock=False)\n"
        "assert report.pop('landlock') is False and all(report.values()), report\n"
        # The namespace is mandatory: a missing one is never a valid report.
        "try:\n"
        "    t['_fixed_confinement_diagnostic'](\n"
        "        12345, namespace_installed=False, landlock=True)\n"
        "except t['TemplateError'] as error:\n"
        "    assert str(error) == 'confinement_diagnostic_failed'\n"
        "else:\n"
        "    raise AssertionError('diagnostic accepted a missing namespace')\n"
        "print(json.dumps({'selected': selected, 'calls': native_calls}))\n"
    )
    assert stderr == b""
    assert json.loads(stdout) == {"selected": numbers, "calls": numbers[1:]}


ABI_FAULTS = [
    ("unknown", "g['os'].uname = lambda: types.SimpleNamespace(machine='riscv64')",
     "unsupported_architecture"),
    ("aarch32", "g['os'].uname = lambda: types.SimpleNamespace(machine='armv7l')",
     "unsupported_architecture"),
    ("x86_compat", "g['os'].uname = lambda: types.SimpleNamespace(machine='i686')",
     "unsupported_architecture"),
    ("nonlinux", "g['sys'].platform = 'darwin'", "unsupported_architecture"),
    ("big_endian", "g['sys'].byteorder = 'big'", "unsupported_abi"),
    ("ilp32", "g['ctypes'].sizeof = lambda kind: 4 if kind is ctypes.c_void_p else actual_sizeof(kind)",
     "unsupported_abi"),
    ("long32", "g['ctypes'].sizeof = lambda kind: 4 if kind is ctypes.c_long else actual_sizeof(kind)",
     "unsupported_abi"),
    ("int64", "g['ctypes'].sizeof = lambda kind: 8 if kind is ctypes.c_int else actual_sizeof(kind)",
     "unsupported_abi"),
    ("filter_size", "g['ctypes'].sizeof = lambda kind: 16 if kind is g['_SockFilter'] else actual_sizeof(kind)",
     "unsupported_abi"),
    ("program_size", "g['ctypes'].sizeof = lambda kind: 10 if kind is g['_SockFprog'] else actual_sizeof(kind)",
     "unsupported_abi"),
    ("filter_offset", "class Wrong(ctypes.Structure):\n"
     "    _fields_ = [('k', ctypes.c_uint), ('code', ctypes.c_ushort), ('jt', ctypes.c_ubyte), ('jf', ctypes.c_ubyte)]\n"
     "g['_SockFilter'] = Wrong", "unsupported_abi"),
    ("program_offset", "class Wrong(ctypes.Structure):\n"
     "    _fields_ = [('filter', ctypes.POINTER(g['_SockFilter'])), ('length', ctypes.c_ushort)]\n"
     "g['_SockFprog'] = Wrong", "unsupported_abi"),
]


def rejected_fixture(fault):
    return (
        "import ctypes, types\n"
        "g = t['_confinement_syscalls'].__globals__\n"
        "actual_sizeof = ctypes.sizeof\n"
        "def forbidden(*arguments):\n"
        "    raise AssertionError('installation ran for an unsupported ABI')\n"
        "g['_PRCTL'] = g['_SYSCALL'] = forbidden\n"
        + fault + "\n"
    )


@pytest.mark.parametrize("label,fault,code", ABI_FAULTS, ids=[x[0] for x in ABI_FAULTS])
def test_unsupported_startup_never_reports_ready(label, fault, code):
    process = launch(helper_source(rejected_fixture(fault) + "raise SystemExit(t['main']())\n"))
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 125, (stdout, stderr)
    assert stderr == b""
    assert json.loads(stdout) == {"schema": 1, "type": "error", "code": code}


@pytest.mark.parametrize("label,fault,code", ABI_FAULTS, ids=[x[0] for x in ABI_FAULTS])
def test_installation_rechecks_native_abi_before_any_kernel_change(label, fault, code):
    stdout, stderr = run_helper(
        rejected_fixture(fault)
        + "try:\n"
        "    t['_install_confinement'](17, bytes(8))\n"
        "except t['TemplateError'] as error:\n"
        f"    assert str(error) == {code!r}\n"
        "else:\n"
        "    raise AssertionError('unsupported ABI accepted')\n"
    )
    assert stdout == stderr == b""


@pytest.mark.parametrize("failed,expected", [
    ("nnp", "no_new_privs_failed"),
    ("landlock", "landlock_restrict_failed"),
    ("seccomp", "seccomp_install_failed"),
])
def test_native_install_failure_stops_at_the_failed_stage(failed, expected):
    stdout, stderr = run_helper(
        "import json\n"
        "g = t['_install_confinement'].__globals__\n"
        "calls = []\n"
        "def prctl(operation, *arguments):\n"
        "    stage = {38: 'nnp', 22: 'seccomp'}[operation]\n"
        "    calls.append(stage)\n"
        f"    return -1 if stage == {failed!r} else 0\n"
        "def syscall(number, *arguments):\n"
        "    assert number.value == 446 and arguments[0].value == 17\n"
        "    assert arguments[1].value == 0\n"
        "    calls.append('landlock')\n"
        f"    return -1 if {failed!r} == 'landlock' else 0\n"
        "g['_PRCTL'], g['_SYSCALL'] = prctl, syscall\n"
        "try:\n"
        "    t['_install_confinement'](17, bytes(8))\n"
        "except t['TemplateError'] as error:\n"
        f"    assert str(error) == {expected!r}\n"
        "else:\n"
        "    raise AssertionError('failed installation returned success')\n"
        "print(json.dumps(calls))\n"
    )
    assert stderr == b""
    order = ["nnp", "landlock", "seccomp"]
    assert json.loads(stdout) == order[:order.index(failed) + 1]


def test_syscall_fixed_argument_and_bpf_layout_match_native_lp64():
    stdout, stderr = run_helper(
        "import ctypes\n"
        "assert t['_SYSCALL'].argtypes == [ctypes.c_long]\n"
        "assert t['_SYSCALL'].restype is ctypes.c_long\n"
        "assert ctypes.sizeof(t['_SockFilter']) == 8\n"
        "assert ctypes.sizeof(t['_SockFprog']) == 16\n"
        "assert t['_SockFprog'].filter.offset == 8\n"
    )
    assert stdout == stderr == b""
