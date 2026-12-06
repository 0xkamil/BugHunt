# -*- coding: utf-8 -*-
"""
credentials.py - Windows Credential Manager wrapper.

Test-account passwords are NEVER written to the database or to any
plain JSON file. They live in Windows' own encrypted credential store,
keyed per program+account, and are only ever read into memory right
when the crawler or verify.py needs to log in.
"""

import ctypes
import json
import os
from ctypes import wintypes

SERVICE = "BugHuntingWorkbench"
CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2
ERROR_NOT_FOUND = 1168


class CredentialError(RuntimeError):
    pass


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD), ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR), ("Comment", wintypes.LPWSTR),
        ("LastWritten", _FILETIME), ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p), ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


def _target(program_id, account_id):
    return "{}/{}/{}".format(SERVICE, int(program_id), int(account_id))


def available():
    return os.name == "nt"


def save(program_id, account_id, username, password):
    if not available():
        raise CredentialError("Windows Credential Manager is only available on Windows.")
    payload = json.dumps({"username": username, "password": password}).encode("utf-16-le")
    advapi32 = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
    advapi32.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIAL), wintypes.DWORD]
    advapi32.CredWriteW.restype = wintypes.BOOL

    blob = (ctypes.c_ubyte * len(payload)).from_buffer_copy(payload)
    cred = _CREDENTIAL()
    cred.Flags = 0
    cred.Type = CRED_TYPE_GENERIC
    cred.TargetName = _target(program_id, account_id)
    cred.Comment = "Bug Hunting Workbench test-account credential"
    cred.CredentialBlobSize = len(payload)
    cred.CredentialBlob = ctypes.cast(blob, ctypes.POINTER(ctypes.c_ubyte))
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE
    cred.AttributeCount = 0
    cred.Attributes = None
    cred.TargetAlias = None
    cred.UserName = username

    if not advapi32.CredWriteW(ctypes.byref(cred), 0):
        raise ctypes.WinError(ctypes.get_last_error())


def load(program_id, account_id):
    if not available():
        raise CredentialError("Windows Credential Manager is only available on Windows.")
    advapi32 = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
    advapi32.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                    ctypes.POINTER(ctypes.POINTER(_CREDENTIAL))]
    advapi32.CredReadW.restype = wintypes.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]

    ptr = ctypes.POINTER(_CREDENTIAL)()
    ok = advapi32.CredReadW(_target(program_id, account_id), CRED_TYPE_GENERIC, 0, ctypes.byref(ptr))
    if not ok:
        code = ctypes.get_last_error()
        if code == ERROR_NOT_FOUND:
            raise CredentialError("No saved credentials for this account yet.")
        raise ctypes.WinError(code)
    try:
        cred = ptr.contents
        raw = ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize)
        return json.loads(raw.decode("utf-16-le"))
    finally:
        advapi32.CredFree(ptr)


def delete(program_id, account_id):
    if not available():
        return
    advapi32 = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
    advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    advapi32.CredDeleteW(_target(program_id, account_id), CRED_TYPE_GENERIC, 0)
