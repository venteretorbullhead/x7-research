// x7-lock — keep a sample file from being opened by anything.
//
// A file opened with dwShareMode = 0 cannot be opened by any other process, so
// Windows refuses to run it while the handle is held: "The action can't be
// completed because the file is open in x7-lock.exe". That stops the accident.
//
// It also applies a deny-read-execute ACL to the current user, which survives
// the process being killed. That stops the deliberate mistake. `unlock` removes
// both.
//
//   x7-lock.exe lock   <file...>
//   x7-lock.exe unlock <file...>
//   x7-lock.exe status <file...>
//
// Build: cl /std:c++17 /W4 /permissive- /O2 lock.cpp /Fe:x7-lock.exe

#include <windows.h>
#include <string>
#include <vector>
#include <cstdio>

namespace {

volatile bool g_stop = false;

BOOL WINAPI on_ctrl(DWORD type) {
    (void)type;
    g_stop = true;
    return TRUE;
}

std::wstring quote(const std::wstring& value) {
    return L"\"" + value + L"\"";
}

bool run_icacls(const std::wstring& arguments) {
    std::wstring command = L"icacls.exe " + arguments;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    std::vector<wchar_t> buffer(command.begin(), command.end());
    buffer.push_back(L'\0');
    if (!CreateProcessW(nullptr, buffer.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
        const DWORD error = GetLastError();
        fwprintf(stderr, L"[icacls] create failed (%lu): %ls\n",
                 static_cast<unsigned long>(error), command.c_str());
        return false;
    }
    WaitForSingleObject(process.hProcess, 20000);
    DWORD code = 1;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    if (code != 0) {
        fwprintf(stderr, L"[icacls] exit %lu: %ls\n",
                 static_cast<unsigned long>(code), command.c_str());
        return false;
    }
    return true;
}

std::wstring current_user() {
    wchar_t name[256]{};
    DWORD size = 256;
    if (!GetUserNameW(name, &size)) return L"";
    return name;
}

bool set_locked(bool locked, const std::wstring& path) {
    // Deny read+execute for this account. That is what makes a double-click fail
    // even when no handle is held. icacls rejects a quoted identity, so the
    // identity:permission token is passed bare.
    const std::wstring user = current_user();
    if (user.empty()) return false;
    if (locked) {
        return run_icacls(quote(path) + L" /deny " + user + L":(RX)");
    }
    return run_icacls(quote(path) + L" /remove:d " + user);
}

void set_readonly(const std::wstring& path, bool readonly) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) return;
    SetFileAttributesW(path.c_str(), readonly
        ? (attributes | FILE_ATTRIBUTE_READONLY)
        : (attributes & ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY)));
}

HANDLE open_exclusive(const std::wstring& path) {
    return CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
}

std::wstring error_text(DWORD code) {
    wchar_t* message = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, 0, reinterpret_cast<wchar_t*>(&message), 0, nullptr);
    std::wstring text = length ? std::wstring(message, length) : L"unknown error";
    if (message) LocalFree(message);
    while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n')) text.pop_back();
    return text;
}

int do_lock(const std::vector<std::wstring>& paths, int seconds) {
    std::vector<HANDLE> handles;
    SetConsoleCtrlHandler(on_ctrl, TRUE);
    const ULONGLONG start = GetTickCount64();

    wprintf(L"\n  x7-lock — holding %zu file(s)\n\n", paths.size());
    for (const auto& path : paths) {
        const HANDLE handle = open_exclusive(path);
        if (handle == INVALID_HANDLE_VALUE) {
            wprintf(L"  [--] %s\n       open failed: %s\n", path.c_str(),
                    error_text(GetLastError()).c_str());
            continue;
        }
        handles.push_back(handle);
        const bool acl = set_locked(true, path);
        set_readonly(path, true);
        wprintf(L"  [ok] %s\n        exclusive handle held, ACL deny %s\n",
                path.c_str(), acl ? L"applied" : L"FAILED");
    }

    wprintf(L"\n  While this window is open, the files cannot be opened, copied or run.\n");
    wprintf(L"  If this window is closed or killed, the ACL deny remains.\n");
    wprintf(L"  Release with:  x7-lock.exe unlock <file...>\n\n");
    if (seconds > 0) {
        wprintf(L"  Auto-release in %d second(s).\n\n", seconds);
    } else {
        wprintf(L"  Press Enter to release now.\n\n");
    }

    while (!g_stop) {
        if (seconds > 0 && GetTickCount64() - start >= static_cast<ULONGLONG>(seconds) * 1000ULL) break;
        if (WaitForSingleObject(GetStdHandle(STD_INPUT_HANDLE), 250) == WAIT_OBJECT_0) {
            wchar_t line[8];
            if (ReadConsoleW(GetStdHandle(STD_INPUT_HANDLE), line, 1, nullptr, nullptr)) break;
        }
        if (GetAsyncKeyState(VK_RETURN) & 0x8000) break;
    }

    wprintf(L"  releasing...\n");
    for (size_t i = 0; i < handles.size(); ++i) {
        set_locked(false, paths[i]);
        set_readonly(paths[i], false);
        if (handles[i] != INVALID_HANDLE_VALUE) CloseHandle(handles[i]);
    }
    wprintf(L"  released.\n");
    return 0;
}

int do_freeze(const std::vector<std::wstring>& paths) {
    int failures = 0;
    for (const auto& path : paths) {
        const bool acl = set_locked(true, path);
        set_readonly(path, true);
        wprintf(L"  %s %s\n", acl ? L"[frozen]" : L"[FAILED]", path.c_str());
        if (!acl) ++failures;
    }
    if (!failures) {
        wprintf(L"\n  These files now refuse to open for your account, whether or not\n");
        wprintf(L"  this program is running. Release with: x7-lock.exe thaw <file...>\n");
    }
    return failures == 0 ? 0 : 1;
}

int do_thaw(const std::vector<std::wstring>& paths) {
    int failures = 0;
    for (const auto& path : paths) {
        const bool acl = set_locked(false, path);
        set_readonly(path, false);
        wprintf(L"  %s %s\n", acl ? L"[thawed]" : L"[FAILED]", path.c_str());
        if (!acl) ++failures;
    }
    return failures == 0 ? 0 : 1;
}

int do_unlock(const std::vector<std::wstring>& paths) {
    int failures = 0;
    for (const auto& path : paths) {
        const bool acl = set_locked(false, path);
        set_readonly(path, false);
        const HANDLE probe = open_exclusive(path);
        if (probe == INVALID_HANDLE_VALUE) {
            wprintf(L"  [??] %s\n       still held by another process: %s\n",
                    path.c_str(), error_text(GetLastError()).c_str());
            ++failures;
            continue;
        }
        CloseHandle(probe);
        wprintf(L"  [ok] %s\n       ACL %s, writable again\n", path.c_str(),
                acl ? L"cleared" : L"already clear");
    }
    return failures == 0 ? 0 : 1;
}

int do_status(const std::vector<std::wstring>& paths) {
    for (const auto& path : paths) {
        const DWORD attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            wprintf(L"  [??]     %s  (missing)\n", path.c_str());
            continue;
        }
        // Probe read access only: a read-only attribute would otherwise make a
        // read-write open fail and report a lock that is not there.
        const HANDLE probe = CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr,
                                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (probe == INVALID_HANDLE_VALUE) {
            wprintf(L"  [LOCKED] %s\n", path.c_str());
        } else {
            CloseHandle(probe);
            wprintf(L"  [open]   %s\n", path.c_str());
        }
    }
    return 0;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        wprintf(L"x7-lock — keep a sample from being opened\n\n");
        wprintf(L"  x7-lock.exe lock   <file...> [--seconds N]   hold the file, deny access\n");
        wprintf(L"  x7-lock.exe unlock <file...>                 release it\n");
        wprintf(L"  x7-lock.exe status <file...>                 report state\n");
        return 1;
    }

    const std::wstring action = argv[1];
    std::vector<std::wstring> paths;
    int seconds = 0;
    for (int i = 2; i < argc; ++i) {
        const std::wstring argument = argv[i];
        if (argument == L"--seconds" && i + 1 < argc) {
            seconds = _wtoi(argv[++i]);
            continue;
        }
        paths.emplace_back(argument);
    }

    if (action == L"lock") return do_lock(paths, seconds);
    if (action == L"unlock") return do_unlock(paths);
    if (action == L"status") return do_status(paths);
    if (action == L"freeze") return do_freeze(paths);
    if (action == L"thaw") return do_thaw(paths);

    wprintf(L"unknown action: %s\n", action.c_str());
    return 1;
}
