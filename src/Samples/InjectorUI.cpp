// InjectorUI.cpp
// Blackbone tabanli Knight Online XignCode3 Bypass Injector
// v2: Verify harness butonu + enjeksiyon option'lari + thread-safe log (PostMessage)
//     + driver opcode trace

#include <windows.h>
#include <windowsx.h>
#include <commdlg.h>
#include <string>
#include <thread>
#include <chrono>
#include <mutex>

#include "BlackBone/Process/Process.h"
#include "BlackBone/ManualMap/MMap.h"
#include "BlackBone/DriverControl/DriverControl.h"
#include "ManualMapXign.h"
#include "XignProcessController.hpp"

#pragma comment(lib, "comdlg32.lib")

using namespace blackbone;

// ==================== UI IDs ====================
#define IDC_EDIT_KO_PATH        101
#define IDC_BTN_BROWSE_KO       102
#define IDC_EDIT_DLL_PATH       103
#define IDC_BTN_BROWSE_DLL      104
#define IDC_EDIT_ARGS           105
#define IDC_CHK_AUTO_INJECT     106
#define IDC_BTN_LAUNCH          107
#define IDC_BTN_LAUNCH_LAUNCHER 108
#define IDC_BTN_ATTACH          109
#define IDC_BTN_INJECT          110
#define IDC_BTN_CLEAR_LOG       111
#define IDC_LOG                 112
#define IDC_CHK_DRV_REG         120
#define IDC_CHK_UNLINK_X3       121
#define IDC_CHK_SUSPEND_MAP     122
#define IDC_CHK_SELF_HIDE       123
#define IDC_BTN_VERIFY          124

#define WM_LOG_LINE             (WM_APP + 1)

// ==================== GLOBALS ====================
HWND g_hWnd = nullptr;
HWND g_hEditKo = nullptr;
HWND g_hEditDll = nullptr;
HWND g_hEditArgs = nullptr;
HWND g_hChkAutoInject = nullptr;
HWND g_hChkDrvReg = nullptr;
HWND g_hChkUnlinkX3 = nullptr;
HWND g_hChkSuspendMap = nullptr;
HWND g_hChkSelfHide = nullptr;
HWND g_hBtnLaunch = nullptr;
HWND g_hBtnLaunchLauncher = nullptr;
HWND g_hBtnAttach = nullptr;
HWND g_hBtnInject = nullptr;
HWND g_hBtnVerify = nullptr;
HWND g_hLog = nullptr;
DWORD g_koPid = 0;
uintptr_t g_mappedBase = 0;
std::mutex g_mappedBaseMx;
static XignSamples::XignProcessController g_controller;

// ==================== LOGGING ====================
// UI thread'de çizer; worker thread'ler PostLog üzerinden besler.
static void LogAppend(const wchar_t* line)
{
    if (!g_hLog) return;
    int len = (int)SendMessageW(g_hLog, WM_GETTEXTLENGTH, 0, 0);
    SendMessageW(g_hLog, EM_SETSEL, len, len);
    SendMessageW(g_hLog, EM_REPLACESEL, FALSE, (LPARAM)line);
    SendMessageW(g_hLog, EM_SCROLLCARET, 0, 0);
}

void Log(const wchar_t* fmt, ...)
{
    wchar_t buf[2048] = {};
    va_list args;
    va_start(args, fmt);
    vswprintf_s(buf, _countof(buf), fmt, args);
    va_end(args);

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t prefix[64];
    swprintf_s(prefix, _countof(prefix), L"[%02d:%02d:%02d] ", st.wHour, st.wMinute, st.wSecond);
    std::wstring line = std::wstring(prefix) + buf + L"\r\n";
    LogAppend(line.c_str());
}

// Worker thread'lerden çağrılır — heap'e kopyalayıp UI thread'e post eder
static void PostLog(const wchar_t* fmt, ...)
{
    wchar_t buf[2048] = {};
    va_list args;
    va_start(args, fmt);
    vswprintf_s(buf, _countof(buf), fmt, args);
    va_end(args);

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t prefix[64];
    swprintf_s(prefix, _countof(prefix), L"[%02d:%02d:%02d] ", st.wHour, st.wMinute, st.wSecond);

    auto* line = new std::wstring(std::wstring(prefix) + buf + L"\r\n");
    if (!PostMessageW(g_hWnd, WM_LOG_LINE, 0, (LPARAM)line))
        delete line;
}

// InternalLog (ManualMapXign) → UI log köprüsü
static void UiLogBridge(const wchar_t* fmt, ...)
{
    wchar_t buf[2048] = {};
    va_list args;
    va_start(args, fmt);
    vswprintf_s(buf, _countof(buf), fmt, args);
    va_end(args);
    PostLog(L"%s", buf);
}

// ==================== FILE BROWSER ====================
std::wstring BrowseFile(HWND hOwner, const wchar_t* filter, const wchar_t* title)
{
    wchar_t fileName[MAX_PATH] = {};
    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = hOwner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = fileName;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = title;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_HIDEREADONLY | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) return fileName;
    return L"";
}

// ==================== OPTIONS ====================
static XignSamples::InjectionOptions ReadOptions()
{
    XignSamples::InjectionOptions o;
    o.DriverRegister   = SendMessageW(g_hChkDrvReg, BM_GETCHECK, 0, 0) == BST_CHECKED;
    o.UnlinkX3         = SendMessageW(g_hChkUnlinkX3, BM_GETCHECK, 0, 0) == BST_CHECKED;
    o.SuspendForMap    = SendMessageW(g_hChkSuspendMap, BM_GETCHECK, 0, 0) == BST_CHECKED;
    o.PayloadSelfHide  = SendMessageW(g_hChkSelfHide, BM_GETCHECK, 0, 0) == BST_CHECKED;
    return o;
}

// ==================== ASYNC INJECT ENGINE ====================
void PerformInjectAsync(DWORD pid, const std::wstring& dllPath)
{
    if (g_hBtnInject) EnableWindow(g_hBtnInject, FALSE);

    std::thread([pid, dllPath]() {
        g_controller.SetLogCallback(PostLog);
        g_controller.SetOptions(ReadOptions());

        PostLog(L"==================================================");
        PostLog(L"[*] ENJEKSIYON ZAMANLAMASI BASLATILDI (PID: %lu)", pid);

        auto result = g_controller.ExecuteInjection(pid, dllPath);
        if (result.Success)
        {
            {
                std::lock_guard<std::mutex> lk(g_mappedBaseMx);
                g_mappedBase = result.MappedBase;
            }
            PostLog(L"[OK] ==================================================");
            PostLog(L"[OK] ENJEKSIYON VE GIZLEME ISLEMI BASARIYLA TAMAMLANDI!");
            PostLog(L"[OK] ==================================================");
        }
        else
        {
            PostLog(L"[-] HATA: Enjeksiyon tamamlanamadi! Mesaj: %s", result.StatusMessage.c_str());
        }

        PostMessageW(g_hWnd, WM_LOG_LINE + 100, 0, 0); // inject bitti → butonu aç
    }).detach();
}

// ==================== VERIFY ENGINE ====================
static std::wstring BasenameOf(const std::wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

void PerformVerifyAsync(DWORD pid)
{
    std::thread([pid]() {
        PostLog(L"[*] VERIFY basluyor (PID: %lu)...", pid);

        Process proc;
        if (!NT_SUCCESS(proc.Attach(pid)))
        {
            PostLog(L"[-] Verify: attach basarisiz (PID: %lu)", pid);
            return;
        }

        wchar_t dllPath[MAX_PATH] = {};
        SendMessageW(g_hEditDll, WM_GETTEXT, MAX_PATH, (LPARAM)dllPath);
        std::wstring payloadName = BasenameOf(dllPath);

        uintptr_t base = 0;
        {
            std::lock_guard<std::mutex> lk(g_mappedBaseMx);
            base = g_mappedBase;
        }

        VerifyOptions vopts;
        vopts.MappedBase = base;
        vopts.PayloadName = payloadName.empty() ? L"payload.dll" : payloadName;
        VerifyReport vrep;

        bool hidden = VerifyTargetProcess(proc, vopts, vrep);
        proc.Detach();

        PostLog(L"[*] VERIFY SONUC: %s", hidden ? L"PASS (PEB'de gizli)" : L"FAIL (PEB'de gorunur)");
    }).detach();
}

// ==================== PROCESS WATCHER ====================
void StartProcessWatcher(const std::wstring& dllPath)
{
    std::thread([dllPath]() {
        PostLog(L"[*] Surec izleyici (Watcher) devrede. 'KnightOnLine.exe' bekleniyor...");

        DWORD targetPid = 0;
        for (int i = 0; i < 120; ++i)
        {
            targetPid = FindProcessByName(L"KnightOnLine.exe");
            if (!targetPid) targetPid = FindProcessByName(L"KnightOnline.exe");
            if (!targetPid) targetPid = FindProcessByName(L"knightonline.exe");

            if (targetPid != 0)
            {
                PostLog(L"[+] 'KnightOnLine.exe' YAKALANDI! PID: %lu", targetPid);
                g_koPid = targetPid;

                LRESULT checked = SendMessageW(g_hChkAutoInject, BM_GETCHECK, 0, 0);
                if (checked == BST_CHECKED)
                {
                    PostLog(L"[*] Otomatik Enjekte aktif. Zamanlama baslatiliyor...");
                    PerformInjectAsync(targetPid, dllPath);
                }
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }

        PostLog(L"[!] Zaman asimi: 60 saniye boyunca 'KnightOnLine.exe' gorulmedi.");
    }).detach();
}

// ==================== WIN32 UI ====================
LRESULT CALLBACK WndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    switch (message)
    {
    case WM_LOG_LINE:
    {
        auto* line = reinterpret_cast<std::wstring*>(lParam);
        if (line)
        {
            LogAppend(line->c_str());
            delete line;
        }
        return 0;
    }

    case WM_LOG_LINE + 100: // inject bitti
        if (g_hBtnInject) EnableWindow(g_hBtnInject, TRUE);
        return 0;

    case WM_CREATE:
    {
        g_hWnd = hWnd;
        HFONT hFont = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        int x = 15, y = 15;

        // KnightOnline Path
        CreateWindowExW(0, L"STATIC", L"KnightOnline.exe Yolu:",
            WS_VISIBLE | WS_CHILD | SS_LEFT, x, y, 140, 18, hWnd, nullptr, nullptr, nullptr);

        g_hEditKo = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"C:\\NTTGame\\KnightOnlineEn\\KnightOnLine.exe",
            WS_VISIBLE | WS_CHILD | ES_AUTOHSCROLL, x + 150, y, 390, 20, hWnd, (HMENU)IDC_EDIT_KO_PATH, nullptr, nullptr);

        CreateWindowExW(0, L"BUTTON", L"...",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, x + 550, y - 1, 40, 22, hWnd, (HMENU)IDC_BTN_BROWSE_KO, nullptr, nullptr);

        y += 32;

        // DLL Path
        CreateWindowExW(0, L"STATIC", L"Enjekte DLL Yolu:",
            WS_VISIBLE | WS_CHILD | SS_LEFT, x, y, 140, 18, hWnd, nullptr, nullptr, nullptr);

        g_hEditDll = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"payload.dll",
            WS_VISIBLE | WS_CHILD | ES_AUTOHSCROLL, x + 150, y, 390, 20, hWnd, (HMENU)IDC_EDIT_DLL_PATH, nullptr, nullptr);

        CreateWindowExW(0, L"BUTTON", L"...",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, x + 550, y - 1, 40, 22, hWnd, (HMENU)IDC_BTN_BROWSE_DLL, nullptr, nullptr);

        y += 32;

        // Launch Arguments
        CreateWindowExW(0, L"STATIC", L"Baslatma Argumani:",
            WS_VISIBLE | WS_CHILD | SS_LEFT, x, y, 140, 18, hWnd, nullptr, nullptr, nullptr);

        DWORD myPid = GetCurrentProcessId();
        wchar_t pidStr[32] = {};
        swprintf_s(pidStr, _countof(pidStr), L"%lu", myPid);

        g_hEditArgs = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", pidStr,
            WS_VISIBLE | WS_CHILD | ES_AUTOHSCROLL, x + 150, y, 80, 20, hWnd, (HMENU)IDC_EDIT_ARGS, nullptr, nullptr);

        CreateWindowExW(0, L"STATIC", L"(Gecerli canli procID parametresi !-(procID) ve -(nullparam) kontrollerini asar)",
            WS_VISIBLE | WS_CHILD | SS_LEFT, x + 240, y + 2, 380, 18, hWnd, nullptr, nullptr, nullptr);

        y += 30;

        // Auto-Inject Checkbox
        g_hChkAutoInject = CreateWindowExW(0, L"BUTTON", L"Otomatik Enjekte Et (Oyun basladigi anda otomatik inject et)",
            WS_VISIBLE | WS_CHILD | BS_AUTOCHECKBOX, x + 150, y, 400, 20, hWnd, (HMENU)IDC_CHK_AUTO_INJECT, nullptr, nullptr);
        SendMessageW(g_hChkAutoInject, BM_SETCHECK, BST_CHECKED, 0);

        y += 26;

        // Enjeksiyon option'lari (E1-E7 deney anahtarlari)
        g_hChkDrvReg = CreateWindowExW(0, L"BUTTON", L"Driver Register",
            WS_VISIBLE | WS_CHILD | BS_AUTOCHECKBOX, x + 150, y, 120, 20, hWnd, (HMENU)IDC_CHK_DRV_REG, nullptr, nullptr);
        SendMessageW(g_hChkDrvReg, BM_SETCHECK, BST_CHECKED, 0);

        g_hChkUnlinkX3 = CreateWindowExW(0, L"BUTTON", L"Unlink x3.xem",
            WS_VISIBLE | WS_CHILD | BS_AUTOCHECKBOX, x + 275, y, 120, 20, hWnd, (HMENU)IDC_CHK_UNLINK_X3, nullptr, nullptr);
        SendMessageW(g_hChkUnlinkX3, BM_SETCHECK, BST_CHECKED, 0);

        g_hChkSuspendMap = CreateWindowExW(0, L"BUTTON", L"Suspend+Map",
            WS_VISIBLE | WS_CHILD | BS_AUTOCHECKBOX, x + 400, y, 110, 20, hWnd, (HMENU)IDC_CHK_SUSPEND_MAP, nullptr, nullptr);
        SendMessageW(g_hChkSuspendMap, BM_SETCHECK, BST_CHECKED, 0);

        g_hChkSelfHide = CreateWindowExW(0, L"BUTTON", L"Payload Self-Hide",
            WS_VISIBLE | WS_CHILD | BS_AUTOCHECKBOX, x + 515, y, 130, 20, hWnd, (HMENU)IDC_CHK_SELF_HIDE, nullptr, nullptr);
        SendMessageW(g_hChkSelfHide, BM_SETCHECK, BST_CHECKED, 0);

        y += 30;

        // Action Buttons Row
        g_hBtnLaunch = CreateWindowExW(0, L"BUTTON", L"Oyunu Baslat",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, x, y, 120, 32, hWnd, (HMENU)IDC_BTN_LAUNCH, nullptr, nullptr);

        g_hBtnLaunchLauncher = CreateWindowExW(0, L"BUTTON", L"Launcher ile Baslat",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, x + 130, y, 135, 32, hWnd, (HMENU)IDC_BTN_LAUNCH_LAUNCHER, nullptr, nullptr);

        g_hBtnAttach = CreateWindowExW(0, L"BUTTON", L"Acik Oyuna Baglan",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, x + 275, y, 130, 32, hWnd, (HMENU)IDC_BTN_ATTACH, nullptr, nullptr);

        g_hBtnInject = CreateWindowExW(0, L"BUTTON", L"Manuel Inject Et",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON | WS_DISABLED, x + 415, y, 120, 32, hWnd, (HMENU)IDC_BTN_INJECT, nullptr, nullptr);

        g_hBtnVerify = CreateWindowExW(0, L"BUTTON", L"VERIFY",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, x + 545, y, 85, 32, hWnd, (HMENU)IDC_BTN_VERIFY, nullptr, nullptr);

        y += 40;

        CreateWindowExW(0, L"STATIC", L"Detayli Islem Loglari:",
            WS_VISIBLE | WS_CHILD | SS_LEFT, x, y, 150, 18, hWnd, nullptr, nullptr, nullptr);

        y += 20;
        g_hLog = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_VISIBLE | WS_CHILD | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
            x, y, 615, 300, hWnd, (HMENU)IDC_LOG, nullptr, nullptr);

        SendMessageW(g_hEditKo, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hEditDll, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hEditArgs, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hChkAutoInject, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hChkDrvReg, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hChkUnlinkX3, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hChkSuspendMap, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hChkSelfHide, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hLog, WM_SETFONT, (WPARAM)hFont, TRUE);

        SetXignLogCallback(UiLogBridge);

        Log(L"UI Yuklendi. Hazir.");
        Log(L"[*] Canli procID (%lu) parametresi tanimlandi.", myPid);
        Log(L"[*] Option'lar: DriverRegister / UnlinkX3 / SuspendMap / SelfHide (E1-E7 deney anahtarlari)");
        return 0;
    }

    case WM_COMMAND:
    {
        if (LOWORD(wParam) == IDC_BTN_BROWSE_KO)
        {
            auto path = BrowseFile(hWnd, L"Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0\0", L"KnightOnline.exe / Launcher.exe Sec");
            if (!path.empty())
            {
                SetWindowTextW(g_hEditKo, path.c_str());
                Log(L"[>] Hedef dosya secildi: %s", path.c_str());
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_BROWSE_DLL)
        {
            auto path = BrowseFile(hWnd, L"DLL Files (*.dll)\0*.dll\0All Files (*.*)\0*.*\0\0", L"DLL Sec");
            if (!path.empty())
            {
                SetWindowTextW(g_hEditDll, path.c_str());
                Log(L"[>] Enjekte edilecek DLL secildi: %s", path.c_str());
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_CLEAR_LOG)
        {
            SetWindowTextW(g_hLog, L"");
        }
        else if (LOWORD(wParam) == IDC_BTN_VERIFY)
        {
            DWORD pid = g_koPid;
            if (!pid)
            {
                pid = FindProcessByName(L"KnightOnLine.exe");
                if (!pid) pid = FindProcessByName(L"KnightOnline.exe");
            }
            if (pid) PerformVerifyAsync(pid);
            else MessageBoxW(hWnd, L"Önce oyuna baglan veya PID sec.", L"Verify", MB_ICONINFORMATION);
        }
        else if (LOWORD(wParam) == IDC_BTN_ATTACH)
        {
            Log(L"[*] Calisan 'KnightOnLine.exe' sureci araniyor...");
            DWORD pid = FindProcessByName(L"KnightOnLine.exe");
            if (!pid) pid = FindProcessByName(L"KnightOnline.exe");
            if (!pid) pid = FindProcessByName(L"knightonline.exe");

            if (pid != 0)
            {
                g_koPid = pid;
                Log(L"[+] Calisan Knight Online tespit edildi! PID: %lu", pid);
                EnableWindow(g_hBtnInject, TRUE);

                wchar_t dllPath[MAX_PATH] = {};
                GetWindowTextW(g_hEditDll, dllPath, MAX_PATH);

                LRESULT checked = SendMessageW(g_hChkAutoInject, BM_GETCHECK, 0, 0);
                if (checked == BST_CHECKED && *dllPath)
                {
                    Log(L"[*] Otomatik Enjekte devrede, enjeksiyon baslatiliyor...");
                    PerformInjectAsync(pid, dllPath);
                }
            }
            else
            {
                Log(L"[-] 'KnightOnLine.exe' su anda calismiyor.");
                MessageBoxW(hWnd, L"KnightOnLine.exe bulunamadi! Once oyunu veya Launcher'i baslatin.", L"Bulunamadi", MB_ICONINFORMATION);
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_LAUNCH_LAUNCHER)
        {
            wchar_t koPath[MAX_PATH] = {};
            GetWindowTextW(g_hEditKo, koPath, MAX_PATH);

            wchar_t workDir[MAX_PATH] = {};
            wcscpy_s(workDir, koPath);
            wchar_t* lastSlash = wcsrchr(workDir, L'\\');
            if (lastSlash) *lastSlash = 0;
            else GetCurrentDirectoryW(MAX_PATH, workDir);

            wchar_t launcherPath[MAX_PATH] = {};
            swprintf_s(launcherPath, _countof(launcherPath), L"%s\\Launcher.exe", workDir);

            DWORD attr = GetFileAttributesW(launcherPath);
            if (attr == INVALID_FILE_ATTRIBUTES)
            {
                Log(L"[-] HATA: Launcher.exe bulunamadi! Yol: %s", launcherPath);
                MessageBoxW(hWnd, L"Launcher.exe oyun klasorunde bulunamadi!", L"Hata", MB_ICONERROR);
                break;
            }

            wchar_t cmdLine[MAX_PATH * 2] = {};
            swprintf_s(cmdLine, _countof(cmdLine), L"\"%s\"", launcherPath);

            Log(L"==================================================");
            Log(L"[*] Resmi Launcher baslatiliyor...");
            Log(L"    -> Calistirilacak: %s", launcherPath);

            STARTUPINFOW si = { sizeof(si) };
            PROCESS_INFORMATION pi = {};

            if (CreateProcessW(launcherPath, cmdLine, nullptr, nullptr, FALSE, 0, nullptr, workDir, &si, &pi))
            {
                Log(L"[+] Launcher baslatildi! PID: %lu", pi.dwProcessId);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);

                wchar_t dllPath[MAX_PATH] = {};
                GetWindowTextW(g_hEditDll, dllPath, MAX_PATH);
                StartProcessWatcher(dllPath);
            }
            else
            {
                Log(L"[-] Launcher CreateProcess HATA kodu: %lu", GetLastError());
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_LAUNCH)
        {
            wchar_t koPath[MAX_PATH] = {};
            GetWindowTextW(g_hEditKo, koPath, MAX_PATH);
            if (!*koPath)
            {
                MessageBoxW(hWnd, L"Lutfen KnightOnline.exe yolunu secin.", L"Uyari", MB_ICONWARNING);
                break;
            }

            wchar_t args[MAX_PATH] = {};
            GetWindowTextW(g_hEditArgs, args, MAX_PATH);
            if (wcslen(args) == 0)
            {
                DWORD myPid = GetCurrentProcessId();
                swprintf_s(args, _countof(args), L"%lu", myPid);
                SetWindowTextW(g_hEditArgs, args);
            }

            wchar_t workDir[MAX_PATH] = {};
            wcscpy_s(workDir, koPath);
            wchar_t* lastSlash = wcsrchr(workDir, L'\\');
            if (lastSlash)
                *lastSlash = 0;
            else
                GetCurrentDirectoryW(MAX_PATH, workDir);

            wchar_t cmdLine[MAX_PATH * 3] = {};
            swprintf_s(cmdLine, _countof(cmdLine), L"\"%s\" %s", koPath, args);

            Log(L"==================================================");
            Log(L"[*] CreateProcess: %s", koPath);
            Log(L"    -> Calisma Dizini       : %s", workDir);
            Log(L"    -> Komut Satiri         : %s", cmdLine);

            STARTUPINFOW si = { sizeof(si) };
            PROCESS_INFORMATION pi = {};

            BOOL success = CreateProcessW(koPath, cmdLine, nullptr, nullptr, FALSE, 0, nullptr, workDir, &si, &pi);

            if (success)
            {
                g_koPid = pi.dwProcessId;
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);

                Log(L"[+] Oyun baslatildi. PID: %lu", g_koPid);
                EnableWindow(g_hBtnInject, TRUE);

                wchar_t dllPath[MAX_PATH] = {};
                GetWindowTextW(g_hEditDll, dllPath, MAX_PATH);

                LRESULT checked = SendMessageW(g_hChkAutoInject, BM_GETCHECK, 0, 0);
                if (checked == BST_CHECKED && *dllPath)
                {
                    Log(L"[*] Otomatik Enjekte aktif. Zamanlama motoru baslatiliyor...");
                    PerformInjectAsync(g_koPid, dllPath);
                }
                else
                {
                    Log(L"[*] Hazir. Enjeksiyon icin 'Manuel Inject Et' butonuna tiklayabilirsiniz.");
                }
            }
            else
            {
                DWORD err = GetLastError();
                Log(L"[-] CreateProcess HATA kodu: %lu", err);
                MessageBoxW(hWnd, L"Oyun baslatilamadi! Dosya yolunu kontrol edin.", L"Hata", MB_ICONERROR);
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_INJECT)
        {
            if (g_koPid == 0)
            {
                MessageBoxW(hWnd, L"Once oyunu baslatin veya 'Acik Oyuna Baglan' secenegini kullanin.", L"Uyari", MB_ICONWARNING);
                break;
            }

            wchar_t dllPath[MAX_PATH] = {};
            GetWindowTextW(g_hEditDll, dllPath, MAX_PATH);
            if (!*dllPath)
            {
                MessageBoxW(hWnd, L"Lutfen enjekte edilecek DLL yolunu belirtin.", L"Uyari", MB_ICONWARNING);
                break;
            }

            PerformInjectAsync(g_koPid, dllPath);
        }
        return 0;
    }

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hWnd, message, wParam, lParam);
}

// ==================== ENTRY POINT ====================
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow)
{
    (void)hPrevInstance;
    (void)lpCmdLine;

    const wchar_t CLASS_NAME[] = L"BlackboneKnightInjectorWnd";

    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = CLASS_NAME;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);

    RegisterClassExW(&wc);

    HWND hWnd = CreateWindowExW(
        0,
        CLASS_NAME,
        L"Knight Online XignCode3 Injector - BlackBone",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 680, 620,
        nullptr, nullptr, hInstance, nullptr
    );

    if (!hWnd) return 0;

    ShowWindow(hWnd, nCmdShow);
    UpdateWindow(hWnd);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0))
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    return (int)msg.wParam;
}