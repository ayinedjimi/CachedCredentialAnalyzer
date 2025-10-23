// CachedCredentialAnalyzer.cpp - Analyse forensique cached domain credentials
// Partie de WinToolsSuite - Outils forensics Windows
// AVERTISSEMENT : Forensics uniquement, PAS de cracking passwords

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <commctrl.h>
#include <sddl.h>
#include <stdio.h>
#include <vector>
#include <string>
#include <algorithm>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "advapi32.lib")

// RAII Registry Key
class RegKey {
    HKEY h;
public:
    RegKey() : h(nullptr) {}
    ~RegKey() { if (h) RegCloseKey(h); }
    HKEY* operator&() { return &h; }
    operator HKEY() const { return h; }
};

// Structure cache credential (DCC2)
#pragma pack(push, 1)
struct DCC2_CACHE_ENTRY {
    WORD userNameLength;
    WORD domainNameLength;
    WORD effectiveNameLength;
    WORD fullNameLength;
    WORD logonScriptLength;
    WORD profilePathLength;
    WORD homeDirectoryLength;
    WORD homeDirectoryDriveLength;
    DWORD userId;
    DWORD primaryGroupId;
    DWORD groupCount;
    WORD logonDomainNameLength;
    WORD logonDomainIdLength;
    ULONGLONG lastAccess; // FILETIME
    DWORD revision;
    DWORD sidCount;
    WORD flags;
    WORD cbCheckSum;
    // Suivi de données variables
};
#pragma pack(pop)

struct CachedCred {
    int slot;
    std::wstring username;
    std::wstring domain;
    SYSTEMTIME lastAccess;
    bool valid;
    std::wstring notes;
};

// Globales
HINSTANCE g_hInst;
HWND g_hListView;
HWND g_hStatus;
std::vector<CachedCred> g_creds;
wchar_t g_logPath[MAX_PATH];
FILE* g_logFile = nullptr;

// Logging
class Logger {
public:
    Logger(const wchar_t* path) {
        _wfopen_s(&g_logFile, path, L"a,ccs=UTF-8");
        Log(L"=== CachedCredentialAnalyzer démarré ===");
    }
    ~Logger() {
        Log(L"=== Session terminée ===");
        if (g_logFile) fclose(g_logFile);
    }
    static void Log(const wchar_t* msg) {
        if (!g_logFile) return;
        SYSTEMTIME st;
        GetLocalTime(&st);
        fwprintf(g_logFile, L"[%04d-%02d-%02d %02d:%02d:%02d] %s\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, msg);
        fflush(g_logFile);
    }
};

void Status(const wchar_t* msg) {
    SetWindowTextW(g_hStatus, msg);
    Logger::Log(msg);
}

bool EnablePrivilege(const wchar_t* privName) {
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return false;

    LUID luid;
    if (!LookupPrivilegeValueW(nullptr, privName, &luid)) {
        CloseHandle(hToken);
        return false;
    }

    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    bool ret = AdjustTokenPrivileges(hToken, FALSE, &tp, 0, nullptr, nullptr) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(hToken);
    return ret;
}

std::wstring ExtractUnicodeString(const BYTE* data, DWORD offset, WORD length) {
    if (length == 0 || length > 512) return L"";
    std::wstring result;
    result.resize(length / sizeof(wchar_t));
    memcpy(&result[0], data + offset, length);
    return result;
}

DWORD WINAPI ParseCacheThread(LPVOID param) {
    Status(L"Activation privilège SE_RESTORE_NAME...");

    if (!EnablePrivilege(SE_RESTORE_NAME)) {
        MessageBoxW(nullptr,
            L"Impossible d'activer SE_RESTORE_NAME\n\n"
            L"Relancer en tant qu'administrateur avec privilèges système",
            L"Erreur", MB_ICONERROR);
        Status(L"Erreur : Privilèges insuffisants");
        return 1;
    }

    Status(L"Ouverture HKLM\\SECURITY\\Cache...");

    RegKey hKey;
    LONG result = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SECURITY\\Cache",
        0,
        KEY_READ,
        &hKey);

    if (result != ERROR_SUCCESS) {
        MessageBoxW(nullptr,
            L"Impossible d'ouvrir HKLM\\SECURITY\\Cache\n\n"
            L"Vérifier privilèges administrateur SYSTEM\n"
            L"(psexec -s -i cmd puis lancer outil)",
            L"Erreur", MB_ICONERROR);
        Status(L"Erreur : Accès refusé SECURITY\\Cache");
        return 1;
    }

    g_creds.clear();
    SendMessage(g_hListView, LVM_DELETEALLITEMS, 0, 0);

    Status(L"Parsing slots NL$1 à NL$10...");

    for (int slot = 1; slot <= 10; slot++) {
        wchar_t valueName[16];
        swprintf_s(valueName, L"NL$%d", slot);

        DWORD dataSize = 0;
        result = RegQueryValueExW(hKey, valueName, nullptr, nullptr, nullptr, &dataSize);
        if (result != ERROR_SUCCESS || dataSize == 0) continue;

        std::vector<BYTE> data(dataSize);
        result = RegQueryValueExW(hKey, valueName, nullptr, nullptr, data.data(), &dataSize);
        if (result != ERROR_SUCCESS) continue;

        // Parser structure DCC2
        if (dataSize < sizeof(DCC2_CACHE_ENTRY)) continue;

        auto* entry = (DCC2_CACHE_ENTRY*)data.data();

        CachedCred cred;
        cred.slot = slot;
        cred.valid = true;

        // Vérifier signature
        if (entry->revision == 0 || entry->userNameLength == 0) {
            cred.valid = false;
            cred.notes = L"Slot vide";
            g_creds.push_back(cred);
            continue;
        }

        // Offset données variables (après structure fixe)
        DWORD offset = sizeof(DCC2_CACHE_ENTRY);

        // Username
        if (entry->userNameLength > 0 && offset + entry->userNameLength <= dataSize) {
            cred.username = ExtractUnicodeString(data.data(), offset, entry->userNameLength);
            offset += entry->userNameLength;
        }

        // Domain
        if (entry->domainNameLength > 0 && offset + entry->domainNameLength <= dataSize) {
            cred.domain = ExtractUnicodeString(data.data(), offset, entry->domainNameLength);
            offset += entry->domainNameLength;
        }

        // LastAccess timestamp
        FILETIME ft;
        ft.dwLowDateTime = (DWORD)(entry->lastAccess & 0xFFFFFFFF);
        ft.dwHighDateTime = (DWORD)(entry->lastAccess >> 32);

        if (ft.dwLowDateTime != 0 || ft.dwHighDateTime != 0) {
            FileTimeToSystemTime(&ft, &cred.lastAccess);
        } else {
            memset(&cred.lastAccess, 0, sizeof(SYSTEMTIME));
            cred.notes = L"Timestamp invalide";
        }

        // Notes forensics
        if (cred.username.empty()) {
            cred.notes = L"Username manquant (corrompu?)";
            cred.valid = false;
        } else if (cred.domain.empty()) {
            cred.notes = L"Domaine manquant";
        }

        g_creds.push_back(cred);

        wchar_t logMsg[256];
        swprintf_s(logMsg, L"Slot %d : %s\\%s", slot, cred.domain.c_str(), cred.username.c_str());
        Logger::Log(logMsg);
    }

    // Tri par lastAccess décroissant (timeline)
    std::sort(g_creds.begin(), g_creds.end(), [](const CachedCred& a, const CachedCred& b) {
        FILETIME ftA, ftB;
        SystemTimeToFileTime(&a.lastAccess, &ftA);
        SystemTimeToFileTime(&b.lastAccess, &ftB);
        return CompareFileTime(&ftA, &ftB) > 0;
    });

    // Affichage ListView
    int index = 0;
    for (const auto& cred : g_creds) {
        LVITEMW lvi = { 0 };
        lvi.mask = LVIF_TEXT;
        lvi.iItem = index++;

        wchar_t slotStr[16];
        swprintf_s(slotStr, L"NL$%d", cred.slot);
        lvi.pszText = slotStr;
        int itemIndex = (int)SendMessageW(g_hListView, LVM_INSERTITEMW, 0, (LPARAM)&lvi);

        ListView_SetItemText(g_hListView, itemIndex, 1, const_cast<wchar_t*>(cred.username.c_str()));
        ListView_SetItemText(g_hListView, itemIndex, 2, const_cast<wchar_t*>(cred.domain.c_str()));

        wchar_t timestamp[128];
        if (cred.lastAccess.wYear != 0) {
            swprintf_s(timestamp, L"%04d-%02d-%02d %02d:%02d:%02d",
                cred.lastAccess.wYear, cred.lastAccess.wMonth, cred.lastAccess.wDay,
                cred.lastAccess.wHour, cred.lastAccess.wMinute, cred.lastAccess.wSecond);
        } else {
            wcscpy_s(timestamp, L"N/A");
        }
        ListView_SetItemText(g_hListView, itemIndex, 3, timestamp);

        ListView_SetItemText(g_hListView, itemIndex, 4, cred.valid ? L"Valide" : L"Invalide");
        ListView_SetItemText(g_hListView, itemIndex, 5, const_cast<wchar_t*>(cred.notes.c_str()));
    }

    wchar_t buf[128];
    swprintf_s(buf, L"Parsing terminé : %zu credentials trouvées", g_creds.size());
    Status(buf);

    return 0;
}

void ExportTimeline() {
    if (g_creds.empty()) {
        MessageBoxW(nullptr, L"Aucune donnée à exporter\nParser le cache d'abord", L"Info", MB_ICONINFORMATION);
        return;
    }

    wchar_t path[MAX_PATH];
    OPENFILENAMEW ofn = { sizeof(ofn) };
    wcscpy_s(path, L"cached_creds_timeline.csv");
    ofn.lpstrFilter = L"CSV Files\0*.csv\0All Files\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;

    if (!GetSaveFileNameW(&ofn)) return;

    FILE* f = nullptr;
    _wfopen_s(&f, path, L"w,ccs=UTF-8");
    if (!f) {
        MessageBoxW(nullptr, L"Impossible de créer le fichier CSV", L"Erreur", MB_ICONERROR);
        return;
    }

    fwprintf(f, L"\uFEFF"); // BOM UTF-8
    fwprintf(f, L"Slot;Username;Domaine;DernierLogon;Valide;Notes\n");

    for (const auto& cred : g_creds) {
        wchar_t timestamp[128];
        if (cred.lastAccess.wYear != 0) {
            swprintf_s(timestamp, L"%04d-%02d-%02d %02d:%02d:%02d",
                cred.lastAccess.wYear, cred.lastAccess.wMonth, cred.lastAccess.wDay,
                cred.lastAccess.wHour, cred.lastAccess.wMinute, cred.lastAccess.wSecond);
        } else {
            wcscpy_s(timestamp, L"N/A");
        }

        fwprintf(f, L"NL$%d;\"%s\";\"%s\";\"%s\";%s;\"%s\"\n",
            cred.slot,
            cred.username.c_str(),
            cred.domain.c_str(),
            timestamp,
            cred.valid ? L"Valide" : L"Invalide",
            cred.notes.c_str());
    }

    fclose(f);

    wchar_t msg[512];
    swprintf_s(msg, L"Export timeline réussi :\n%s\n\n%zu credentials exportées", path, g_creds.size());
    MessageBoxW(nullptr, msg, L"CachedCredentialAnalyzer", MB_ICONINFORMATION);
    Logger::Log(msg);
}

void ShowStatistics() {
    if (g_creds.empty()) {
        MessageBoxW(nullptr, L"Aucune donnée\nParser le cache d'abord", L"Info", MB_ICONINFORMATION);
        return;
    }

    size_t valid = 0;
    size_t invalid = 0;
    std::vector<std::wstring> domains;

    for (const auto& cred : g_creds) {
        if (cred.valid) valid++; else invalid++;
        if (!cred.domain.empty() &&
            std::find(domains.begin(), domains.end(), cred.domain) == domains.end()) {
            domains.push_back(cred.domain);
        }
    }

    std::wstring domainList;
    for (const auto& d : domains) {
        domainList += d + L"\n";
    }

    wchar_t stats[1024];
    swprintf_s(stats,
        L"=== STATISTIQUES CACHE CREDENTIALS ===\n\n"
        L"Total slots : %zu\n"
        L"Credentials valides : %zu\n"
        L"Slots vides/corrompus : %zu\n\n"
        L"Domaines trouvés (%zu) :\n%s\n"
        L"NOTES FORENSICS :\n"
        L"- Timeline triée par dernier accès\n"
        L"- Comptes inconnus = possible intrusion\n"
        L"- Hashes DCC2 non exportés (forensics uniquement)",
        g_creds.size(), valid, invalid, domains.size(), domainList.c_str());

    MessageBoxW(nullptr, stats, L"Statistiques", MB_ICONINFORMATION);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            // Warning banner
            CreateWindowW(L"STATIC",
                L"AVERTISSEMENT : Outil forensics uniquement - PAS de cracking passwords",
                WS_CHILD | WS_VISIBLE | SS_CENTER,
                10, 10, 960, 25, hwnd, nullptr, g_hInst, nullptr);

            // ListView
            g_hListView = CreateWindowExW(0, WC_LISTVIEWW, nullptr,
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
                10, 45, 960, 480, hwnd, (HMENU)1, g_hInst, nullptr);

            ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

            LVCOLUMNW lvc = { 0 };
            lvc.mask = LVCF_TEXT | LVCF_WIDTH;

            lvc.cx = 80; lvc.pszText = const_cast<wchar_t*>(L"Slot");
            ListView_InsertColumn(g_hListView, 0, &lvc);
            lvc.cx = 200; lvc.pszText = const_cast<wchar_t*>(L"Username");
            ListView_InsertColumn(g_hListView, 1, &lvc);
            lvc.cx = 180; lvc.pszText = const_cast<wchar_t*>(L"Domaine");
            ListView_InsertColumn(g_hListView, 2, &lvc);
            lvc.cx = 160; lvc.pszText = const_cast<wchar_t*>(L"Dernier Logon");
            ListView_InsertColumn(g_hListView, 3, &lvc);
            lvc.cx = 80; lvc.pszText = const_cast<wchar_t*>(L"État");
            ListView_InsertColumn(g_hListView, 4, &lvc);
            lvc.cx = 260; lvc.pszText = const_cast<wchar_t*>(L"Notes");
            ListView_InsertColumn(g_hListView, 5, &lvc);

            // Boutons
            CreateWindowW(L"BUTTON", L"Parser Cache", WS_CHILD | WS_VISIBLE,
                10, 535, 140, 30, hwnd, (HMENU)100, g_hInst, nullptr);
            CreateWindowW(L"BUTTON", L"Exporter Timeline", WS_CHILD | WS_VISIBLE,
                160, 535, 140, 30, hwnd, (HMENU)101, g_hInst, nullptr);
            CreateWindowW(L"BUTTON", L"Statistiques", WS_CHILD | WS_VISIBLE,
                310, 535, 140, 30, hwnd, (HMENU)102, g_hInst, nullptr);

            // Status
            g_hStatus = CreateWindowW(L"STATIC", L"Prêt - CachedCredentialAnalyzer v1.0",
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                10, 575, 960, 20, hwnd, nullptr, g_hInst, nullptr);

            break;
        }

        case WM_COMMAND:
            switch (LOWORD(wp)) {
                case 100: // Parser
                    CreateThread(nullptr, 0, ParseCacheThread, nullptr, 0, nullptr);
                    break;
                case 101: // Export
                    ExportTimeline();
                    break;
                case 102: // Stats
                    ShowStatistics();
                    break;
            }
            break;

        case WM_DESTROY:
            PostQuitMessage(0);
            break;

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
    return 0;
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    g_hInst = hInstance;

    // Init log
    GetModuleFileNameW(nullptr, g_logPath, MAX_PATH);
    wchar_t* lastSlash = wcsrchr(g_logPath, L'\\');
    if (lastSlash) wcscpy_s(lastSlash + 1, MAX_PATH - (lastSlash - g_logPath + 1), L"CachedCredentialAnalyzer.log");
    Logger logger(g_logPath);

    // Init Common Controls
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    // Avertissement légal
    int response = MessageBoxW(nullptr,
        L"CachedCredentialAnalyzer - Outil Forensics\n\n"
        L"Cet outil extrait les métadonnées des cached credentials (DCC2)\n"
        L"pour analyse forensique uniquement.\n\n"
        L"AVERTISSEMENT :\n"
        L"- NE tente PAS de cracker les passwords\n"
        L"- Usage autorisé uniquement sur systèmes légitimes\n"
        L"- Privilèges SYSTEM requis\n\n"
        L"Continuer ?",
        L"Avertissement Légal", MB_ICONWARNING | MB_YESNO);

    if (response != IDYES) return 0;

    // Vérifier admin
    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    PSID AdministratorsGroup = nullptr;
    if (AllocateAndInitializeSid(&NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &AdministratorsGroup)) {
        CheckTokenMembership(nullptr, AdministratorsGroup, &isAdmin);
        FreeSid(AdministratorsGroup);
    }

    if (!isAdmin) {
        MessageBoxW(nullptr,
            L"ERREUR : Privilèges administrateur requis\n\n"
            L"Relancer avec \"Exécuter en tant qu'administrateur\"",
            L"CachedCredentialAnalyzer", MB_ICONERROR);
        return 1;
    }

    // Fenêtre
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"CachedCredentialAnalyzerClass";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowW(wc.lpszClassName,
        L"CachedCredentialAnalyzer - Parse Cached Domain Credentials (Forensics)",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1000, 660,
        nullptr, nullptr, hInstance, nullptr);

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
