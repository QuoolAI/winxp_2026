#include "quoolai.h"
#include "../xp25-agent/runtime/xp25_base.h"
#include <shlobj.h>
#include <wincred.h>
#include <winhttp.h>
#include <string.h>

#define QUA_CREDENTIAL L"XP25/QuoolAI/"
#define QUA_DEFAULT_URL L"https://api.openai.com/v1/chat/completions"
#define QUA_DEFAULT_MODEL L"gpt-4.1-mini"
#define QUA_RESPONSE_LIMIT 32768
#define QUA_TLS12 0x00000800

static BOOL settings_path(WCHAR path[MAX_PATH], BOOL create)
{
    unsigned length;
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, SHGFP_TYPE_CURRENT, path)))
        return FALSE;
    length = lstrlenW(path);
    if (length + 30 >= MAX_PATH) return FALSE;
    lstrcatW(path, L"\\QuoolAI");
    if (create && !CreateDirectoryW(path, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
        return FALSE;
    lstrcatW(path, L"\\settings.ini");
    return TRUE;
}

void qua_settings_load(QuaSettings *settings)
{
    WCHAR path[MAX_PATH];
    ZeroMemory(settings, sizeof *settings);
    lstrcpyW(settings->endpoint, QUA_DEFAULT_URL);
    lstrcpyW(settings->model, QUA_DEFAULT_MODEL);
    if (!settings_path(path, FALSE)) return;
    GetPrivateProfileStringW(L"AI", L"Endpoint", QUA_DEFAULT_URL, settings->endpoint,
                             ARRAYSIZE(settings->endpoint), path);
    GetPrivateProfileStringW(L"AI", L"Model", QUA_DEFAULT_MODEL, settings->model,
                             ARRAYSIZE(settings->model), path);
    GetPrivateProfileStringW(L"Compatibility", L"OriginalHelp", L"", settings->native_help,
                             ARRAYSIZE(settings->native_help), path);
    settings->enabled = GetPrivateProfileIntW(L"AI", L"Enabled", 0, path) == 1;
}

static BOOL endpoint_parts(const WCHAR *url, URL_COMPONENTS *parts,
                           WCHAR *host, DWORD host_size, WCHAR *path, DWORD path_size)
{
    const WCHAR *p;
    for (p = url; *p; ++p)
        if (*p < 33 || *p > 126 || *p == L'#' || *p == L'?' || *p == L'@' || *p == L'\\')
            return FALSE;
    ZeroMemory(parts, sizeof *parts);
    parts->dwStructSize = sizeof *parts;
    parts->lpszHostName = host;
    parts->dwHostNameLength = host_size;
    parts->lpszUrlPath = path;
    parts->dwUrlPathLength = path_size;
    return WinHttpCrackUrl(url, 0, 0, parts) && parts->dwHostNameLength &&
        parts->dwUrlPathLength && path[0] == L'/' &&
        (parts->nScheme == INTERNET_SCHEME_HTTP || parts->nScheme == INTERNET_SCHEME_HTTPS);
}

static BOOL valid_key(const WCHAR *key, DWORD length)
{
    DWORD i;
    if (!length || length >= 250) return FALSE;
    for (i = 0; i < length; ++i)
        if (key[i] <= 32 || key[i] >= 127) return FALSE;
    return TRUE;
}

static void credential_name(WCHAR destination[460], const WCHAR *endpoint)
{
    lstrcpyW(destination, QUA_CREDENTIAL);
    lstrcatW(destination, endpoint);
}

static BOOL update_key(const WCHAR *endpoint, const WCHAR *key, BOOL clear)
{
    CREDENTIALW credential;
    WCHAR name[460];
    DWORD length = lstrlenW(key);
    if (!length && !clear) return TRUE;
    credential_name(name, endpoint);
    if (!length) return CredDeleteW(name, CRED_TYPE_GENERIC, 0) ||
        GetLastError() == ERROR_NOT_FOUND;
    if (!valid_key(key, length)) return FALSE;
    ZeroMemory(&credential, sizeof credential);
    credential.Type = CRED_TYPE_GENERIC;
    credential.TargetName = name;
    credential.CredentialBlobSize = length * sizeof *key;
    credential.CredentialBlob = (BYTE *)key;
    credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
    return CredWriteW(&credential, 0);
}

BOOL qua_settings_save(const QuaSettings *settings, const WCHAR *key, BOOL clear_key)
{
    WCHAR path[MAX_PATH], temp[MAX_PATH], host[256], request[430];
    URL_COMPONENTS parts;
    BOOL ok;
    if (!settings->model[0] || !endpoint_parts(settings->endpoint, &parts, host, ARRAYSIZE(host),
                                               request, ARRAYSIZE(request)) ||
        (key[0] && parts.nScheme != INTERNET_SCHEME_HTTPS) ||
        !settings_path(path, TRUE) || lstrlenW(path) + 5 >= MAX_PATH) return FALSE;
    lstrcpyW(temp, path);
    lstrcatW(temp, L".tmp");
    DeleteFileW(temp);
    ok = WritePrivateProfileStringW(L"AI", L"Endpoint", settings->endpoint, temp) &&
         WritePrivateProfileStringW(L"AI", L"Model", settings->model, temp) &&
         WritePrivateProfileStringW(L"AI", L"Enabled", settings->enabled ? L"1" : L"0", temp) &&
         WritePrivateProfileStringW(L"Compatibility", L"OriginalHelp", settings->native_help, temp) &&
         update_key(settings->endpoint, key, clear_key) &&
         MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!ok) DeleteFileW(temp);
    return ok;
}

static void message(XP25_JW *writer, const char *role, const char *content)
{
    xp25_jw_obj(writer);
    xp25_jw_key(writer, "role"); xp25_jw_str(writer, role);
    xp25_jw_key(writer, "content"); xp25_jw_str(writer, content);
    xp25_jw_end(writer);
}

static BOOL build_body(const QuaRequest *request, XP25_BUF *body)
{
    static const char instructions[] =
        "You write QuoolAI help for the Windows XP25 interface. Give 50-150 words in plain text. "
        "Describe what it is, what it does, and when it makes sense to change it. "
        "Give troubleshooting only when relevant. Use the offline reference when supplied. "
        "Distinguish inference from verified behavior. If the setting cannot be identified, say so. "
        "Stay within the selected interface help topic, including on follow-up questions. Do not invent XP25 capabilities or suggest commands that change security policy.";
    char prompt[1500], model[401], question[965];
    XP25_JW writer;
    if (!qua_prompt(&request->context, request->mode, prompt, sizeof prompt) ||
        !WideCharToMultiByte(CP_UTF8, 0, request->settings.model, -1, model, sizeof model, NULL, NULL))
        return FALSE;
    xp25_jw_init(&writer, body);
    xp25_jw_obj(&writer);
    xp25_jw_key(&writer, "model"); xp25_jw_str(&writer, model);
    xp25_jw_key(&writer, "messages"); xp25_jw_arr(&writer);
    message(&writer, "system", instructions);
    message(&writer, "user", prompt);
    if (request->question[0]) {
        if (!WideCharToMultiByte(CP_UTF8,0,request->question,-1,question,sizeof question,NULL,NULL))
            return FALSE;
        message(&writer, "user", question);
    }
    xp25_jw_end(&writer);
    xp25_jw_key(&writer, "max_tokens"); xp25_jw_u64(&writer, 450);
    xp25_jw_end(&writer);
    return xp25_jw_ok(&writer);
}

static BOOL auth_header(const WCHAR *endpoint, WCHAR header[300])
{
    static const WCHAR bearer[] = L"Authorization: Bearer ";
    PCREDENTIALW credential;
    WCHAR name[460];
    header[0] = 0;
    DWORD count;
    BOOL ok = FALSE;
    credential_name(name, endpoint);
    if (!CredReadW(name, CRED_TYPE_GENERIC, 0, &credential))
        return GetLastError() == ERROR_NOT_FOUND;
    count = credential->CredentialBlobSize / sizeof(WCHAR);
    if (credential->CredentialBlobSize % sizeof(WCHAR) == 0 &&
        valid_key((WCHAR *)credential->CredentialBlob, count)) {
        lstrcpyW(header, bearer);
        CopyMemory(header + ARRAYSIZE(bearer) - 1, credential->CredentialBlob, count * sizeof(WCHAR));
        header[ARRAYSIZE(bearer) - 1 + count] = 0;
        ok = TRUE;
    }
    SecureZeroMemory(credential->CredentialBlob, credential->CredentialBlobSize);
    CredFree(credential);
    return ok;
}

static BOOL pending(QuaRequest *job)
{
    return !InterlockedCompareExchange(&job->cancelled, 0, 0) && GetTickCount() - job->started < QUA_REQUEST_MS;
}

static BOOL extract_text(QuaRequest *job, const XP25_BUF *response)
{
    XP25_JDOC doc;
    const XP25_JNODE *choice, *msg;
    const char *text;
    BOOL ok;
    if (!xp25_json_parse(&doc, response->data, response->len)) return FALSE;
    choice = xp25_json_at(xp25_json_get(doc.root, "choices"), 0);
    msg = xp25_json_get(choice, "message");
    text = xp25_json_string(msg, "content");
    ok = text && text[0] &&
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, job->text, ARRAYSIZE(job->text));
    xp25_json_free(&doc);
    return ok;
}

DWORD WINAPI qua_generate(void *data)
{
    QuaRequest *job = data;
    HINTERNET session = NULL, connect = NULL, request = NULL;
    DWORD policy = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES, protocol = QUA_TLS12;
    DWORD status, bytes = sizeof status, read;
    WCHAR host[256], path[430];
    char chunk[2048];
    WCHAR authorization[300] = {0};
    URL_COMPONENTS parts;
    XP25_BUF body, response;
    xp25_buf_init(&body);
    xp25_buf_init(&response);
    job->status = L"AI service unavailable. Offline help is shown.";
    if (!endpoint_parts(job->settings.endpoint, &parts, host, ARRAYSIZE(host), path, ARRAYSIZE(path)) ||
        !build_body(job, &body) || !pending(job)) goto done;
    if (parts.nScheme == INTERNET_SCHEME_HTTPS && !auth_header(job->settings.endpoint, authorization)) goto done;
#ifdef QUOOL_MBEDTLS
    if (parts.nScheme == INTERNET_SCHEME_HTTPS) {
        extern BOOL qua_https(QuaRequest *, const WCHAR *, unsigned, const WCHAR *, const WCHAR *, const XP25_BUF *, XP25_BUF *);
        if (qua_https(job, host, parts.nPort, path, authorization, &body, &response) &&
            extract_text(job, &response)) job->status = NULL;
        goto done;
    }
#endif
    session = WinHttpOpen(L"QuoolAI/1", WINHTTP_ACCESS_TYPE_NO_PROXY,
                          WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session || !WinHttpSetTimeouts(session, 3500, 3500, 3500, 32000)) goto done;
    if (parts.nScheme == INTERNET_SCHEME_HTTPS &&
        !WinHttpSetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocol, sizeof protocol)) {
        job->status = L"This Windows installation cannot negotiate the required TLS. Offline help is shown.";
        goto done;
    }
    connect = WinHttpConnect(session, host, parts.nPort, 0);
    if (!connect) goto done;
    request = WinHttpOpenRequest(connect, L"POST", path, NULL, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, parts.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0);
    if (!request || !WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &policy, sizeof policy))
        goto done;
    if (*authorization && !WinHttpAddRequestHeaders(request, authorization, -1, WINHTTP_ADDREQ_FLAG_ADD)) goto done;
    if (!pending(job) || !WinHttpSendRequest(request, L"Content-Type: application/json\r\n",
            -1, body.data, (DWORD)body.len, (DWORD)body.len, 0) || !pending(job) ||
        !WinHttpReceiveResponse(request, NULL)) goto done;
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &bytes, WINHTTP_NO_HEADER_INDEX) ||
        status != 200) {
        job->status = L"AI service rejected the request. Check the endpoint, model and API key.";
        goto done;
    }
    while (pending(job)) {
        if (!WinHttpReadData(request, chunk, sizeof chunk, &read)) goto done;
        if (!read) {
            if (extract_text(job, &response)) job->status = NULL;
            break;
        }
        if (response.len + read > QUA_RESPONSE_LIMIT || !xp25_buf_append(&response, chunk, read))
            goto done;
    }
done:
    SecureZeroMemory(authorization, sizeof authorization);
    if (request) WinHttpCloseHandle(request);
    if (connect) WinHttpCloseHandle(connect);
    if (session) WinHttpCloseHandle(session);
    xp25_buf_free(&body);
    xp25_buf_free(&response);
    return 0;
}
