/* Independent HTTPS transport for NT 5.1, using the pinned Mbed TLS build.
   The CA bundle beside the installed executable is read only by this client. */
#include <winsock2.h>
#include "quoolai.h"
#include "../xp25-agent/runtime/xp25_base.h"
#include <wincrypt.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>
#include "http_response.h"
#include <string.h>
#include <stdio.h>

int mbedtls_hardware_poll(void *unused, unsigned char *buf, size_t len, size_t *used)
{
    HCRYPTPROV provider;
    BOOL ok;
    (void)unused;
    *used = 0;
    if (!CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
        return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    ok = CryptGenRandom(provider, (DWORD)len, buf);
    CryptReleaseContext(provider, 0);
    if (ok) *used = len;
    return ok ? 0 : MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
}

static BOOL roots(mbedtls_x509_crt *trust)
{
    WCHAR path[MAX_PATH], *slash;
    HANDLE file;
    DWORD size, bytes;
    unsigned char *buf;
    BOOL ok = FALSE;
    DWORD length = GetModuleFileNameW(NULL, path, ARRAYSIZE(path));
    if (!length || length >= ARRAYSIZE(path) || !(slash = wcsrchr(path, '\\')) ||
        slash - path + 18 >= MAX_PATH) return FALSE;
    lstrcpyW(slash + 1, L"QuoolAI-roots.pem");
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    size = GetFileSize(file, NULL);
    if (size && size <= 1024 * 1024) {
        buf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size + 1);
        if (buf) {
            ok = ReadFile(file, buf, size, &bytes, NULL) && bytes == size &&
                mbedtls_x509_crt_parse(trust, buf, size + 1) >= 0 && trust->raw.p != NULL;
            HeapFree(GetProcessHeap(), 0, buf);
        }
    }
    CloseHandle(file);
    return ok;
}

static BOOL pending(const QuaRequest *job)
{
    return !job->cancelled && GetTickCount() - job->started < QUA_REQUEST_MS;
}

static BOOL retry(int result)
{
    if (result != MBEDTLS_ERR_SSL_WANT_READ && result != MBEDTLS_ERR_SSL_WANT_WRITE) return FALSE;
    Sleep(12);
    return TRUE;
}

BOOL qua_https(QuaRequest *job, const WCHAR *host, unsigned port, const WCHAR *path,
               const WCHAR *authorization, const XP25_BUF *body, XP25_BUF *response)
{
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config config;
    mbedtls_x509_crt trust;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context rng;
    mbedtls_net_context net;
    XP25_BUF send, wire;
    unsigned char chunk[2048];
    char name[256], url[460], key[320], service[8];
    size_t sent = 0;
    int result;
    BOOL ok = FALSE;
    int state = QHTTP_MORE;
    mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&config); mbedtls_x509_crt_init(&trust);
    mbedtls_entropy_init(&entropy); mbedtls_ctr_drbg_init(&rng); mbedtls_net_init(&net);
    xp25_buf_init(&send); xp25_buf_init(&wire);
    if (!WideCharToMultiByte(CP_UTF8, 0, host, -1, name, sizeof name, NULL, NULL) ||
        !WideCharToMultiByte(CP_UTF8, 0, path, -1, url, sizeof url, NULL, NULL) ||
        !WideCharToMultiByte(CP_UTF8, 0, authorization, -1, key, sizeof key, NULL, NULL)) goto done;
    sprintf(service, "%u", port);
    xp25_buf_puts(&send, "POST "); xp25_buf_puts(&send, url);
    xp25_buf_puts(&send, " HTTP/1.0\r\nHost: "); xp25_buf_puts(&send, name);
    xp25_buf_putc(&send, ':'); xp25_buf_puts(&send, service);
    xp25_buf_puts(&send, "\r\nConnection: close\r\nContent-Type: application/json\r\nAccept-Encoding: identity\r\n");
    if (*key) { xp25_buf_puts(&send, key); xp25_buf_puts(&send, "\r\n"); }
    xp25_buf_puts(&send, "Content-Length: "); xp25_buf_u64(&send, body->len);
    xp25_buf_puts(&send, "\r\n\r\n"); xp25_buf_append(&send, body->data, body->len);
    if (!roots(&trust)) {
        job->status = L"Unable to load trusted roots beside QuoolAI.exe.";
        goto done;
    }
    job->status = L"TLS engine initialization failed.";
    if (!xp25_buf_ok(&send) || psa_crypto_init() != PSA_SUCCESS ||
        mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &entropy, NULL, 0) ||
        mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT)) goto done;
    mbedtls_ssl_conf_authmode(&config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&config, &trust, NULL);
    mbedtls_ssl_conf_rng(&config, mbedtls_ctr_drbg_random, &rng);
    job->status = L"Could not connect to the HTTPS model host.";
    if (mbedtls_ssl_setup(&ssl, &config) || mbedtls_ssl_set_hostname(&ssl, name) ||
        !pending(job) || mbedtls_net_connect(&net, name, service, MBEDTLS_NET_PROTO_TCP) ||
        mbedtls_net_set_nonblock(&net)) goto done;
    mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, NULL);
    do {
        if (!pending(job)) goto done;
        result = mbedtls_ssl_handshake(&ssl);
    } while (retry(result));
    if (result || mbedtls_ssl_get_verify_result(&ssl)) {
        job->status = L"TLS authentication failed. Check the certificate, clock, and trusted roots.";
        goto done;
    }
    job->status = L"The HTTPS model returned an incomplete or unsupported response.";
    while (sent < send.len && pending(job)) {
        result = mbedtls_ssl_write(&ssl, (const unsigned char *)send.data + sent, send.len - sent);
        if (retry(result)) continue;
        if (result <= 0) goto done;
        sent += result;
    }
    while (pending(job) && state == QHTTP_MORE) {
        result = mbedtls_ssl_read(&ssl, chunk, sizeof chunk);
        if (retry(result)) continue;
        if (result <= 0) {
            if (result == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
                state = qua_http_entity(&wire,TRUE,response);
            break;
        }
        if (wire.len + result > 40960 || !xp25_buf_append(&wire,(char *)chunk,result)) break;
        state = qua_http_entity(&wire,FALSE,response);
    }
    ok = state == QHTTP_COMPLETE;
    if (state == QHTTP_REJECTED) job->status = L"AI service rejected the request. Check the endpoint, model and API key.";
done:
    if (send.data) SecureZeroMemory(send.data, send.cap);
    SecureZeroMemory(key, sizeof key);
    xp25_buf_free(&send); xp25_buf_free(&wire);
    mbedtls_net_free(&net); mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&config);
    mbedtls_x509_crt_free(&trust); mbedtls_ctr_drbg_free(&rng); mbedtls_entropy_free(&entropy);
    return ok;
}
