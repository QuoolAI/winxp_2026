#include "../components/quoolai/http_response.h"
#include <assert.h>
#include <string.h>
static void test(const char *raw, int eof, int status, const char *text)
{
    XP25_BUF wire,body;
    xp25_buf_init(&wire); xp25_buf_init(&body);
    xp25_buf_puts(&wire,raw);
    assert(qua_http_entity(&wire,eof,&body)==status);
    if (text) assert(body.len==strlen(text) && !strcmp(body.data,text));
    else assert(!body.len);
    xp25_buf_free(&wire); xp25_buf_free(&body);
}
int main(void)
{
    test("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",0,QHTTP_COMPLETE,"ok");
    test("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\no\r\n1;one=1\r\nk\r\n0\r\nX-A: B\r\n\r\n",0,QHTTP_COMPLETE,"ok");
    test("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\no",0,QHTTP_MORE,0);
    test("HTTP/1.0 200 OK\r\ncontent-length: 3\r\n\r\nok",1,QHTTP_BAD,0);
    test("HTTP/1.1 200 OK\r\ncontent-length: 4\r\ntransfer-encoding: chunked\r\n\r\n",0,QHTTP_BAD,0);
    test("HTTP/1.1 200 OK\r\ncontent-length: 9999999999999\r\n\r\n",0,QHTTP_BAD,0);
    test("HTTP/1.1 302 Found\r\n\r\n",1,QHTTP_REJECTED,0);
    test("HTTP/1.0 200 OK\r\n\r\nok",0,QHTTP_MORE,0);
    test("HTTP/1.0 200 OK\r\n\r\nok",1,QHTTP_COMPLETE,"ok");
    return 0;
}
