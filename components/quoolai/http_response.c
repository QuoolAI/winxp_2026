#include "http_response.h"
#include <string.h>
#define MAX_BODY 32768u

static int equal(const char *a, size_t count, const char *b)
{
    size_t i;
    if (strlen(b) != count) return 0;
    for (i=0;i<count;++i) {
        char c=a[i];
        if (c>='A' && c<='Z') c=(char)(c-'A'+'a');
        if (c!=b[i]) return 0;
    }
    return 1;
}

static int number(const char *p, const char *end, unsigned base, size_t *value)
{
    unsigned digit;
    *value=0;
    if (p==end) return 0;
    for (;p<end;++p) {
        if (*p>='0' && *p<='9') digit=(unsigned)(*p-'0');
        else if (*p>='a' && *p<='f') digit=(unsigned)(*p-'a'+10);
        else if (*p>='A' && *p<='F') digit=(unsigned)(*p-'A'+10);
        else return 0;
        if (digit>=base || *value>(MAX_BODY-digit)/base) return 0;
        *value=*value*base+digit;
    }
    return 1;
}

static int chunks(const char *p, const char *end, XP25_BUF *body)
{
    const char *line, *extension;
    size_t count, total=0;
    while (p<end) {
        line=strstr(p,"\r\n");
        if (!line) return QHTTP_MORE;
        extension=memchr(p,';',(size_t)(line-p));
        if (!number(p,extension ? extension : line,16,&count) || count>MAX_BODY-total) return QHTTP_BAD;
        p=line+2;
        if (!count) {
            /* A bounded trailer block is discarded. */
            while ((line=strstr(p,"\r\n"))!=NULL) {
                if (line==p) return line+2==end ? QHTTP_COMPLETE : QHTTP_BAD;
                if (!memchr(p,':',(size_t)(line-p))) return QHTTP_BAD;
                p=line+2;
            }
            return QHTTP_MORE;
        }
        if ((size_t)(end-p)<count+2) return QHTTP_MORE;
        if (p[count]!='\r' || p[count+1]!='\n') return QHTTP_BAD;
        if (body && !xp25_buf_append(body,p,count)) return QHTTP_BAD;
        total+=count;
        p+=count+2;
    }
    return QHTTP_MORE;
}

int qua_http_entity(const XP25_BUF *wire, int clean_eof, XP25_BUF *body)
{
    const char *ptr=wire->data, *end, *headers, *line, *colon, *value, *trim;
    size_t length=0, got;
    int sized=0, chunked=0, status;
    if (!ptr || !wire->len) return QHTTP_MORE;
    if (memchr(ptr,0,wire->len)) return QHTTP_BAD;
    end=ptr+wire->len;
    headers=strstr(ptr,"\r\n\r\n");
    if (!headers) return wire->len>8192 || clean_eof ? QHTTP_BAD : QHTTP_MORE;
    line=strstr(ptr,"\r\n");
    if (headers-ptr>8192 || line-ptr<12 || strncmp(ptr,"HTTP/1.",7) ||
        (ptr[7]!='1' && ptr[7]!='0') || ptr[8]!=' ' || (line>ptr+12 && ptr[12]!=' ')) return QHTTP_BAD;
    if (strncmp(ptr+9,"200",3)) return QHTTP_REJECTED;
    while (line<headers) {
        ptr=line+2;
        line=strstr(ptr,"\r\n");
        colon=memchr(ptr,':',(size_t)(line-ptr));
        if (!colon || colon==ptr || *ptr==' ' || *ptr=='\t') return QHTTP_BAD;
        value=colon+1; trim=line;
        while (value<trim && (*value==' ' || *value=='\t')) ++value;
        while (value<trim && (trim[-1]==' ' || trim[-1]=='\t')) --trim;
        if (equal(ptr,(size_t)(colon-ptr),"content-length")) {
            if (sized || chunked || !number(value,trim,10,&length)) return QHTTP_BAD;
            sized=1;
        } else if (equal(ptr,(size_t)(colon-ptr),"transfer-encoding")) {
            if (sized || chunked || !equal(value,(size_t)(trim-value),"chunked")) return QHTTP_BAD;
            chunked=1;
        }
    }
    ptr=headers+4; got=(size_t)(end-ptr);
    if (chunked) {
        status=chunks(ptr,end,NULL);
        if (status==QHTTP_COMPLETE) return chunks(ptr,end,body);
        return clean_eof && status==QHTTP_MORE ? QHTTP_BAD : status;
    }
    if (got>MAX_BODY || (sized && got>length)) return QHTTP_BAD;
    if (sized && got<length) return clean_eof ? QHTTP_BAD : QHTTP_MORE;
    if (!sized && !clean_eof) return QHTTP_MORE;
    return xp25_buf_append(body,ptr,got) ? QHTTP_COMPLETE : QHTTP_BAD;
}
