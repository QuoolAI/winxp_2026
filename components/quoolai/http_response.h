#ifndef QUOOL_HTTP_RESPONSE_H
#define QUOOL_HTTP_RESPONSE_H
#include "../xp25-agent/runtime/xp25_base.h"
enum { QHTTP_MORE, QHTTP_COMPLETE, QHTTP_BAD, QHTTP_REJECTED };
int qua_http_entity(const XP25_BUF *wire, int clean_eof, XP25_BUF *body);
#endif
