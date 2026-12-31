#ifndef HUSTMOON_MYLOG_H
#define HUSTMOON_MYLOG_H

#define MH_LOG_ERR   0
#define MH_LOG_WARN  1
#define MH_LOG_INFO  2
#define MH_LOG_DEBUG 3

void mh_log_init(void);
void mh_log_close(void);
void mh_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

#endif
