#include "mylog.h"
#include <stdarg.h>
#include <stdio.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

static int g_syslog_opened = 0;

void mh_log_init(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	setvbuf(stderr, NULL, _IOLBF, 0);
	if (!g_syslog_opened) {
		openlog("mentohust", LOG_PID | LOG_NDELAY, LOG_DAEMON);
		g_syslog_opened = 1;
	}
}

void mh_log_close(void)
{
	if (g_syslog_opened) {
		closelog();
		g_syslog_opened = 0;
	}
}

void mh_log(int level, const char *fmt, ...)
{
	char msg[1024];
	char tbuf[32];
	time_t now;
	struct tm tm_now;
	va_list ap;
	const char *tag = "INFO";
	int sys_prio = LOG_INFO;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	switch (level) {
	case MH_LOG_ERR:
		tag = "ERR";
		sys_prio = LOG_ERR;
		break;
	case MH_LOG_WARN:
		tag = "WARN";
		sys_prio = LOG_WARNING;
		break;
	case MH_LOG_DEBUG:
		tag = "DEBUG";
		sys_prio = LOG_DEBUG;
		break;
	case MH_LOG_INFO:
	default:
		tag = "INFO";
		sys_prio = LOG_INFO;
		break;
	}

	if (isatty(STDOUT_FILENO) || !g_syslog_opened) {
		now = time(NULL);
		if (localtime_r(&now, &tm_now) != NULL)
			strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", &tm_now);
		else
			snprintf(tbuf, sizeof(tbuf), "0000-00-00 00:00:00");

		printf("[%s] [%s] %s\n", tbuf, tag, msg);
		fflush(stdout);
	}

	if (g_syslog_opened)
		syslog(sys_prio, "%s", msg);
}
