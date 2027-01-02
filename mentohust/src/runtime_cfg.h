#ifndef HUSTMOON_RUNTIME_CFG_H
#define HUSTMOON_RUNTIME_CFG_H

#include <sys/types.h>

#define MH_VERSION_STR      "0.5.0"
#define MAX_ACCOUNTS        32
#define MAX_PROBE_TARGETS   12
#define ACCOUNT_STR_LEN     65
#define LABEL_STR_LEN       64
#define MAC_STR_LEN         20
#define SCHED_STR_LEN       24
#define ERR_MSG_LEN         256

/* Connectivity probe modes */
#define PROBE_MODE_AUTO     0
#define PROBE_MODE_HTTP204  1
#define PROBE_MODE_TCP      2
#define PROBE_MODE_ICMP     3
#define PROBE_MODE_OFF      4

/* Kick policies */
#define KICK_POLICY_SWITCH    0
#define KICK_POLICY_COOLDOWN  1
#define KICK_POLICY_RECONNECT 2

/* Account runtime status */
#define ACC_ST_IDLE         0
#define ACC_ST_ACTIVE       1
#define ACC_ST_COOLDOWN     2
#define ACC_ST_DISABLED     3
#define ACC_ST_OFF_SCHED    4

typedef struct {
	char id[32];
	char label[LABEL_STR_LEN];
	char username[ACCOUNT_STR_LEN];
	char password[ACCOUNT_STR_LEN];
	char mac[MAC_STR_LEN];
	char schedule[SCHED_STR_LEN];
	int mtu;
	int enabled;

	int status;
	int fail_count;
	int success_count;
	unsigned long long cooldown_until_ms;
	char last_error[ERR_MSG_LEN];
} MhAccount;

typedef struct {
	int loaded_from_file;
	int probe_mode;
	int probe_mode_explicit;
	char probe_targets_raw[512];
	unsigned probe_interval;
	unsigned probe_fail_threshold;
	int probe_bind_nic;

	int bypass_when_online;
	int backoff_enable;
	unsigned backoff_max;

	char sleep_window[SCHED_STR_LEN];
	char daily_reauth[16];

	int kick_policy;
	unsigned kick_cooldown;
	unsigned account_fail_threshold;
	unsigned account_cooldown;

	int soft_reset_enable;
	unsigned soft_reset_threshold;
	unsigned soft_reset_interval;

	int qos_failover_enable;
	unsigned qos_rtt_threshold_ms;
	unsigned qos_loss_threshold_pct;
	unsigned qos_trigger_count;
	int link_warn_enable;

	char hook_script[256];
	char net_helper[256];
	char state_file[256];
	char metrics_file[256];
	char switch_cmd_file[256];
	char original_mac[MAC_STR_LEN];

	MhAccount accounts[MAX_ACCOUNTS];
	int account_count;
	int active_index;
} MhRuntimeConfig;

extern MhRuntimeConfig g_rt;

void rt_init_defaults(void);
int rt_load_config(const char *path);
void rt_copy_str(char *dst, size_t dst_sz, const char *src);
void rt_trim(char *s);
int rt_validate_nic(const char *name);
int rt_validate_mac(const char *mac);
const char *rt_probe_mode_name(int mode);

unsigned long long rt_mono_ms(void);
int rt_clock_valid(void);
int rt_in_time_window(const char *win);
int rt_in_sleep_window(void);
int rt_check_daily_reauth(void);

#endif
