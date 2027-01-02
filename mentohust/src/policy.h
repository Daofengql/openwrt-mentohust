#ifndef HUSTMOON_POLICY_H
#define HUSTMOON_POLICY_H

#define ERR_CLS_NONE        0
#define ERR_CLS_OTHER       1
#define ERR_CLS_KICKED      2
#define ERR_CLS_AUTH_CRED   3
#define ERR_CLS_BALANCE     4
#define ERR_CLS_MAC_BIND    5
#define ERR_CLS_OFF_HOURS   6
#define ERR_CLS_LOCKED      7

int policy_classify_msg(const char *utf8_msg);
const char *policy_error_class_name(int cls);
void policy_record_server_msg(const char *msg, int is_billing);

void policy_reset_backoff(void);
unsigned policy_next_backoff_wait(unsigned base_wait);

void policy_publish_state(int cur_state);
void policy_on_auth_success(void);
void policy_on_bypass_enter(void);
void policy_on_sleep_enter(void);
void policy_on_wake(void);
void policy_on_offline(const char *reason);
int policy_on_kicked(void);
int policy_on_auth_fail(void);
int policy_on_qos_degraded(void);
void policy_on_link_warning(const char *warning);
int policy_check_schedule_rotation(void);
int policy_handle_manual_switch(void);

int policy_should_soft_reset(int timeout_rounds);
int policy_try_soft_reset(void);

#endif
