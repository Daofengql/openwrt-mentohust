#ifndef HUSTMOON_ACCOUNT_POOL_H
#define HUSTMOON_ACCOUNT_POOL_H

void acc_ensure_pool(void);
int acc_apply(int idx, int allow_mac_change, unsigned *switch_counter);
int acc_pick_next(int exclude_idx);
int acc_needs_schedule_rotation(void);
int acc_check_schedule_rotation(unsigned *switch_counter);
int acc_handle_manual_switch(unsigned *switch_counter);
void acc_clear_cooldowns(void);

#endif
