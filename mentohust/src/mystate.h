/*
* Copyright (C) 2009, HustMoon Studio
*
* 文件名称：mystate.h
* 摘	要：改变认证状态
* 作	者：HustMoon@BYHH
*/
#ifndef HUSTMOON_MYSTATE_H
#define HUSTMOON_MYSTATE_H

#define ID_DISCONNECT		0	/* 断开状态 */
#define ID_START			1	/* 寻找服务器 */
#define ID_IDENTITY			2	/* 发送用户名 */
#define ID_CHALLENGE		3	/* 发送密码 */
#define ID_ECHO				4	/* 发送心跳包 */
#define ID_DHCP				5	/* 更新IP */
#define ID_WAITECHO			6	/* 等待心跳包 */

int switchState(int type);	/* 改变状态 */
int restart(void);	/* 重启认证 */
int mystate_next_timeout_ms(void);	/* 获取距离下次定时事件的毫秒数 */
int mystate_on_timer(void);	/* 定时事件回调 */

#endif
