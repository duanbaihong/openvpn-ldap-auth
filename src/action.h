/**
 * action.h
 * vim: tabstop=2 softtabstop=2 shiftwidth=2 expandtab
 * Copyright (C) 2009 Emmanuel Bretelle <chantra@debuntu.org>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 *
 */
#include "list.h"
#include "debug.h"
#include <pthread.h>
#include <stdbool.h>

#ifndef __ACTION_H__
#define __ACTION_H__

enum ldap_auth_action {
  LDAP_AUTH_ACTION_UNKNOWN = 0,
  LDAP_AUTH_ACTION_AUTH,
  LDAP_AUTH_ACTION_QUIT
};

typedef struct action{
  enum ldap_auth_action type;
  void *context;
  void *client_context; /*this should not be freed, openvpn plugin call will take care of it */
  void (*context_free_func)( void *data );
} action_t;

extern pthread_mutex_t action_mutex;
extern pthread_cond_t action_cond;
extern pthread_attr_t action_thread_attr;

extern action_t *action_new( void );
extern void action_free( void *action );
/* 入队成功返回 true;队列满时返回 false,action 所有权仍归调用者,由其负责释放 */
extern bool action_push(list_t *list, action_t *action);
extern action_t *action_pop(list_t *l);

#endif /* __ACTION_H__ */
