#include "utils.h"
#include "queue.h"
#include "debug.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "debug.h"

// #include <pthread.h>

// pthread_mutex_t queue_mutex;
ConnQueue *ConnVpnQueue_r = NULL;
/* 连接队列专用锁:openvpn 主线程(入队/出队)与 iptables monitor 线程(遍历)并发访问 */
pthread_mutex_t queue_mutex = PTHREAD_MUTEX_INITIALIZER;
//释放vpndata内存空间
bool FreeConnVPNDataMem(VpnData *vpndata)
{
    check_and_free(vpndata->ip);
    check_and_free(vpndata->username);
    for(int i=0;i<vpndata->group_len;i++){
        check_and_free(vpndata->groups[i].groupname);
        check_and_free(vpndata->groups[i].description);
        check_and_free(vpndata->groups[i].rate_limit);
    }
    vpndata->group_len=0;
    check_and_free(vpndata->groups);
    check_and_free(vpndata);
    return true;
}
//初始化队列
bool InitConnVpnQueue(ConnQueue **CQ){
    (*CQ)=malloc(sizeof(ConnQueue));
    if(NULL==*CQ) return false;
    ConnNode *pConnNode=(ConnNode *)malloc(sizeof(ConnNode));
    if(NULL==pConnNode) return false;
    (*CQ)->front=(*CQ)->rear=pConnNode;
    (*CQ)->front->next=NULL;
    (*CQ)->len=0;
    return true;
}
// 销毁队列
bool DestroyVpnQueue(ConnQueue *CQ){
    if(!CQ) return false;
    pthread_mutex_lock(&queue_mutex);
    ConnNode *t=CQ->front->next;
    CQ->len=0;
    while(t){
        FreeConnVPNDataMem(t->data);
        check_and_free(t);
        t=t->next;
    }
    check_and_free(CQ->front);
    check_and_free(CQ);
    pthread_mutex_unlock(&queue_mutex);
    return true;
}
//判断队列里是否存在
bool ExistVpnQueue(ConnQueue *CQ,VpnData *value){
    if(!CQ->front) return false;
    ConnNode *t=CQ->front->next;
    while(t)
    {
        // 以IP作为唯一标识
        if(!strcmp(t->data->ip,value->ip) /* && !strcmp(t->data->username,username) */ )
            return true;
        else
            t=t->next;
    }
    return false;
}
//加入到队列尾
bool JoinVpnQueue(ConnQueue *CQ,VpnData *value){
    pthread_mutex_lock(&queue_mutex);
    if (ExistVpnQueue(CQ,value))
    {
        LOGWARNING("already have ip value [%s].not add queue.",value->ip);
        FreeConnVPNDataMem(value);
        pthread_mutex_unlock(&queue_mutex);
        return false;
    }
    ConnNode *p = (ConnNode *)malloc(sizeof(ConnNode));
    if(NULL==p){
        FreeConnVPNDataMem(value);
        pthread_mutex_unlock(&queue_mutex);
        return false;
    }
    p->data=value;
    p->next=NULL;
    CQ->rear->next=p;
    CQ->rear=p;
    CQ->len++;
    pthread_mutex_unlock(&queue_mutex);
    return true;
}
//加入到队列前
bool JoinBeforeVpnQueue(ConnQueue *CQ,VpnData *value){
    pthread_mutex_lock(&queue_mutex);
    if (ExistVpnQueue(CQ,value))
    {
        LOGWARNING("already have ip value [%s].",value->ip);
        /* 拒绝入队时 value 所有权仍归调用者,但本函数历史调用方均未释放,
         * 为防泄漏在此统一释放 */
        FreeConnVPNDataMem(value);
        pthread_mutex_unlock(&queue_mutex);
        return false;
    }
    ConnNode *p = (ConnNode *)malloc(sizeof(ConnNode));
    if(NULL==p){
        FreeConnVPNDataMem(value);
        pthread_mutex_unlock(&queue_mutex);
        return false;
    }
    p->data=value;
    p->next=CQ->front->next;
    CQ->front->next=p;
    CQ->len++;
    pthread_mutex_unlock(&queue_mutex);
    return true;
}
//更新队列
bool UpdateOrJoinVpnQueue(ConnQueue *CQ,VpnData *value){
    pthread_mutex_lock(&queue_mutex);
    ConnNode *t=CQ->front->next;
    // 遍历队列，如果有重复，就更新，没有就在队列尾添加。
    while(t)
    {
        if(!strcmp(t->data->ip,value->ip) /* && !strcmp(t->data->username,username) */ )
        {
            FreeConnVPNDataMem(t->data);
            t->data=value;
            pthread_mutex_unlock(&queue_mutex);
            return true;
        }
        else
            t=t->next;
    }
    ConnNode *p = (ConnNode *)malloc(sizeof(ConnNode));
    if(NULL==p){
        FreeConnVPNDataMem(value);
        pthread_mutex_unlock(&queue_mutex);
        return false;
    }
    p->data=value;
    p->next=NULL;
    CQ->rear->next=p;
    CQ->rear=p;
    CQ->len++;
    pthread_mutex_unlock(&queue_mutex);
    return true;
}
//从队列前面取出队列
bool LeaveVpnQueue(ConnQueue *CQ,VpnData **returndata){
    if(CQ->front==CQ->rear) return false;
    pthread_mutex_lock(&queue_mutex);
    ConnNode *p=CQ->front->next;
    (*returndata)=p->data;
    CQ->front->next=p->next;
    if(p->next==NULL) CQ->rear=CQ->front;
    CQ->len--;
    check_and_free(p);
    pthread_mutex_unlock(&queue_mutex);
    return true;
}
//按IP值取出队列项
bool ByValueLeaveVpnQueue(ConnQueue *CQ, char *ip, VpnData **returndata)
{
    if(!ip) return false;
    if(CQ->front==CQ->rear) return false;
    ConnNode *tmp = CQ->front->next;
    ConnNode *predata=NULL;
    pthread_mutex_lock(&queue_mutex);
    while(tmp)
    {
        if (!strcmp(tmp->data->ip, ip))
        {
            (*returndata)=tmp->data;
            if(predata==NULL) //如果在队列首
            {
                if(tmp->next==NULL) //如果只一条
                {
                    /* 复用现有哨兵节点,不重新 malloc(旧实现泄漏旧哨兵),
                     * 同时必须释放被摘除的数据节点 tmp */
                    CQ->rear=CQ->front;
                    CQ->front->next=NULL;
                    CQ->len--;
                    check_and_free(tmp);
                    pthread_mutex_unlock(&queue_mutex);
                    return 1;
                }
                else
                   CQ->front->next=tmp->next;
            }
            else if(tmp->next==NULL){ //如果在队列结尾
                predata->next=NULL;
                CQ->rear=predata;
            }else{ //在队列中
                 predata->next=tmp->next;
            }
            CQ->len--;
            check_and_free(tmp);
            pthread_mutex_unlock(&queue_mutex);
            return true;
        }
        else
        {
            predata=tmp;
            tmp = tmp->next;
        }
    }
    pthread_mutex_unlock(&queue_mutex);
    return false;
}
//队列元素个数
int getVpnQueueLength(ConnQueue *CQ){
    return CQ->len;
}