#include <string.h>
#include <stdio.h>
#include "net.h"
#include "arp.h"
#include "ethernet.h"
/**
 * @brief 初始的arp包
 * 
 */
static const arp_pkt_t arp_init_pkt = {
    .hw_type16 = swap16(ARP_HW_ETHER),
    .pro_type16 = swap16(NET_PROTOCOL_IP),
    .hw_len = NET_MAC_LEN,
    .pro_len = NET_IP_LEN,
    .sender_ip = NET_IF_IP,
    .sender_mac = NET_IF_MAC,
    .target_mac = {0}};

/**
 * @brief arp地址转换表，<ip,mac>的容器
 * 
 */
map_t arp_table;

/**
 * @brief arp buffer，<ip,buf_t>的容器
 * 
 */
map_t arp_buf;

/**
 * @brief 打印一条arp表项
 * 
 * @param ip 表项的ip地址
 * @param mac 表项的mac地址
 * @param timestamp 表项的更新时间
 */
void arp_entry_print(void *ip, void *mac, time_t *timestamp)
{
    printf("%s | %s | %s\n", iptos(ip), mactos(mac), timetos(*timestamp));
}

/**
 * @brief 打印整个arp表
 * 
 */
void arp_print()
{
    printf("===ARP TABLE BEGIN===\n");
    map_foreach(&arp_table, arp_entry_print);
    printf("===ARP TABLE  END ===\n");
}

/**
 * @brief 发送一个arp请求
 * 
 * @param target_ip 想要知道的目标的ip地址
 */
void arp_req(uint8_t *target_ip)
{
    // TO-DO
    buf_init(&txbuf, ETHERNET_MIN_TRANSPORT_UNIT - 18);
    ((uint16_t*)txbuf.data)[0] = swap16(0x1);
    ((uint16_t*)txbuf.data)[1] = swap16(0x0800);
    ((uint16_t*)txbuf.data)[3] = swap16(ARP_REQUEST);
    txbuf.data[4] = 0x06;
    txbuf.data[5] = 0x04;
    uint8_t broadcast_mac[6];
    memset(broadcast_mac, 0xFF, 6);
    memcpy(txbuf.data+8, net_if_mac, 6);
    memset(txbuf.data+18, 0x00, 6);
    memcpy(txbuf.data+14, net_if_ip, 4);
    memcpy(txbuf.data+24, target_ip, 4);
    ethernet_out(&txbuf, broadcast_mac, NET_PROTOCOL_ARP);
}

/**
 * @brief 发送一个arp响应
 * 
 * @param target_ip 目标ip地址
 * @param target_mac 目标mac地址
 */
void arp_resp(uint8_t *target_ip, uint8_t *target_mac)
{
    // TO-DO
    buf_init(&txbuf, ETHERNET_MIN_TRANSPORT_UNIT - 18);
    ((uint16_t*)txbuf.data)[0] = swap16(0x1);
    ((uint16_t*)txbuf.data)[1] = swap16(0x0800);
    ((uint16_t*)txbuf.data)[3] = swap16(ARP_REPLY);
    txbuf.data[4] = 0x06;
    txbuf.data[5] = 0x04;
    memcpy(txbuf.data+8, net_if_mac, 6);
    memcpy(txbuf.data+18, target_mac, 6);
    memcpy(txbuf.data+14, net_if_ip, 4);
    memcpy(txbuf.data+24, target_ip, 4);
    ethernet_out(&txbuf, target_mac, NET_PROTOCOL_ARP);
}

/**
 * @brief 处理一个收到的数据包
 * 
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void arp_in(buf_t *buf, uint8_t *src_mac)
{
    // TO-DO
    uint8_t src_ip[4];//from
    //uint8_t src_mac[6];
    uint8_t dest_ip[4];//this
    uint8_t dest_mac[6];
    buf_t *found;
    if(buf->len < 8)
    {
        return;
    }
    if( ((uint16_t*)buf->data)[0] == swap16(0x1) && 
    ((uint16_t*)buf->data)[1] == swap16(0x0800) &&
    (((uint16_t*)buf->data)[3]==swap16(ARP_REQUEST)||((uint16_t*)buf->data)[3]==swap16(ARP_REPLY)) &&
    buf->data[4] == 0x06 &&
    buf->data[5] == 0x04 )
    {
        memcpy(src_ip, (buf->data)+14, 4);
        //memcpy(src_mac, buf->data+8, 6);
        memcpy(dest_ip, (buf->data)+24, 4);
        memcpy(dest_mac, (buf->data)+18, 6);
        map_set(&arp_table, src_ip, src_mac);
        found = map_get(&arp_buf, src_ip);
        if(found != NULL)
        {
            ethernet_out(found, src_mac, NET_PROTOCOL_IP);
            map_delete(&arp_buf, src_ip);
        }
        else
        {
            if(((uint16_t*)buf->data)[3]==swap16(ARP_REQUEST) && memcmp(dest_ip, net_if_ip, 4)==0)
            {
                arp_resp(src_ip, src_mac);
            }
        }
    }
}

/**
 * @brief 处理一个要发送的数据包
 * 
 * @param buf 要处理的数据包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
void arp_out(buf_t *buf, uint8_t *ip)
{
    // TO-DO
    uint8_t mac[6];
    uint8_t *found;
    found = map_get(&arp_table, ip);
    if(found != NULL)
    {
        //already in arp_table
        memcpy(mac, found, 6);
        ethernet_out(buf, mac, NET_PROTOCOL_IP);
    }
    else
    {
        if(map_get(&arp_buf, ip) == NULL)
        {
            map_set(&arp_buf, ip, buf);
            arp_req(ip);
        }
    }
}

/**
 * @brief 初始化arp协议
 * 
 */
void arp_init()
{
    map_init(&arp_table, NET_IP_LEN, NET_MAC_LEN, 0, ARP_TIMEOUT_SEC, NULL);
    map_init(&arp_buf, NET_IP_LEN, sizeof(buf_t), 0, ARP_MIN_INTERVAL, buf_copy);
    net_add_protocol(NET_PROTOCOL_ARP, arp_in);
    arp_req(net_if_ip);
}