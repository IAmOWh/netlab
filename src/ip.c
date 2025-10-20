#include "net.h"
#include "ip.h"
#include "ethernet.h"
#include "arp.h"
#include "icmp.h"

/**
 * @brief 处理一个收到的数据包
 * 
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void ip_in(buf_t *buf, uint8_t *src_mac)
{
    // TO-DO
    if(buf->len < 20)//IP头部长度
    {
        //printf("a");
        return;
    }
    ip_hdr_t header = *(ip_hdr_t *)buf->data;
    if(header.version != IP_VERSION_4 || swap16(header.total_len16) > buf->len)
    {
        //printf("b");
        return;
    }
    uint16_t cs = header.hdr_checksum16;
    header.hdr_checksum16 = 0;
    if(checksum16((uint16_t *)&header, header.hdr_len * IP_HDR_LEN_PER_BYTE) != cs)
    {
        //printf("c");
        return;
    }
    header.hdr_checksum16 = cs;
    if(memcmp(header.dst_ip, net_if_ip, 4) != 0)
    {
        //printf("d");
        return;
    }
    if(swap16(header.total_len16) < buf->len)
    {
        buf_remove_padding(buf, buf->len - swap16(header.total_len16));
    }
    net_protocol_t protocol = header.protocol;
    //printf("\nip in protocol: %d\n", protocol);
    uint8_t src_ip[4];
    memcpy(src_ip, header.src_ip, 4); 
    buf_remove_header(buf, header.hdr_len * IP_HDR_LEN_PER_BYTE);
    if(net_in(buf, protocol, src_ip) != 0)
    {
        buf_add_header(buf, header.hdr_len * IP_HDR_LEN_PER_BYTE);
        memcpy(buf->data, &header, header.hdr_len * IP_HDR_LEN_PER_BYTE);
        icmp_unreachable(buf, src_ip, ICMP_CODE_PROTOCOL_UNREACH);
    }
}

/**
 * @brief 处理一个要发送的ip分片
 * 
 * @param buf 要发送的分片
 * @param ip 目标ip地址
 * @param protocol 上层协议
 * @param id 数据包id
 * @param offset 分片offset，必须被8整除
 * @param mf 分片mf标志，是否有下一个分片
 */
void ip_fragment_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol, int id, uint16_t offset, int mf)
{
    // TO-DO
    if(offset % 8 != 0 || (mf != 1 && mf != 0))
    {
        return;//参数不正确
    }
    buf_add_header(buf, 20);//自己构建的没有附加字段
    ip_hdr_t *header = (ip_hdr_t *)buf->data;
    header->version = IP_VERSION_4;
    header->hdr_len = 5;
    header->tos = 0;
    header->total_len16 = swap16(buf->len);
    header->id16 = swap16(id);
    uint16_t flags = 0x0000;
    if(mf == 1)
        flags = 0x2000;
    uint16_t tmp = 0;
    tmp = offset / IP_HDR_OFFSET_PER_BYTE;
    tmp = tmp | flags;
    header->flags_fragment16 = swap16(tmp);
    header->ttl = 64;
    header->protocol = protocol;
    header->hdr_checksum16 = 0;//先填0
    memcpy(&(header->src_ip), net_if_ip, 4);
    memcpy(&(header->dst_ip), ip, 4);
    //没有附加字段
    uint16_t cs = checksum16((uint16_t *)header, 20);
    header->hdr_checksum16 = cs;//计算并填写校验和
    arp_out(buf, ip);
    //printf("ip_fragment_out\n");
    return;
}

/**
 * @brief 处理一个要发送的ip数据包
 * 
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
void ip_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol)
{
    // TO-DO
    //printf("\nip out protocol: %d\n", protocol);
    static int id = 0;//初始化标识
    uint16_t offset = 0;//这里的偏移要以字节为单位
    buf_t ip_buf;
    while(buf->len - offset > 1480)
    {
        buf_init(&ip_buf, 1480);
        memcpy(ip_buf.data, buf->data + offset, 1480);
        ip_fragment_out(&ip_buf, ip, protocol, id, offset, 1);
        offset += 1480;
    }
    //如果剩下的长度至少需要两个包，就会循环
    size_t left = buf->len - offset;
    buf_init(&ip_buf, left);
    memcpy(ip_buf.data, buf->data + offset, left);
    ip_fragment_out(&ip_buf, ip, protocol, id, offset, 0);
    id += 1;
}

/**
 * @brief 初始化ip协议
 * 
 */
void ip_init()
{
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
}