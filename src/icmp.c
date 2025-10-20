#include "net.h"
#include "icmp.h"
#include "ip.h"

/**
 * @brief 发送icmp响应
 * 
 * @param req_buf 收到的icmp请求包
 * @param src_ip 源ip地址
 */
static void icmp_resp(buf_t *req_buf, uint8_t *src_ip)
{
    // TO-DO
    //buf_t txbuf;
    buf_init(&txbuf, req_buf->len);
    icmp_hdr_t *header = ((icmp_hdr_t *)((&txbuf)->data));
    memcpy(header, req_buf->data, req_buf->len);//先复制数据，再修改首部信息
    header->type = ICMP_TYPE_ECHO_REPLY;
    header->code = 0;
    header->checksum16 = 0;
    uint16_t cs = checksum16((uint16_t *)((&txbuf)->data), req_buf->len);//校验和覆盖整个报文
    header->checksum16 = cs;
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 处理一个收到的数据包
 * 
 * @param buf 要处理的数据包
 * @param src_ip 源ip地址
 */
void icmp_in(buf_t *buf, uint8_t *src_ip)
{
    // TO-DO
    if(buf->len < 8)
    {
        return;
    }
    icmp_hdr_t *header = (icmp_hdr_t *)buf->data;
    if(header->type == ICMP_TYPE_ECHO_REQUEST)
    {
        icmp_resp(buf, src_ip);
    }
}

/**
 * @brief 发送icmp不可达
 * 
 * @param recv_buf 收到的ip数据包
 * @param src_ip 源ip地址
 * @param code icmp code，协议不可达或端口不可达
 */
void icmp_unreachable(buf_t *recv_buf, uint8_t *src_ip, icmp_code_t code)
{
    // TO-DO
    //buf_t txbuf;
    buf_init(&txbuf, 8 + ((ip_hdr_t *)(recv_buf->data))->hdr_len * IP_HDR_LEN_PER_BYTE + 8);
    //ICMP首部 + IP首部 + 8字节数据
    //ICMP首部之后的数据直接复制
    icmp_hdr_t *header = ((icmp_hdr_t *)((&txbuf)->data));
    memcpy((uint8_t *)header + 8, recv_buf->data, ((ip_hdr_t *)(recv_buf->data))->hdr_len * IP_HDR_LEN_PER_BYTE + 8);
    header->type = ICMP_TYPE_UNREACH;
    header->code = code;
    header->checksum16 = 0;
    header->id16 = 0;
    header->seq16 = 0;
    uint16_t cs = checksum16((uint16_t *)((&txbuf)->data), 8 + ((ip_hdr_t *)(recv_buf->data))->hdr_len * IP_HDR_LEN_PER_BYTE + 8);
    header->checksum16 = cs;
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 初始化icmp协议
 * 
 */
void icmp_init(){
    net_add_protocol(NET_PROTOCOL_ICMP, icmp_in);
}