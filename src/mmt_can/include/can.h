/*
 * can.h
 *
 * MMT-DPI protocol plugin for the CAN (Controller Area Network) bus.
 *
 * The plugin parses one raw CAN frame per "packet". The on-the-wire layout
 * fed to the DPI engine is the classic Linux SocketCAN `struct can_frame`
 * (16 bytes, host byte order) so that the same parser also works for pcap
 * captures using DLT_CAN_SOCKETCAN:
 *
 *   offset 0..3 : can_id   (uint32, host order)
 *                 bit 31 = EFF flag (extended 29-bit id)
 *                 bit 30 = RTR flag (remote transmission request)
 *                 bit 29 = ERR flag (error frame)
 *                 bits 0..28 = arbitration id
 *   offset 4    : can_dlc  (data length, 0..8)
 *   offset 5..7 : padding/reserved
 *   offset 8..15: data[8]  (payload bytes)
 *
 * The MMT-Probe CAN capture module is responsible for turning each candump
 * log line into this fixed layout before calling packet_process().
 */

#ifndef CAN_H
#define CAN_H
#ifdef	__cplusplus
extern "C" {
#endif

#include "../../mmt_core/public_include/plugin_defs.h"
#include "../../mmt_core/public_include/mmt_core.h"

#define PROTO_CAN 702
#define PROTO_CAN_ALIAS "can"

/* Size of the raw SocketCAN frame we expect on input */
#define PROTO_CAN_FRAME_LEN 16
#define CAN_MAX_DATA_LEN    8

/* SocketCAN can_id flag/mask bits (defined here to avoid a <linux/can.h> dependency) */
#ifndef CAN_EFF_FLAG
#define CAN_EFF_FLAG 0x80000000U /* extended frame format (29-bit id) */
#endif
#ifndef CAN_RTR_FLAG
#define CAN_RTR_FLAG 0x40000000U /* remote transmission request */
#endif
#ifndef CAN_ERR_FLAG
#define CAN_ERR_FLAG 0x20000000U /* error message frame */
#endif
#ifndef CAN_SFF_MASK
#define CAN_SFF_MASK 0x000007FFU /* standard 11-bit id mask */
#endif
#ifndef CAN_EFF_MASK
#define CAN_EFF_MASK 0x1FFFFFFFU /* extended 29-bit id mask */
#endif

enum can_attributes {
    CAN_ID = 1,        /* arbitration id (masked, without flag bits) */
    CAN_DLC,           /* data length code (0..8) */
    CAN_IS_EXTENDED,   /* 1 if EFF (29-bit) frame, else 0 */
    CAN_IS_RTR,        /* 1 if remote transmission request, else 0 */
    CAN_PAYLOAD,       /* raw data bytes as a binary buffer (len = dlc) */
    CAN_B0,            /* individual data bytes, convenient for rules */
    CAN_B1,
    CAN_B2,
    CAN_B3,
    CAN_B4,
    CAN_B5,
    CAN_B6,
    CAN_B7,
    CAN_ATTRIBUTES_NB = CAN_B7,
};

#define CAN_ID_ALIAS          "id"
#define CAN_DLC_ALIAS         "dlc"
#define CAN_IS_EXTENDED_ALIAS "is_extended"
#define CAN_IS_RTR_ALIAS      "is_rtr"
#define CAN_PAYLOAD_ALIAS     "payload"
#define CAN_B0_ALIAS          "b0"
#define CAN_B1_ALIAS          "b1"
#define CAN_B2_ALIAS          "b2"
#define CAN_B3_ALIAS          "b3"
#define CAN_B4_ALIAS          "b4"
#define CAN_B5_ALIAS          "b5"
#define CAN_B6_ALIAS          "b6"
#define CAN_B7_ALIAS          "b7"

struct __attribute__((packed)) canhdr {
    uint32_t can_id;                 /* id + EFF/RTR/ERR flags, host order */
    uint8_t  can_dlc;                /* data length (0..8) */
    uint8_t  pad;
    uint8_t  res0;
    uint8_t  len8_dlc;
    uint8_t  data[CAN_MAX_DATA_LEN]; /* payload */
};

int init_can_proto_struct();
classified_proto_t can_stack_classification(ipacket_t * ipacket);

#ifndef CORE
    int init_proto();
    int cleanup_proto();
#endif //CORE

#ifdef	__cplusplus
}
#endif
#endif	/* CAN_H */
