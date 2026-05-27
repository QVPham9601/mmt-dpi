/*
 * can.c
 *
 * MMT-DPI protocol plugin for the CAN (Controller Area Network) bus.
 * See include/can.h for the expected input frame layout.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "include/can.h"
#include "../mmt_core/public_include/extraction_lib.h"

static int _extraction_att(const ipacket_t * ipacket, unsigned proto_index, attribute_t * extracted_data);

static attribute_metadata_t can_attributes_metadata[CAN_ATTRIBUTES_NB] = {
    {CAN_ID,          CAN_ID_ALIAS,          MMT_U32_DATA,    sizeof(uint32_t),    0, SCOPE_PACKET, _extraction_att},
    {CAN_DLC,         CAN_DLC_ALIAS,         MMT_U8_DATA,     sizeof(uint8_t),     4, SCOPE_PACKET, _extraction_att},
    {CAN_IS_EXTENDED, CAN_IS_EXTENDED_ALIAS, MMT_U8_DATA,     sizeof(uint8_t),     0, SCOPE_PACKET, _extraction_att},
    {CAN_IS_RTR,      CAN_IS_RTR_ALIAS,      MMT_U8_DATA,     sizeof(uint8_t),     0, SCOPE_PACKET, _extraction_att},
    {CAN_PAYLOAD,     CAN_PAYLOAD_ALIAS,     MMT_BINARY_DATA, BINARY_64DATA_TYPE_LEN, 8, SCOPE_PACKET, _extraction_att},
    {CAN_B0,          CAN_B0_ALIAS,          MMT_U8_DATA,     sizeof(uint8_t),     8, SCOPE_PACKET, _extraction_att},
    {CAN_B1,          CAN_B1_ALIAS,          MMT_U8_DATA,     sizeof(uint8_t),     9, SCOPE_PACKET, _extraction_att},
    {CAN_B2,          CAN_B2_ALIAS,          MMT_U8_DATA,     sizeof(uint8_t),    10, SCOPE_PACKET, _extraction_att},
    {CAN_B3,          CAN_B3_ALIAS,          MMT_U8_DATA,     sizeof(uint8_t),    11, SCOPE_PACKET, _extraction_att},
    {CAN_B4,          CAN_B4_ALIAS,          MMT_U8_DATA,     sizeof(uint8_t),    12, SCOPE_PACKET, _extraction_att},
    {CAN_B5,          CAN_B5_ALIAS,          MMT_U8_DATA,     sizeof(uint8_t),    13, SCOPE_PACKET, _extraction_att},
    {CAN_B6,          CAN_B6_ALIAS,          MMT_U8_DATA,     sizeof(uint8_t),    14, SCOPE_PACKET, _extraction_att},
    {CAN_B7,          CAN_B7_ALIAS,          MMT_U8_DATA,     sizeof(uint8_t),    15, SCOPE_PACKET, _extraction_att},
};

static int _extraction_att(const ipacket_t * ipacket, unsigned proto_index, attribute_t * extracted_data) {
    int can_offset = get_packet_offset_at_index(ipacket, proto_index);
    int avail = (int)ipacket->p_hdr->caplen - can_offset;

    /* A CAN frame must be fully present */
    if (avail < PROTO_CAN_FRAME_LEN)
        return 0;

    const struct canhdr *hdr = (const struct canhdr *) &ipacket->data[can_offset];
    uint8_t dlc = hdr->can_dlc;
    if (dlc > CAN_MAX_DATA_LEN)
        dlc = CAN_MAX_DATA_LEN;

    switch (extracted_data->field_id) {
    case CAN_ID:
        /* strip flag bits, keep only the arbitration id */
        if (hdr->can_id & CAN_EFF_FLAG)
            *((uint32_t *) extracted_data->data) = hdr->can_id & CAN_EFF_MASK;
        else
            *((uint32_t *) extracted_data->data) = hdr->can_id & CAN_SFF_MASK;
        break;
    case CAN_DLC:
        *((uint8_t *) extracted_data->data) = dlc;
        break;
    case CAN_IS_EXTENDED:
        *((uint8_t *) extracted_data->data) = (hdr->can_id & CAN_EFF_FLAG) ? 1 : 0;
        break;
    case CAN_IS_RTR:
        *((uint8_t *) extracted_data->data) = (hdr->can_id & CAN_RTR_FLAG) ? 1 : 0;
        break;
    case CAN_PAYLOAD: {
        mmt_binary_data_t *bin = (mmt_binary_data_t *) extracted_data->data;
        memcpy(bin->data, hdr->data, dlc);
        bin->len = dlc;
        break;
    }
    case CAN_B0:
    case CAN_B1:
    case CAN_B2:
    case CAN_B3:
    case CAN_B4:
    case CAN_B5:
    case CAN_B6:
    case CAN_B7: {
        unsigned byte_index = extracted_data->field_id - CAN_B0;
        /* report 0 for bytes beyond the declared data length */
        *((uint8_t *) extracted_data->data) = (byte_index < dlc) ? hdr->data[byte_index] : 0;
        break;
    }
    default:
        return 0;
    }
    return 1;
}

/*
 * CAN is fed as a root protocol: the probe (or a pcap with the CAN stack type)
 * delivers raw CAN frames, so CAN classifies itself at the first byte.
 */
classified_proto_t can_stack_classification(ipacket_t * ipacket) {
    classified_proto_t retval;
    retval.offset = 0;
    retval.proto_id = PROTO_CAN;
    retval.status = Classified;
    return retval;
}

int init_can_proto_struct() {
    protocol_t * protocol_struct = init_protocol_struct_for_registration(PROTO_CAN, PROTO_CAN_ALIAS);
    if (protocol_struct == NULL)
        return 0;

    int i;
    for (i = 0; i < CAN_ATTRIBUTES_NB; i++) {
        if (!register_attribute_with_protocol(protocol_struct, &can_attributes_metadata[i])) {
            fprintf(stderr, "[err] init_can_proto_struct: cannot register attribute %s.%s\n",
                    PROTO_CAN_ALIAS, can_attributes_metadata[i].alias);
            return PROTO_NOT_REGISTERED;
        }
    }

    /* CAN is a single, self-contained protocol: register it as a stack so it
     * can be the root of the protocol hierarchy (stack-type = PROTO_CAN). */
    if (register_protocol_stack(PROTO_CAN, PROTO_CAN_ALIAS, can_stack_classification) == 0) {
        fprintf(stderr, "[err] init_can_proto_struct: cannot register protocol stack %s\n", PROTO_CAN_ALIAS);
        return 0;
    }

    return register_protocol(protocol_struct, PROTO_CAN);
}

#ifndef CORE
int init_proto() {
    return init_can_proto_struct();
}
int cleanup_proto() {
    return 0;
}
#endif //CORE
