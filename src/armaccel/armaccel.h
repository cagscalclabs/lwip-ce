#ifndef LWIP_ARMACCEL_H
#define LWIP_ARMACCEL_H

/* The ARM coprocessor of Python models, through the optional ARMACCEL library.
 * armaccel_proto.h is a copy of the file in the ARMAccel project. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "armaccel_proto.h"

/* The same layout as armaccel_input_t and armaccel_output_t. */
typedef struct
{
    const void *data;
    size_t size;
} lwip_armaccel_input_t;

typedef struct
{
    void *data;
    size_t size;
} lwip_armaccel_output_t;

/* Starts the coprocessor when the ARMAccel setting is on. Without one, its firmware or the library, every call below
 * fails and the caller does the work itself. */
void lwip_armaccel_open(void);
void lwip_armaccel_close(void);
bool lwip_armaccel_active(void);
/* ARMACCEL_FEATURE_* flags of the firmware, 0 while it is not in use. */
uint8_t lwip_armaccel_features(void);

/* Start and take do not wait; call does. Start returns a ticket for take, or 0. The others return an ARMACCEL_JOB_*
 * status. */
uint8_t lwip_armaccel_start(uint8_t function, const lwip_armaccel_input_t *inputs, uint8_t count);
uint8_t lwip_armaccel_take(uint8_t ticket, const lwip_armaccel_output_t *outputs, uint8_t count);
uint8_t lwip_armaccel_call(uint8_t function, const lwip_armaccel_input_t *inputs, uint8_t input_count,
                           const lwip_armaccel_output_t *outputs, uint8_t output_count);

#endif
