#ifndef LWIP_WIRELESS_WIFI_SERVICE_H
#define LWIP_WIRELESS_WIFI_SERVICE_H

#include <stdbool.h>
#include <stdint.h>

#include "wireless/wifi.h"
#include "wireless/wifi_proto.h"

typedef struct
{
    bool active;
    char ssid[LWIP_WIFI_SSID_MAX + 1];
    char password[LWIP_WIFI_SSID_MAX + 1];
    uint8_t ip[4];
} lwip_wifi_service_t;

lwip_wifi_error_t lwip_wifi_service(uint8_t mode, lwip_wifi_service_t *service);

#endif
