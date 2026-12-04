#ifndef ROCKBLACK_H
#define ROCKBLACK_H

#include <QString>

/* Downloads the RockBlack-VPN/ip-address repository and turns its per-service
 * Windows route batches into catalog data (domains + CIDR subnets). */
namespace RockBlack
{
    /* Fetches the repository, parses it and writes catalog/rockblack.json.
     * Returns the number of services on success, -1 on error. */
    int update(QString* error);
}

#endif // ROCKBLACK_H
